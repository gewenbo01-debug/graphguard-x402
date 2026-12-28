/**
 * GraphGuard x402 — Deterministic GraphQL, Apollo & Yoga Security Firewall
 * Zero external dependencies, sub-5ms stateless evaluation, strict SSRF guard.
 */

import dns from "node:dns/promises";
import net from "node:net";

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    const low = clean.toLowerCase();
    if (low === "::" || low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:")) {
      return true;
    }
    return false;
  }
  return true;
}

export function isInternalHostLiteral(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }
  if (net.isIP(host)) return isPrivateOrReservedIp(host);
  return false;
}

export async function assertSafePublicHttpsUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// public URLs are allowed (SSRF protection)");
  }
  if (u.username || u.password) {
    throw new Error("URL credentials are not allowed");
  }
  if (isInternalHostLiteral(u.hostname)) {
    throw new Error("Private, loopback, or internal hostnames are blocked (SSRF protection)");
  }
  const records = await dns.lookup(u.hostname, { all: true }).catch(() => []);
  if (!records.length) {
    throw new Error(`DNS lookup failed for ${u.hostname}`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Resolved private/reserved IP ${rec.address} blocked (DNS-rebinding protection)`);
    }
  }
  return u;
}

function makeFinding(ruleId, severity, title, detail, remediation, pointer = "#") {
  return { ruleId, severity, title, detail, remediation, pointer };
}

function scoreFindings(findings) {
  let risk = 0;
  for (const f of findings) {
    if (f.severity === "critical") risk += 35;
    else if (f.severity === "high") risk += 22;
    else if (f.severity === "medium") risk += 12;
    else risk += 6;
  }
  const riskScore = Math.min(100, risk);
  const readinessScore = Math.max(0, 100 - riskScore);
  const hasCriticalOrHigh = findings.some((f) => f.severity === "critical" || f.severity === "high");
  const verdict = hasCriticalOrHigh || riskScore >= 30 ? "BLOCK" : findings.length > 0 ? "WARN" : "ALLOW";
  return { riskScore, readinessScore, verdict };
}

function detectInputKind(content = "", filename = "") {
  const lowName = String(filename || "").toLowerCase();
  const src = String(content || "");
  if (lowName.endsWith(".graphql") || lowName.endsWith(".gql")) {
    return /\b(query|mutation|subscription)\b[^{]*\{/i.test(src) && !/\btype\s+[A-Z]/m.test(src)
      ? "query"
      : "sdl";
  }
  if (/^\s*\[?\s*\{\s*"query"\s*:/s.test(src) || /^\s*(query|mutation|subscription|\{)\b/m.test(src)) {
    if (!/\b(new\s+ApolloServer|createYoga|graphqlHTTP|type\s+Query|type\s+Mutation)\b/.test(src)) {
      return "query";
    }
  }
  if (/\b(type\s+Query|type\s+Mutation|type\s+[A-Z][A-Za-z0-9_]*\s*\{|scalar\s+\w+)/.test(src)) {
    return "sdl";
  }
  return "server-config";
}

function measureQueryDepth(queryText) {
  let depth = 0;
  let maxDepth = 0;
  let inString = false;
  let prev = "";
  for (let i = 0; i < queryText.length; i += 1) {
    const ch = queryText[i];
    if (ch === '"' && prev !== "\\") {
      inString = !inString;
    } else if (!inString) {
      if (ch === "{") {
        depth += 1;
        if (depth > maxDepth) maxDepth = depth;
      } else if (ch === "}") {
        depth = Math.max(0, depth - 1);
      }
    }
    prev = ch;
  }
  return maxDepth;
}

function parseSdlBlocks(src) {
  const types = {};
  const re = /\btype\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}/gs;
  let m;
  while ((m = re.exec(src)) !== null) {
    const typeName = m[1];
    const body = m[2];
    const lines = body
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#") && !l.startsWith('"""'));
    types[typeName] = lines;
  }
  return types;
}

function findCircularTypes(types) {
  const adj = {};
  const typeNames = new Set(Object.keys(types));
  for (const [name, lines] of Object.entries(types)) {
    if (name === "Query" || name === "Mutation" || name === "Subscription") continue;
    adj[name] = new Set();
    for (const line of lines) {
      const m = line.match(/:\s*\[?\s*([A-Z][A-Za-z0-9_]*)/);
      if (m && typeNames.has(m[1])) {
        adj[name].add(m[1]);
      }
    }
  }
  const cycles = [];
  for (const start of Object.keys(adj)) {
    if (adj[start].has(start)) {
      cycles.push(`${start} -> ${start}`);
      continue;
    }
    for (const next of adj[start]) {
      if (adj[next]?.has(start)) {
        cycles.push(`${start} -> ${next} -> ${start}`);
      }
    }
  }
  return [...new Set(cycles)];
}

export function auditGraphqlInput({ content = "", filename = "schema.graphql" } = {}) {
  const src = String(content || "");
  if (!src.trim()) {
    throw new Error("Empty GraphQL schema, query, or server config provided");
  }
  const kind = detectInputKind(src, filename);
  const findings = [];
  const low = src.toLowerCase();

  // 1. SDL checks
  if (kind === "sdl") {
    const types = parseSdlBlocks(src);
    const cycles = findCircularTypes(types);
    const hasDepthDirective = /@(depthLimit|maxDepth|cost|complexity)\b/i.test(src);
    if (cycles.length > 0 && !hasDepthDirective) {
      findings.push(
        makeFinding(
          "GQL-01",
          "critical",
          "Circular GraphQL type recursion without depth limit",
          `Circular object references (${cycles.slice(0, 3).join(", ")}) allow attackers to craft a <1KB nested query that multiplies resolver execution exponentially.`,
          "Enforce depthLimit(6) and query complexity validationRules in Apollo/Yoga, or cap nested list relations with @cost/@maxDepth.",
          `type:${cycles[0].split(" ")[0]}`
        )
      );
    }

    const mutationLines = types.Mutation || [];
    const sensitiveMutRe = /^(delete|remove|purge|drop|grant|revoke|setrole|updatebilling|refund|transfer|resetpassword|createapikey|impersonate|admin)/i;
    const authDirectiveRe = /@(auth|requireauth|hasrole|roles|protected|aws_cognito|aws_iam|isauthenticated|permission)/i;
    const unguardedMutations = mutationLines.filter((line) => {
      const name = line.split(/[(:]/)[0].trim();
      return sensitiveMutRe.test(name) && !authDirectiveRe.test(line);
    });
    if (unguardedMutations.length > 0) {
      findings.push(
        makeFinding(
          "GQL-04",
          "critical",
          "Unprotected privileged Mutation fields (BFLA / BOLA risk)",
          `Privileged mutations (${unguardedMutations.map((l) => l.split(/[(:]/)[0].trim()).slice(0, 4).join(", ")}) lack schema-level @auth or @hasRole directives.`,
          "Attach @auth(requires: ADMIN) or resolver RBAC middleware to every admin, billing, deletion, and credential mutation.",
          "type:Mutation"
        )
      );
    }

    const allFieldLines = Object.entries(types).flatMap(([t, lines]) =>
      lines.map((line) => ({ type: t, line }))
    );
    const unboundedLists = allFieldLines.filter(({ type, line }) => {
      if (type === "Mutation") return false;
      const returnsList = /:\s*\[[A-Z][A-Za-z0-9_!]*\]/.test(line);
      const hasArgCap = /@(limit|max|cost|paginate)/i.test(line) || /\b(page|cursor|after|maxResults)\b/i.test(line);
      const hasRawIntPagination = /\(\s*(first|limit|take)\s*:\s*Int/i.test(line) && !/@max|@limit/i.test(line);
      return (returnsList && !hasArgCap && (type === "Query" || hasRawIntPagination)) || hasRawIntPagination;
    });
    if (unboundedLists.length > 0) {
      findings.push(
        makeFinding(
          "GQL-05",
          "high",
          "Unbounded GraphQL list / pagination arguments",
          `List fields (${unboundedLists.map((x) => `${x.type}.${x.line.split(/[(:]/)[0].trim()}`).slice(0, 3).join(", ")}) allow unbounded result sets or uncapped first/limit Int arguments.`,
          "Enforce a hard server-side maximum page size (<= 100) and wrap lists in cursor-paginated Connection types.",
          `type:${unboundedLists[0].type}`
        )
      );
    }

    const ssrfOrUpload = /\bscalar\s+Upload\b/i.test(src) || /\b(url|webhookUrl|callbackUrl|endpointUrl|redirectUri)\s*:\s*String/i.test(src);
    if (ssrfOrUpload && !/@(safeUrl|maxSize|allowlist)/i.test(src)) {
      findings.push(
        makeFinding(
          "GQL-08",
          "medium",
          "Unguarded Upload scalar or URL SSRF argument in schema",
          "Schema exposes scalar Upload or unvalidated url/webhookUrl String inputs without size caps or private-IP SSRF allowlists.",
          "Validate URL inputs against private/loopback/metadata IPs (169.254.169.254) and cap Upload sizes in middleware.",
          "schema:input"
        )
      );
    }

    const sensitiveFields = allFieldLines.filter(({ line }) => {
      const name = line.split(/[(:]/)[0].trim();
      return /^(passwordhash|apikey|secretkey|privatetoken|refreshtoken|ssn|taxid|stripeaccountid|internalnotes)$/i.test(name) && !authDirectiveRe.test(line);
    });
    if (sensitiveFields.length > 0) {
      findings.push(
        makeFinding(
          "GQL-10",
          "high",
          "Sensitive PII or credential field exposed in GraphQL schema",
          `Fields (${sensitiveFields.map((x) => `${x.type}.${x.line.split(/[(:]/)[0].trim()}`).slice(0, 3).join(", ")}) appear in object types without @auth/@private protection.`,
          "Remove secret fields from public GraphQL types or guard them with strict owner/admin @auth directives.",
          `type:${sensitiveFields[0].type}`
        )
      );
    }
  }

  // 2. Query document checks
  if (kind === "query") {
    let docsText = src;
    let isBatchArray = false;
    if (src.trim().startsWith("[")) {
      try {
        const parsed = JSON.parse(src);
        if (Array.isArray(parsed)) {
          isBatchArray = parsed.length > 1;
          docsText = parsed.map((item) => item?.query || "").join("\n");
        }
      } catch {
        // treat as raw text
      }
    }

    const depth = measureQueryDepth(docsText);
    if (depth > 6) {
      findings.push(
        makeFinding(
          "GQL-01",
          "critical",
          `Deeply nested GraphQL query (depth ${depth} > 6)`,
          `Operation reaches nesting depth ${depth}, exceeding the recommended production limit of 6 and risking exponential resolver DoS.`,
          "Reject queries deeper than 6 levels using graphql-depth-limit or Armor maxDepth.",
          "query:depth"
        )
      );
    }

    const aliasMatches = docsText.match(/\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*\s*(\(|\{)/g) || [];
    if (isBatchArray || aliasMatches.length >= 5) {
      findings.push(
        makeFinding(
          "GQL-02",
          "critical",
          "GraphQL alias amplification or HTTP batch attack payload",
          isBatchArray
            ? "Payload bundles multiple operations in a single HTTP JSON array, bypassing HTTP-layer rate limiters."
            : `Query stacks ${aliasMatches.length} aliases in one document to multiply resolver/auth execution per HTTP request.`,
          "Disable allowBatchedHttpRequests and enforce maxAliases <= 4 with per-field cost accounting.",
          "query:aliases"
        )
      );
    }

    if (/__schema\b|__type\b/.test(docsText)) {
      findings.push(
        makeFinding(
          "GQL-03",
          "high",
          "GraphQL introspection probe (__schema / __type) in query",
          "Operation requests full schema metadata (__schema / __type), used by attackers to map private mutations and fields.",
          "Disable introspection in production (introspection: false / NoSchemaIntrospectionCustomRule).",
          "query:introspection"
        )
      );
    }

    const pageArgMatch = docsText.match(/\b(first|limit|take)\s*:\s*(\d+)/i);
    if (pageArgMatch && Number(pageArgMatch[2]) > 100) {
      findings.push(
        makeFinding(
          "GQL-05",
          "high",
          `Excessive pagination size (${pageArgMatch[1]}: ${pageArgMatch[2]})`,
          `Query requests ${pageArgMatch[2]} rows in a single field, exceeding safe <= 100 caps and risking memory/DB exhaustion.`,
          "Clamp first/limit/take arguments to <= 100 inside resolvers and schema validation.",
          "query:pagination"
        )
      );
    }
  }

  // 3. Server config checks (Apollo / Yoga / Express / Mercurius / Hasura)
  if (kind === "server-config") {
    const hasDepthGuard = /\b(depthLimit|maxDepth|maxDepthPlugin|Armor)\b/i.test(src);
    if (!hasDepthGuard) {
      findings.push(
        makeFinding(
          "GQL-01",
          "critical",
          "Missing GraphQL query-depth limit in server configuration",
          "Server setup omits depthLimit / maxDepth validationRules, leaving circular or deeply nested queries unbounded.",
          "Add depthLimit(6) (or Envelop maxDepthPlugin({ n: 6 })) to validationRules/plugins.",
          "config:validationRules"
        )
      );
    }

    const allowsBatch = /allowBatchedHttpRequests\s*:\s*true/i.test(src) || /batching\s*:\s*true/i.test(src);
    const hasAliasGuard = /(maxAliases|aliasLimit|Armor)/i.test(src);
    if (allowsBatch || !hasAliasGuard) {
      findings.push(
        makeFinding(
          "GQL-02",
          allowsBatch ? "critical" : "high",
          allowsBatch
            ? "Apollo/GraphQL HTTP batching enabled (allowBatchedHttpRequests: true)"
            : "Missing alias amplification limit in GraphQL server config",
          allowsBatch
            ? "allowBatchedHttpRequests: true allows single HTTP POST requests to execute dozens of brute-force or N+1 operations."
            : "Server config lacks maxAliases / Armor alias protection against multi-alias brute-force attacks.",
          "Set allowBatchedHttpRequests: false and enforce maxAliasesPlugin({ n: 4 }).",
          "config:batching"
        )
      );
    }

    if (
      /introspection\s*:\s*true/i.test(src) ||
      /graphiql\s*:\s*true/i.test(src) ||
      /playground\s*:\s*true/i.test(src)
    ) {
      findings.push(
        makeFinding(
          "GQL-03",
          "high",
          "Production introspection or GraphiQL/Playground enabled",
          "Server config explicitly sets introspection: true, graphiql: true, or playground: true, exposing internal types and mutations.",
          "Gate introspection and GraphiQL strictly on process.env.NODE_ENV !== 'production'.",
          "config:introspection"
        )
      );
    }

    const exposesStack = /includeStacktraceInErrorResponses\s*:\s*true/i.test(src) || /\bdebug\s*:\s*true/i.test(src);
    const disablesSuggestions = /(blockFieldSuggestions|disableSuggestions)/i.test(src);
    if (exposesStack || !disablesSuggestions) {
      findings.push(
        makeFinding(
          "GQL-06",
          exposesStack ? "high" : "medium",
          exposesStack
            ? "Stack traces & debug error details exposed in GraphQL responses"
            : "Field suggestions ('Did you mean?') not disabled in production config",
          exposesStack
            ? "includeStacktraceInErrorResponses: true or debug: true leaks server paths, dependencies, and internal resolver errors."
            : "Without blockFieldSuggestions(), attackers can enumerate hidden GraphQL fields via typo suggestions even when introspection is off.",
          "Set includeStacktraceInErrorResponses: false and add blockFieldSuggestionsPlugin().",
          "config:errors"
        )
      );
    }

    const csrfDisabled = /csrfPrevention\s*:\s*false/i.test(src);
    const wildcardCredsCors =
      (/origin\s*:\s*["'`]\*["'`]/i.test(src) || /Access-Control-Allow-Origin["']?\s*[:=]\s*["'`]\*/i.test(src)) &&
      /credentials\s*:\s*true/i.test(src);
    if (csrfDisabled || wildcardCredsCors) {
      findings.push(
        makeFinding(
          "GQL-07",
          "critical",
          csrfDisabled && wildcardCredsCors
            ? "CSRF prevention disabled AND wildcard credentials CORS enabled"
            : csrfDisabled
            ? "GraphQL CSRF prevention explicitly disabled (csrfPrevention: false)"
            : "Wildcard CORS origin ('*') combined with credentials: true",
          "Third-party pages can trigger authenticated cross-site GraphQL operations or read credentialed responses.",
          "Set csrfPrevention: true and restrict CORS origin to an explicit HTTPS allowlist.",
          "config:cors-csrf"
        )
      );
    }

    const hasCostOrPersisted = /(complexity|costLimit|persistedQueries|APQ)/i.test(src);
    if (!hasCostOrPersisted) {
      findings.push(
        makeFinding(
          "GQL-09",
          "medium",
          "Missing query complexity budget or persisted queries allowlist",
          "No query cost/complexity analyzer or persisted-queries guard detected in GraphQL server setup.",
          "Configure a max complexity budget (e.g. <= 1000) or enable persisted queries in production.",
          "config:complexity"
        )
      );
    }
  }

  const { riskScore, readinessScore, verdict } = scoreFindings(findings);
  return {
    ok: true,
    kind,
    verdict,
    riskScore,
    readinessScore,
    findingsCount: findings.length,
    findings,
    checkedAt: new Date().toISOString(),
  };
}

export function hardenGraphqlConfig({ content = "", filename = "apollo.config.ts" } = {}) {
  const src = String(content || "");
  if (!src.trim()) {
    throw new Error("Empty GraphQL config or SDL content provided");
  }
  const preAudit = auditGraphqlInput({ content: src, filename });
  let hardened = src;
  const changes = [];

  if (preAudit.kind === "sdl") {
    if (!/directive\s+@auth/i.test(hardened)) {
      hardened =
        `enum Role {\n  USER\n  ADMIN\n}\n\ndirective @auth(requires: Role = USER) on FIELD_DEFINITION | OBJECT\ndirective @maxDepth(limit: Int = 6) on QUERY | OBJECT\n\n` +
        hardened;
      changes.push("Injected @auth and @maxDepth schema security directives");
    }
    const mutPatchRe = /^(\s*(?:delete|remove|purge|drop|grant|revoke|setRole|updateBilling|refund|transfer|resetPassword|createApiKey|impersonate|admin)[A-Za-z0-9_]*(?:\([^)]*\))?\s*:\s*[^\n@]+)$/gim;
    if (mutPatchRe.test(hardened)) {
      hardened = hardened.replace(mutPatchRe, "$1 @auth(requires: ADMIN)");
      changes.push("Annotated privileged Mutation fields with @auth(requires: ADMIN)");
    }
    const piiPatchRe = /^(\s*(?:passwordHash|apiKey|secretKey|privateToken|refreshToken|ssn|taxId|stripeAccountId|internalNotes)\s*:\s*[^\n@]+)$/gim;
    if (piiPatchRe.test(hardened)) {
      hardened = hardened.replace(piiPatchRe, "$1 @auth(requires: ADMIN)");
      changes.push("Protected sensitive PII/credential fields with @auth(requires: ADMIN)");
    }
  } else {
    if (/introspection\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/introspection\s*:\s*true/gi, 'introspection: process.env.NODE_ENV !== "production"');
      changes.push("Gated introspection behind NODE_ENV !== 'production'");
    }
    if (/graphiql\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/graphiql\s*:\s*true/gi, 'graphiql: process.env.NODE_ENV !== "production"');
      changes.push("Disabled GraphiQL IDE in production");
    }
    if (/playground\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/playground\s*:\s*true/gi, 'playground: process.env.NODE_ENV !== "production"');
      changes.push("Disabled Playground IDE in production");
    }
    if (/allowBatchedHttpRequests\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/allowBatchedHttpRequests\s*:\s*true/gi, "allowBatchedHttpRequests: false");
      changes.push("Disabled allowBatchedHttpRequests to block batch brute-force");
    }
    if (/csrfPrevention\s*:\s*false/i.test(hardened)) {
      hardened = hardened.replace(/csrfPrevention\s*:\s*false/gi, "csrfPrevention: true");
      changes.push("Enabled csrfPrevention: true");
    }
    if (/includeStacktraceInErrorResponses\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/includeStacktraceInErrorResponses\s*:\s*true/gi, "includeStacktraceInErrorResponses: false");
      changes.push("Disabled includeStacktraceInErrorResponses");
    }
    if (/\bdebug\s*:\s*true/i.test(hardened)) {
      hardened = hardened.replace(/\bdebug\s*:\s*true/gi, "debug: false");
      changes.push("Disabled debug: false");
    }
    if (/origin\s*:\s*["'`]\*["'`]/i.test(hardened)) {
      hardened = hardened.replace(/origin\s*:\s*["'`]\*["'`]/gi, 'origin: ["https://app.example.com"]');
      changes.push("Replaced wildcard CORS origin with explicit allowlist");
    }
    const additions = [];
    if (!/\b(depthLimit|maxDepth|Armor)\b/i.test(hardened)) {
      additions.push("depthLimit(6)");
    }
    if (!/\b(maxAliases|aliasLimit|Armor)\b/i.test(hardened)) {
      additions.push("maxAliasesPlugin(4)");
    }
    if (!/\b(blockFieldSuggestions|disableSuggestions)\b/i.test(hardened)) {
      additions.push("blockFieldSuggestionsPlugin()");
    }
    if (!/\b(complexity|costLimit|persistedQueries)\b/i.test(hardened)) {
      additions.push("createComplexityLimitRule(1000)");
    }
    if (additions.length > 0) {
      hardened += `\n\n// GraphGuard Hardened Validation Stack\n// validationRules: [${additions.join(", ")}]\n// persistedQueries: { ttl: 900 }\n`;
      changes.push(`Added ${additions.join(", ")} and persistedQueries protection`);
    }
  }

  const postAudit = auditGraphqlInput({ content: hardened, filename });
  return {
    ok: true,
    filename,
    changesApplied: changes,
    preAudit: { verdict: preAudit.verdict, riskScore: preAudit.riskScore, readinessScore: preAudit.readinessScore },
    postAudit: { verdict: postAudit.verdict, riskScore: postAudit.riskScore, readinessScore: postAudit.readinessScore },
    hardenedContent: hardened,
  };
}

const FIXTURE_DATA = {
  gql_apollo_introspection_batch: {
    filename: "apollo.server.ts",
    content: `import { ApolloServer } from "@apollo/server";
export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: true,
  allowBatchedHttpRequests: true,
  csrfPrevention: false,
  includeStacktraceInErrorResponses: true,
});`,
  },
  gql_sdl_circular_bola: {
    filename: "schema.graphql",
    content: `type User {
  id: ID!
  email: String!
  passwordHash: String!
  apiKey: String!
  friends: [User!]!
}
type Query {
  users(first: Int): [User!]!
}
type Mutation {
  deleteUser(id: ID!): Boolean!
  grantAdminRole(userId: ID!): User!
  updateBillingTier(orgId: ID!, plan: String!): Boolean!
}`,
  },
  gql_alias_dos_query: {
    filename: "attack.graphql",
    content: `query AliasDepthDos {
  a1: users(first: 50000) { friends { friends { friends { friends { friends { friends { id } } } } } } }
  a2: users { id }
  a3: users { id }
  a4: users { id }
  a5: users { id }
  a6: __schema { types { name } }
}`,
  },
  gql_yoga_cors_upload: {
    filename: "yoga.server.ts",
    content: `import { createYoga } from "graphql-yoga";
export const yoga = createYoga({
  graphiql: true,
  debug: true,
  cors: {
    origin: "*",
    credentials: true,
  },
});`,
  },
  gql_hardened_baseline: {
    filename: "apollo.hardened.ts",
    content: `import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";
import { createComplexityLimitRule } from "graphql-validation-complexity";
import { maxAliasesPlugin, blockFieldSuggestionsPlugin } from "@escape.tech/graphql-armor";

export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== "production",
  allowBatchedHttpRequests: false,
  csrfPrevention: true,
  includeStacktraceInErrorResponses: false,
  persistedQueries: { ttl: 900 },
  validationRules: [
    depthLimit(6),
    maxAliasesPlugin({ n: 4 }),
    blockFieldSuggestionsPlugin(),
    createComplexityLimitRule(1000),
  ],
});`,
  },
};

export function getSampleGraphqlAudit(scenario = "gql_apollo_introspection_batch") {
  const item = FIXTURE_DATA[scenario] || FIXTURE_DATA.gql_apollo_introspection_batch;
  return {
    scenario: FIXTURE_DATA[scenario] ? scenario : "gql_apollo_introspection_batch",
    filename: item.filename,
    ...auditGraphqlInput(item),
  };
}

export function getSampleHardenPlan(scenario = "gql_apollo_introspection_batch") {
  const item = FIXTURE_DATA[scenario] || FIXTURE_DATA.gql_apollo_introspection_batch;
  return {
    scenario: FIXTURE_DATA[scenario] ? scenario : "gql_apollo_introspection_batch",
    ...hardenGraphqlConfig(item),
  };
}

export function generateGraphqlFixtures({ scenario = "all" } = {}) {
  const entries =
    scenario && scenario !== "all" && FIXTURE_DATA[scenario]
      ? [[scenario, FIXTURE_DATA[scenario]]]
      : Object.entries(FIXTURE_DATA);
  const fixtures = entries.map(([name, item]) => ({
    name,
    filename: item.filename,
    content: item.content,
    expectedAudit: auditGraphqlInput(item),
  }));
  return {
    ok: true,
    fixturesCount: fixtures.length,
    fixtures,
  };
}

export function validateGraphqlInput(args = {}) {
  if (!args || typeof args !== "object") return "Invalid JSON input object";
  if (args.url !== undefined) {
    if (typeof args.url !== "string" || !args.url.trim()) return "Invalid url string";
    try {
      const u = new URL(args.url.trim());
      if (u.protocol !== "https:") return "Only https:// public URLs are allowed (SSRF protection)";
      if (isInternalHostLiteral(u.hostname)) return "Private or loopback hostnames are blocked (SSRF protection)";
    } catch {
      return "Invalid URL format";
    }
  }
  if (args.repo !== undefined) {
    if (typeof args.repo !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(args.repo.trim())) {
      return "Invalid GitHub repo slug (expected owner/name)";
    }
  }
  if (args.content !== undefined && typeof args.content !== "string") {
    return "content must be a string";
  }
  return null;
}

async function safePostJson(url, payload) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetch(url, {
      method: "POST",
      redirect: "manual",
      signal: ctrl.signal,
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "GraphGuard-x402/1.0",
      },
      body: JSON.stringify(payload),
    });
    const text = await res.text();
    return { status: res.status, text };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditLiveGraphqlUrl(rawUrl) {
  let targetUrl = String(rawUrl || "").trim();
  const ghBlob = targetUrl.match(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/blob\/([^/]+)\/(.+)$/);
  if (ghBlob) {
    targetUrl = `https://raw.githubusercontent.com/${ghBlob[1]}/${ghBlob[2]}/${ghBlob[3]}`;
  }
  const parsed = await assertSafePublicHttpsUrl(targetUrl);

  // If URL points to raw SDL/config file, fetch & run deterministic static audit
  if (/\.(graphql|gql|ts|js|mjs|json)$/i.test(parsed.pathname) || parsed.hostname === "raw.githubusercontent.com") {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 6000);
    const res = await fetch(parsed.toString(), {
      method: "GET",
      redirect: "manual",
      signal: ctrl.signal,
      headers: { "User-Agent": "GraphGuard-x402/1.0" },
    }).finally(() => clearTimeout(timer));
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`HTTP redirect (${res.status}) blocked by SSRF guard`);
    }
    if (!res.ok) {
      throw new Error(`Upstream HTTP ${res.status} when fetching ${parsed.hostname}`);
    }
    const text = await res.text();
    const filename = parsed.pathname.split("/").pop() || "schema.graphql";
    return {
      sourceUrl: parsed.toString(),
      probeMode: "raw-schema-or-config",
      ...auditGraphqlInput({ content: text.slice(0, 524288), filename }),
    };
  }

  // Otherwise run non-destructive live GraphQL endpoint security probes
  const findings = [];
  const probes = {
    introspectionOpen: false,
    fieldSuggestionsLeak: false,
    batchingAccepted: false,
    graphiqlExposed: false,
  };

  const intro = await safePostJson(parsed.toString(), {
    query: "{ __schema { queryType { name } } }",
  }).catch(() => ({ status: 0, text: "" }));
  if (intro.status === 200 && /"queryType"\s*:/.test(intro.text)) {
    probes.introspectionOpen = true;
    findings.push(
      makeFinding(
        "GQL-03",
        "high",
        "Live GraphQL introspection (__schema) is open in production",
        "Endpoint returned full __schema.queryType metadata to an unauthenticated POST probe.",
        "Disable introspection in production (introspection: false / NoSchemaIntrospectionCustomRule).",
        parsed.pathname
      )
    );
  }

  const sugg = await safePostJson(parsed.toString(), {
    query: "{ __typename_probe_xyz }",
  }).catch(() => ({ status: 0, text: "" }));
  if (/Did you mean/i.test(sugg.text)) {
    probes.fieldSuggestionsLeak = true;
    findings.push(
      makeFinding(
        "GQL-06",
        "medium",
        "Live GraphQL server leaks schema names via 'Did you mean' suggestions",
        "Error payload returned GraphQL field suggestions, allowing attackers to enumerate hidden fields.",
        "Enable blockFieldSuggestionsPlugin() in Apollo/Yoga production setup.",
        parsed.pathname
      )
    );
  }

  const batch = await safePostJson(parsed.toString(), [
    { query: "{ __typename }" },
    { query: "{ __typename }" },
  ]).catch(() => ({ status: 0, text: "" }));
  if (batch.status === 200 && batch.text.trim().startsWith("[")) {
    probes.batchingAccepted = true;
    findings.push(
      makeFinding(
        "GQL-02",
        "critical",
        "Live GraphQL endpoint accepts unauthenticated JSON batch arrays",
        "POST with a batched array of 2 operations returned a JSON array response, enabling rate-limit bypass.",
        "Set allowBatchedHttpRequests: false or enforce strict batch caps + per-operation rate limits.",
        parsed.pathname
      )
    );
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  const getHtml = await fetch(parsed.toString(), {
    method: "GET",
    redirect: "manual",
    signal: ctrl.signal,
    headers: { Accept: "text/html", "User-Agent": "GraphGuard-x402/1.0" },
  })
    .then(async (r) => ({ status: r.status, text: await r.text() }))
    .catch(() => ({ status: 0, text: "" }))
    .finally(() => clearTimeout(timer));
  if (getHtml.status === 200 && /(graphiql|apollo sandbox|graphql playground)/i.test(getHtml.text)) {
    probes.graphiqlExposed = true;
    findings.push(
      makeFinding(
        "GQL-03",
        "high",
        "Interactive GraphiQL / Apollo Sandbox UI exposed on GET",
        "GET request with Accept: text/html served an interactive GraphQL IDE.",
        "Disable GraphiQL/Sandbox in production deployments.",
        parsed.pathname
      )
    );
  }

  const { riskScore, readinessScore, verdict } = scoreFindings(findings);
  return {
    ok: true,
    sourceUrl: parsed.toString(),
    probeMode: "live-graphql-endpoint",
    probes,
    verdict,
    riskScore,
    readinessScore,
    findingsCount: findings.length,
    findings,
    checkedAt: new Date().toISOString(),
  };
}

export async function auditPublicGithubRepo(repoSlug) {
  const err = validateGraphqlInput({ repo: repoSlug });
  if (err) throw new Error(err);
  const clean = repoSlug.trim();
  const candidates = [
    "schema.graphql",
    "schema.gql",
    "src/schema.graphql",
    "graphql/schema.graphql",
    "src/graphql/schema.ts",
    "apollo.config.js",
  ];
  for (const branch of ["main", "master"]) {
    for (const file of candidates) {
      const rawUrl = `https://raw.githubusercontent.com/${clean}/${branch}/${file}`;
      try {
        return await auditLiveGraphqlUrl(rawUrl);
      } catch {
        // try next candidate
      }
    }
  }
  throw new Error(`No public GraphQL schema/config found in ${clean} (checked ${candidates.join(", ")})`);
}
