import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditGraphqlInput,
  generateGraphqlFixtures,
  getSampleGraphqlAudit,
  hardenGraphqlConfig,
  validateGraphqlInput,
} from "../src/graphqlEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks across Apollo, SDL, Query DoS, Yoga, and hardened baseline
const apolloAudit = getSampleGraphqlAudit("gql_apollo_introspection_batch");
assert.equal(apolloAudit.verdict, "BLOCK");
assert.equal(apolloAudit.kind, "server-config");
assert.ok(apolloAudit.findings.some((f) => f.ruleId === "GQL-01"));
assert.ok(apolloAudit.findings.some((f) => f.ruleId === "GQL-02"));
assert.ok(apolloAudit.findings.some((f) => f.ruleId === "GQL-03"));
assert.ok(apolloAudit.findings.some((f) => f.ruleId === "GQL-07"));

const sdlAudit = getSampleGraphqlAudit("gql_sdl_circular_bola");
assert.equal(sdlAudit.verdict, "BLOCK");
assert.equal(sdlAudit.kind, "sdl");
assert.ok(sdlAudit.findings.some((f) => f.ruleId === "GQL-01"));
assert.ok(sdlAudit.findings.some((f) => f.ruleId === "GQL-04"));
assert.ok(sdlAudit.findings.some((f) => f.ruleId === "GQL-05"));
assert.ok(sdlAudit.findings.some((f) => f.ruleId === "GQL-10"));

const queryAudit = getSampleGraphqlAudit("gql_alias_dos_query");
assert.equal(queryAudit.verdict, "BLOCK");
assert.equal(queryAudit.kind, "query");
assert.ok(queryAudit.findings.some((f) => f.ruleId === "GQL-01"));
assert.ok(queryAudit.findings.some((f) => f.ruleId === "GQL-02"));
assert.ok(queryAudit.findings.some((f) => f.ruleId === "GQL-03"));
assert.ok(queryAudit.findings.some((f) => f.ruleId === "GQL-05"));

const yogaAudit = getSampleGraphqlAudit("gql_yoga_cors_upload");
assert.equal(yogaAudit.verdict, "BLOCK");
assert.ok(yogaAudit.findings.some((f) => f.ruleId === "GQL-03"));
assert.ok(yogaAudit.findings.some((f) => f.ruleId === "GQL-07"));

const cleanAudit = getSampleGraphqlAudit("gql_hardened_baseline");
assert.equal(cleanAudit.verdict, "ALLOW");
assert.equal(cleanAudit.riskScore, 0);
assert.equal(cleanAudit.readinessScore, 100);

const hardenedServer = hardenGraphqlConfig({
  content: "new ApolloServer({ introspection: true, allowBatchedHttpRequests: true, csrfPrevention: false, includeStacktraceInErrorResponses: true });",
  filename: "apollo.server.ts",
});
assert.ok(hardenedServer.hardenedContent.includes("allowBatchedHttpRequests: false"));
assert.ok(hardenedServer.hardenedContent.includes("csrfPrevention: true"));
assert.ok(hardenedServer.postAudit.readinessScore > hardenedServer.preAudit.readinessScore);

const hardenedSdl = hardenGraphqlConfig({
  content: "type Mutation {\n  deleteUser(id: ID!): Boolean!\n}",
  filename: "schema.graphql",
});
assert.ok(hardenedSdl.hardenedContent.includes("@auth(requires: ADMIN)"));
assert.ok(hardenedSdl.postAudit.readinessScore > hardenedSdl.preAudit.readinessScore);

const fixtures = generateGraphqlFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 5);

assert.ok(validateGraphqlInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateGraphqlInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(validateGraphqlInput({ repo: "gewenbo01-debug/graphguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt verification
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19000000).toString(16).padStart(64, "0"),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  const getPaths = [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/schema",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/graphql-query-depth-circular-dos",
  ];
  for (const p of getPaths) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed with ${r.status}`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed with ${hr.status}`);
  }

  const paidRoutes = [
    ["POST", "/api/graphql/audit-schema"],
    ["POST", "/api/graphql/audit-url"],
    ["POST", "/api/graphql/harden"],
    ["GET", "/api/graphql/fixtures"],
  ];
  for (const [method, p] of paidRoutes) {
    const r = await fetch(`${base}${p}`, { method });
    assert.equal(r.status, 402, `${method} ${p} expected 402, got ${r.status}`);
    assert.ok(r.headers.get("payment-required"), `${p} missing PAYMENT-REQUIRED header`);
    const body = await r.json();
    assert.equal(body.x402Version, 2);
    assert.ok(body.extensions?.bazaar?.discoverable);
  }

  const previewRes = await fetch(`${base}/api/preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content: "type Mutation { deleteUser(id: ID!): Boolean! }", filename: "schema.graphql" }),
  });
  assert.equal(previewRes.status, 200);
  const previewJson = await previewRes.json();
  assert.equal(previewJson.verdict, "BLOCK");

  const mcpInit = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  });
  assert.equal(mcpInit.status, 200);
  const mcpToolsRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
  });
  const mcpTools = await mcpToolsRes.json();
  assert.equal(mcpTools.result.tools.length, 4);
  assert.ok(mcpTools.result.tools.every((t) => t.annotations?.readOnlyHint === true));
} finally {
  server.close();
}

// 4. CLI stdio & sample audit smoke test
const cliAudit = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], {
  encoding: "utf8",
});
assert.equal(cliAudit.status, 0);
assert.equal(JSON.parse(cliAudit.stdout).verdict, "BLOCK");

const cliStdio = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })}\n`,
  encoding: "utf8",
});
assert.equal(cliStdio.status, 0);
assert.equal(JSON.parse(cliStdio.stdout.trim()).result.tools.length, 4);

console.log("All GraphGuard x402 tests passed!");
