import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  GRAPHGUARD_GUIDES,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateGraphqlFixtures,
  getSampleGraphqlAudit,
  getSampleHardenPlan,
} from "./graphqlEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/graphql/audit-schema`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic GraphQL SDL, query & Apollo/Yoga server config firewall: catches circular depth DoS, alias/batch amplification, introspection, and unguarded admin mutations ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditSchemaAtomic,
        "GraphQL schema, query & server security audit ($0.002 Base USDC)",
        `${baseUrl}/api/graphql/audit-schema`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/graphql/audit-url`,
      pricing: "$0.003 USDC (Base)",
      description:
        "SSRF-safe live HTTPS GraphQL endpoint & raw SDL URL firewall: checks open __schema introspection, field-suggestion leaks, JSON batching, and exposed GraphiQL ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditUrlAtomic,
        "Live HTTPS GraphQL URL & schema security audit ($0.003 Base USDC)",
        `${baseUrl}/api/graphql/audit-url`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/graphql/harden`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Auto-patch Apollo/Yoga server configs and GraphQL SDL with depthLimit(6), maxAliasesPlugin(4), @auth directives, csrfPrevention & disabled production introspection ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "Deterministic GraphQL auto-hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/graphql/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/graphql/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated GraphQL circular DoS, alias amplification, BOLA mutation & Apollo/Yoga security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated GraphQL security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/graphql/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic GraphQL, Apollo & Yoga Security Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/schema`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "GraphQL, Apollo & Yoga query-depth DoS, batching, introspection & BOLA firewall via x402 ($0.002), Streamable HTTP MCP & zero-network CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/graphql/audit-schema", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditSchemaAtomic },
        { path: "/api/graphql/audit-url", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditUrlAtomic },
        { path: "/api/graphql/harden", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenAtomic },
        { path: "/api/graphql/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleGraphqlAudit("gql_apollo_introspection_batch");
  const sampleHarden = getSampleHardenPlan("gql_apollo_introspection_batch");
  const sampleFixtures = generateGraphqlFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic GraphQL, Apollo & Yoga query-depth DoS, batching, introspection & BOLA security firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/schema, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 GraphGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/schema": {
        get: {
          operationId: "getSampleSchemaAudit",
          summary: "Free calibrated GraphQL/Apollo/Yoga security audit sample",
          security: [],
          responses: { "200": { description: "Deterministic GraphQL audit JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleGraphqlHarden",
          summary: "Free calibrated GraphQL auto-hardening plan",
          security: [],
          responses: { "200": { description: "Pre/post audit + hardened config" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleGraphqlFixtures",
          summary: "Free calibrated 5-scenario GraphQL security chaos fixtures",
          security: [],
          responses: { "200": { description: "5 chaos GraphQL configs/schemas with expected findings" } },
        },
      },
      "/api/graphql/audit-schema": {
        post: {
          operationId: "auditGraphqlSchemaPaid",
          summary: "Audit GraphQL SDL, query document, or Apollo/Yoga server config ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditSchemaAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditSchemaUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "type Mutation { deleteUser(id: ID!): Boolean! }",
                  filename: "schema.graphql",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Audit report JSON",
              content: { "application/json": { example: sampleAudit } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/graphql/audit-url": {
        post: {
          operationId: "auditGraphqlUrlPaid",
          summary: "SSRF-safe live HTTPS GraphQL endpoint or raw schema URL firewall ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditUrlAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditUrlUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    url: { type: "string", format: "uri" },
                    sample: { type: "boolean" },
                  },
                },
                example: { url: "https://raw.githubusercontent.com/gewenbo01-debug/graphguard-x402/main/README.md" },
              },
            },
          },
          responses: {
            "200": { description: "Remote GraphQL audit JSON" },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/graphql/harden": {
        post: {
          operationId: "hardenGraphqlConfigPaid",
          summary: "Auto-harden GraphQL SDL or Apollo/Yoga server config ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.hardenAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.hardenUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "new ApolloServer({ introspection: true, allowBatchedHttpRequests: true, csrfPrevention: false })",
                  filename: "apollo.server.ts",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Pre/post audit + hardened config",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/graphql/fixtures": {
        get: {
          operationId: "getGraphqlFixturesPaid",
          summary: "Generate 5 calibrated GraphQL security chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.fixturesAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.fixturesUsd), currency: "USD" },
          },
          responses: {
            "200": {
              description: "Chaos fixture bundle",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Deterministic sub-5ms GraphQL, Apollo & Yoga security firewall catching circular query-depth DoS, alias/batching amplification, exposed introspection & unguarded admin mutations.",
    "",
    "## Free Preview & Discovery",
    `- Health: ${baseUrl}/api/health`,
    `- Sample Audit: ${baseUrl}/api/sample/schema`,
    `- Sample Auto-Harden: ${baseUrl}/api/sample/harden`,
    `- Sample 5 Chaos Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- Free 2-File Sample Kit ZIP: ${baseUrl}/api/sample-kit`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- Streamable HTTP MCP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base USDC · eip155:8453)",
    `- POST ${baseUrl}/api/graphql/audit-schema ($0.002 Base USDC)`,
    `- POST ${baseUrl}/api/graphql/audit-url ($0.003 Base USDC)`,
    `- POST ${baseUrl}/api/graphql/harden ($0.003 Base USDC)`,
    `- GET ${baseUrl}/api/graphql/fixtures ($0.002 Base USDC)`,
    "",
    "## Guides",
    ...GRAPHGUARD_GUIDES.map((g) => `- [${g.title}](${baseUrl}/guides/${g.slug})`),
    "",
    "## Self-Host MIT Kit & Bundle",
    `- $19 GraphGuard Hardening Kit (6 MIT files): ${baseUrl}/#kit`,
    `- $59 Sovereign AI All-Kit Bundle: ${HUB_URL}`,
    `- Settlement Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
