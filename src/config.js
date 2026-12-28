export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/graphguard-x402";
export const SERVICE_NAME = "GraphGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://graphguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/graphguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/graphguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/graphguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "graphguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditSchemaUsd: 0.002,
  auditSchemaAtomic: "2000",
  auditUrlUsd: 0.003,
  auditUrlAtomic: "3000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "schema", scenario: "gql_apollo_introspection_batch", label: "Apollo v4 Introspection + Batching + CSRF Off (BLOCK)" },
  { mode: "schema", scenario: "gql_sdl_circular_bola", label: "SDL Circular Recursion + Unguarded Admin Mutations + PII (BLOCK)" },
  { mode: "schema", scenario: "gql_alias_dos_query", label: "9-Level Depth + 8 Aliases + first:50000 DoS Query (BLOCK)" },
  { mode: "schema", scenario: "gql_yoga_cors_upload", label: "Yoga GraphiQL + Wildcard Credentials CORS + Upload SSRF (BLOCK)" },
  { mode: "schema", scenario: "gql_hardened_baseline", label: "Hardened Apollo + Auth Directives + Depth/Cost Cap (ALLOW)" },
  { mode: "harden", scenario: "gql_apollo_introspection_batch", label: "Auto-Harden Vulnerable Apollo Server Config to Production" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 GraphQL / Apollo / Yoga Security Chaos Fixtures" },
];

export const GRAPHGUARD_GUIDES = [
  {
    slug: "graphql-query-depth-circular-dos",
    title: "Stop GraphQL Circular Query-Depth DoS Before One 1KB Request Crashes Your API",
    description:
      "Deterministic GraphQL SDL & query depth analyzer catching unbounded self-referencing types (User.friends) and depth > 6 operations in <5ms.",
    summary:
      "Circular GraphQL object types like User -> friends: [User] let attackers craft a 10-level nested query in 400 bytes that triggers millions of resolver calls and $5,000+ serverless spikes.",
    competitor: "graphql-codegen / SDL syntax parser",
    competitorRule:
      "Standard GraphQL schema parsers and codegen compile circular types cleanly and exit 0 with zero depth-limit or complexity budget warnings.",
    pitfalls: [
      "Exposing recursive relations (User.friends, Order.parent, Comment.replies) without a max depthLimit(6) plugin.",
      "Allowing unbounded list arguments like first: 50000 or limit: 999999 without server-side pagination caps.",
      "Omitting query cost / complexity analysis so nested list fields multiply database fan-out exponentially.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic AST/SDL scanner", "Runtime APM spike after outage"],
      ["Exploit Rules", "Circular recursion, depth > 6, unbounded pagination, cost cap", "Syntax validation only"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$300+/mo API gateway WAF"],
    ],
    faqs: [
      {
        q: "How does a GraphQL circular query crash a production server?",
        a: "When types reference each other (e.g., User -> posts -> author -> posts), a tiny nested query forces exponential resolver execution and exhausts database connections or memory.",
      },
      {
        q: "Why does GraphQL schema compilation not catch depth DoS?",
        a: "Self-referential types are valid GraphQL SDL by design. Without explicit validationRules like depthLimit(6) and complexity limits, schemas stay vulnerable.",
      },
      {
        q: "What maximum query depth does GraphGuard recommend?",
        a: "Production APIs should enforce a depth limit of 5 to 6 levels and cap list pagination arguments at <= 100 items.",
      },
      {
        q: "Can GraphGuard auto-patch Apollo or Yoga server configs?",
        a: "Yes. Call POST /api/graphql/harden or run graphguard-x402 --harden to inject depthLimit(6), complexity budgets, and introspection guards.",
      },
      {
        q: "Does GraphGuard store uploaded GraphQL schemas or queries?",
        a: "No. All evaluations run in stateless memory in under 5ms with zero database logging.",
      },
    ],
  },
  {
    slug: "graphql-alias-batching-brute-force",
    title: "Block GraphQL Alias Amplification & Array Batching OTP Brute-Force Attacks",
    description:
      "Detect allowBatchedHttpRequests: true, missing batch size caps, and multi-alias amplification queries bypassing HTTP rate limits.",
    summary:
      "Sending 500 aliases (a1: login(...), a2: login(...)) or a batched JSON array inside a single HTTP POST bypasses IP rate limiters and lets attackers brute-force OTPs or drain DB CPU.",
    competitor: "Nginx / Cloudflare HTTP req/sec rate limit",
    competitorRule:
      "HTTP-layer rate limiters count one GraphQL POST as 1 request even when the payload bundles 200 batched operations or 500 field aliases.",
    pitfalls: [
      "Enabling allowBatchedHttpRequests: true in Apollo Server without strict batch length caps and per-operation rate limits.",
      "Allowing unlimited aliases per query document so attackers enumerate records or brute-force credentials in one request.",
      "Returning detailed timing or field errors across batched operations for credential oracle attacks.",
    ],
    rows: [
      ["Batching & Alias Guard", "Flags allowBatchedHttpRequests, JSON batch arrays & alias >= 5", "Blind HTTP request counter"],
      ["Live Endpoint Probe", "Safely tests live HTTPS endpoints for batch array acceptance", "Manual Burp Suite replay"],
      ["CI Integration", "Zero-dep Node CLI exits non-zero on BLOCK", "Post-breach incident review"],
    ],
    faqs: [
      {
        q: "What is a GraphQL alias amplification attack?",
        a: "An attacker aliases the same expensive field or login mutation hundreds of times inside one GraphQL query, multiplying backend work while appearing as a single HTTP request.",
      },
      {
        q: "Why is Apollo allowBatchedHttpRequests: true dangerous?",
        a: "Without per-operation cost accounting and strict batch caps, array batching allows attackers to execute dozens of mutations in a single HTTP POST.",
      },
      {
        q: "Can GraphGuard test a live GraphQL URL safely?",
        a: "Yes. POST /api/graphql/audit-url runs SSRF-guarded, read-only __typename batch probes without mutating any data.",
      },
      {
        q: "How much does GraphGuard cost?",
        a: "Static schema/config audits cost $0.002 Base USDC; live URL probes cost $0.003 Base USDC; the 6-file MIT kit is $19 one-time.",
      },
      {
        q: "Can AI coding agents run GraphGuard via MCP?",
        a: "Yes. Connect to https://graphguard.psyverse.fun/mcp or npx -y github:gewenbo01-debug/graphguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "graphql-introspection-field-suggestions-leak",
    title: "Disable Production GraphQL Introspection, GraphiQL & 'Did You Mean' Schema Leaks",
    description:
      "Catch introspection: true, exposed GraphiQL/Sandbox UIs, stack trace leaks, and field-suggestion oracles before attackers map private mutations.",
    summary:
      "Even when introspection is disabled, GraphQL engines often leak hidden admin fields via 'Did you mean adminSecret?' error suggestions and expose full internal schemas via GraphiQL or stack traces.",
    competitor: "Manual curl __schema check",
    competitorRule:
      "Checking only __schema misses GraphiQL UI exposure, includeStacktraceInErrorResponses: true, and 'Did you mean' field-suggestion enumeration.",
    pitfalls: [
      "Leaving introspection: true or graphiql: true enabled when NODE_ENV is not strictly checked.",
      "Exposing includeStacktraceInErrorResponses: true or debug: true in Apollo/Yoga production configs.",
      "Forgetting to disable GraphQL field suggestions so attackers brute-force internal field names via error messages.",
    ],
    rows: [
      ["Info-Leak Checks", "Introspection, GraphiQL, field suggestions, stack traces", "Single __schema check only"],
      ["Static + Live", "Scans server config files AND probes live HTTPS endpoints", "Requires manual curl scripting"],
      ["Auto-Patch", "POST /api/graphql/harden injects production guards", "Manual framework docs search"],
    ],
    faqs: [
      {
        q: "How do attackers map a GraphQL API when introspection is off?",
        a: "They send misspelled field names and read GraphQL's default 'Did you mean ...?' error suggestions to reconstruct hidden queries and mutations.",
      },
      {
        q: "Does GraphGuard check for field-suggestion leaks on live servers?",
        a: "Yes. POST /api/graphql/audit-url sends a non-existent probe field and flags if the server responds with suggestion hints.",
      },
      {
        q: "Should GraphiQL or Apollo Sandbox ever run in production?",
        a: "No. Interactive GraphQL IDEs should be gated behind development environments or authenticated internal networks.",
      },
      {
        q: "What is includeStacktraceInErrorResponses in Apollo Server?",
        a: "When true, Apollo returns internal file paths, resolver names, and dependency versions in error extensions.",
      },
      {
        q: "Does GraphGuard support Hasura, Yoga, and Apollo?",
        a: "Yes. Rules cover standard SDL, query documents, Apollo Server, GraphQL Yoga, and Express/Fastify GraphQL configs.",
      },
    ],
  },
  {
    slug: "graphql-bola-unprotected-admin-mutations",
    title: "Catch Unprotected GraphQL Admin Mutations & BOLA/BFLA Before Data Leaks",
    description:
      "Flag deleteUser, grantAdmin, updateBilling, and API key mutations missing @auth/@hasRole directives plus exposed PII fields in GraphQL SDL.",
    summary:
      "Broken Object/Function Level Authorization (BOLA/BFLA) is the #1 GraphQL breach vector: a single unguarded admin or billing mutation in type Mutation lets authenticated users escalate privileges.",
    competitor: "GraphQL schema syntax linter",
    competitorRule:
      "Schema linters check field naming conventions while passing unguarded deleteUser, setRole, or updateBilling mutations with zero authorization directives.",
    pitfalls: [
      "Defining privileged mutations (delete*, grant*, setRole, updateBilling, resetPassword) without @auth or @requireAuth directives.",
      "Exposing passwordHash, apiKey, secretToken, or ssn fields directly on public User types.",
      "Relying on frontend UI hiding instead of schema-level authorization directives and resolver context checks.",
    ],
    rows: [
      ["Authz Audit", "Detects unguarded admin/billing/delete mutations & PII fields", "Naming-style linter only"],
      ["Auto-Directive", "Injects @auth(requires: ADMIN) directive scaffolding", "Manual SDL annotation"],
      ["All-91 Bundle", "All 91 self-hosted kits for $59 (save $1,870)", "Separate SaaS tools"],
    ],
    faqs: [
      {
        q: "What is BFLA in GraphQL?",
        a: "Broken Function Level Authorization occurs when sensitive admin, billing, or user-deletion mutations can be invoked by low-privilege or unauthenticated callers.",
      },
      {
        q: "Which mutation names does GraphGuard flag automatically?",
        a: "Privileged operations matching admin, role, permission, billing, refund, transfer, delete, purge, token, or secret without an @auth/@hasRole/@requireAuth directive.",
      },
      {
        q: "Which PII and secret fields does GraphGuard check on object types?",
        a: "Fields such as passwordHash, apiKey, secretKey, refreshToken, privateKey, and ssn exposed without auth directives.",
      },
      {
        q: "Can I run GraphGuard across a whole repository in CI?",
        a: "Yes. Run npx -y github:gewenbo01-debug/graphguard-x402 --scan-dir . in GitHub Actions.",
      },
      {
        q: "How do I unlock the $19 MIT self-hosted kit?",
        a: "Verify >= $19 USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism (or PayPal $19) to download the 6-file ZIP immediately.",
      },
    ],
  },
  {
    slug: "graphql-csrf-cors-ssrf-production-checklist",
    title: "Harden GraphQL CSRF Prevention, Wildcard Credentials CORS & Upload/URL SSRF",
    description:
      "Pre-deploy checklist blocking csrfPrevention: false, Access-Control-Allow-Origin: * with credentials, and unvalidated URL/Upload scalars.",
    summary:
      "Disabling csrfPrevention or pairing wildcard CORS with credentials allows cross-site GraphQL mutations from malicious pages, while unvalidated url/webhook inputs open SSRF tunnels.",
    competitor: "Manual framework middleware review",
    competitorRule:
      "Framework defaults vary wildly between Apollo, Yoga, and custom Express setups, leaving csrfPrevention: false or wildcard credentialed CORS unnoticed in PRs.",
    pitfalls: [
      "Setting csrfPrevention: false in Apollo Server allows simple cross-site GET/form-encoded GraphQL preflight bypasses.",
      "Combining origin: '*' with credentials: true leaks authenticated GraphQL session responses across origins.",
      "Accepting url/callbackUrl/webhookUrl or scalar Upload without host allowlists and file size limits.",
    ],
    rows: [
      ["CSRF & CORS", "Checks csrfPrevention, GET mutations & wildcard+credentials CORS", "Browser error trial-and-error"],
      ["SSRF & Upload", "Flags unguarded url/webhook arguments & scalar Upload", "No schema-level input check"],
      ["MCP + x402", "Official MCP Registry & Base USDC x402 ($0.002)", "Manual checklist"],
    ],
    faqs: [
      {
        q: "Why does Apollo Server have csrfPrevention?",
        a: "CSRF prevention rejects simple content-type and GET GraphQL requests unless an explicit preflight header like x-apollo-operation-name is present.",
      },
      {
        q: "Why is wildcard CORS with credentials dangerous for GraphQL?",
        a: "Reflecting origins or using * with credentials: true lets third-party sites issue authenticated queries and read user data.",
      },
      {
        q: "How does GraphGuard prevent SSRF in its own live URL scanner?",
        a: "It enforces HTTPS-only public URLs, blocks localhost/127.0.0.1/169.254.169.254/RFC1918 IPs, validates DNS records against DNS rebinding, and disables redirects.",
      },
      {
        q: "Where can autonomous AI agents discover GraphGuard?",
        a: "Via Official MCP Registry (io.github.gewenbo01-debug/graphguard-x402), x402scan, PayAPI Market, and https://graphguard.psyverse.fun/.well-known/x402.json.",
      },
      {
        q: "What is included in the $19 GraphGuard Kit?",
        a: "Six MIT zero-dependency files: graphqlEngine.js, apollo-hardened.ts, yoga-armor-plugin.ts, schema-hardened-directives.graphql, ci-graphguard-gate.yml, and README.md.",
      },
    ],
  },
];
