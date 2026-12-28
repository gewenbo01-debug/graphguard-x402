import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_PATH = path.join(__dirname, "graphqlEngine.js");

export function buildGraphGuardKitFiles() {
  const engineCode = fs.readFileSync(ENGINE_PATH, "utf8");
  return [
    { name: "graphqlEngine.js", content: engineCode },
    {
      name: "apollo-hardened.ts",
      content: `import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";
import { createComplexityLimitRule } from "graphql-validation-complexity";

export function createHardenedApolloServer(typeDefs: string, resolvers: Record<string, unknown>) {
  const isProd = process.env.NODE_ENV === "production";
  return new ApolloServer({
    typeDefs,
    resolvers,
    introspection: !isProd,
    allowBatchedHttpRequests: false,
    csrfPrevention: true,
    includeStacktraceInErrorResponses: !isProd,
    persistedQueries: { ttl: 900 },
    validationRules: [depthLimit(6), createComplexityLimitRule(1000)],
  });
}
`,
    },
    {
      name: "yoga-armor-plugin.ts",
      content: `import { createYoga } from "graphql-yoga";
import { EnvelopArmorPlugin } from "@escape.tech/graphql-armor";

export function createHardenedYoga(schema: unknown, allowedOrigins: string[]) {
  const isProd = process.env.NODE_ENV === "production";
  return createYoga({
    schema: schema as never,
    graphiql: !isProd,
    maskedErrors: isProd,
    cors: {
      origin: allowedOrigins,
      credentials: true,
      methods: ["POST", "OPTIONS"],
    },
    plugins: [
      EnvelopArmorPlugin({
        maxDepth: { n: 6 },
        maxAliases: { n: 4 },
        maxTokens: { n: 1000 },
        blockFieldSuggestions: { enabled: true },
        costLimit: { maxCost: 1000 },
      }),
    ],
  });
}
`,
    },
    {
      name: "schema-hardened-directives.graphql",
      content: `enum Role {
  USER
  ADMIN
}

directive @auth(requires: Role = USER) on FIELD_DEFINITION | OBJECT
directive @maxDepth(limit: Int = 6) on QUERY | OBJECT
directive @cost(weight: Int = 1) on FIELD_DEFINITION

input PageInput {
  first: Int = 20
  after: String
}

type Query {
  health: String!
}

type Mutation {
  deleteUser(id: ID!): Boolean! @auth(requires: ADMIN)
  updateBillingTier(orgId: ID!, plan: String!): Boolean! @auth(requires: ADMIN)
}
`,
    },
    {
      name: "ci-graphguard-gate.yml",
      content: `name: GraphGuard Security Gate
on: [push, pull_request]
jobs:
  graphguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/graphguard-x402 --scan-dir .
`,
    },
    {
      name: "README.md",
      content: `# GraphGuard Hardening Kit (MIT)

Self-hosted zero-dependency GraphQL security firewall + hardened Apollo/Yoga/SDL templates.

## Quickstart

\`\`\`bash
npx -y github:gewenbo01-debug/graphguard-x402 --audit schema.graphql
npx -y github:gewenbo01-debug/graphguard-x402 --harden apollo.server.ts
npx -y github:gewenbo01-debug/graphguard-x402 --scan-dir .
\`\`\`

More tools: https://sovereign-ai.psyverse.fun
`,
    },
  ];
}

export function buildSampleKitFiles() {
  const full = buildGraphGuardKitFiles();
  return [full[3], full[5]];
}
