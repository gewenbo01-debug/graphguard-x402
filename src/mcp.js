import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditGraphqlInput,
  auditLiveGraphqlUrl,
  getSampleGraphqlAudit,
  getSampleHardenPlan,
  hardenGraphqlConfig,
  validateGraphqlInput,
} from "./graphqlEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_graphql_schema",
    description:
      "Deterministic pre-deploy GraphQL SDL, query & Apollo/Yoga firewall: catches circular recursion DoS, alias/batch amplification, introspection leaks, CSRF off, and unprotected admin mutations.",
    annotations: {
      title: "GraphQL Schema & Server Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw .graphql SDL, GraphQL query, or Apollo/Yoga config" },
        filename: { type: "string", description: "Filename (e.g. schema.graphql, apollo.server.ts, yoga.ts)" },
        sample: { type: "boolean", description: "Return calibrated Apollo introspection + batching sample audit" },
      },
    },
  },
  {
    name: "audit_live_graphql_url",
    description:
      "SSRF-safe live HTTPS GraphQL endpoint or raw schema URL firewall: checks open __schema introspection, field-suggestion leaks, JSON batching & exposed GraphiQL with DNS-rebinding blocks.",
    annotations: {
      title: "Live HTTPS GraphQL Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", description: "Public https:// GraphQL endpoint or GitHub schema URL" },
        sample: { type: "boolean", description: "Return calibrated sample audit instead of fetching a URL" },
      },
    },
  },
  {
    name: "harden_graphql_config",
    description:
      "Audit GraphQL SDL or Apollo/Yoga server config and emit a hardened production artifact adding depthLimit(6), maxAliasesPlugin(4), @auth directives, csrfPrevention & disabled prod introspection.",
    annotations: {
      title: "GraphQL Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw GraphQL SDL or Apollo/Yoga server config" },
        filename: { type: "string", description: "Filename (default apollo.server.ts)" },
        sample: { type: "boolean", description: "Return calibrated Apollo auto-hardening plan sample" },
      },
    },
  },
  {
    name: "get_graphguard_health",
    description: "Check GraphGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "GraphGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_graphguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                runtime: "pure-node-zero-dep",
                pricingUsd: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_graphql_schema") {
      const err = validateGraphqlInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/graphql/audit-schema",
        amountAtomic: PRICING.auditSchemaAtomic,
        description: "GraphQL schema, query & server security audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleGraphqlAudit("gql_apollo_introspection_batch")
            : auditGraphqlInput({ content: args.content, filename: args.filename || "schema.graphql" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_live_graphql_url") {
      const err = validateGraphqlInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/graphql/audit-url",
        amountAtomic: PRICING.auditUrlAtomic,
        description: "Live HTTPS GraphQL URL & schema security audit ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.url
            ? getSampleGraphqlAudit("gql_sdl_circular_bola")
            : auditLiveGraphqlUrl(args.url),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_graphql_config") {
      const err = validateGraphqlInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/graphql/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic GraphQL auto-hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleHardenPlan("gql_apollo_introspection_batch")
            : hardenGraphqlConfig({ content: args.content, filename: args.filename || "apollo.server.ts" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
