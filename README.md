# GraphGuard x402 · Deterministic GraphQL, Apollo & Yoga Security Firewall

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-graphguard-x402-71fda89e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-graphguard-x402-71fda89e)

Zero-dependency `<5ms` firewall catching circular GraphQL query-depth DoS, alias/batching amplification, exposed production introspection & GraphiQL, field-suggestion leaks, and unguarded admin/billing mutations (`BOLA`/`BFLA`).

## Links

- **Live:** [graphguard.psyverse.fun](https://graphguard.psyverse.fun)
- **MCP Endpoint:** `https://graphguard.psyverse.fun/mcp`
- **All-91-Kit Bundle:** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Sovereign Settlement:** [psyverse.fun/payment](https://psyverse.fun/payment)
- **GitHub:** [github.com/gewenbo01-debug/graphguard-x402](https://github.com/gewenbo01-debug/graphguard-x402)

## CLI & Local stdio MCP

```bash
npx -y github:gewenbo01-debug/graphguard-x402 --audit --sample
npx -y github:gewenbo01-debug/graphguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/graphguard-x402 --harden --sample
npx -y github:gewenbo01-debug/graphguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC · `eip155:8453`)

- `POST /api/graphql/audit-schema` (`$0.002`) — Deterministic GraphQL SDL, query & Apollo/Yoga config firewall
- `POST /api/graphql/audit-url` (`$0.003`) — SSRF-safe live HTTPS GraphQL endpoint & raw schema probe
- `POST /api/graphql/harden` (`$0.003`) — Auto-hardening patcher for Apollo/Yoga & SDL `@auth` directives
- `GET /api/graphql/fixtures` (`$0.002`) — 5 calibrated GraphQL security chaos fixtures

## Part of [Psyverse](https://psyverse.fun)
