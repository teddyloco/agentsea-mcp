# AgentSea MCP Gateway (`@agentsea/mcp-gateway`)

Dual-Mode Open-Core MCP Tool & Skill Capability Gateway by **AgentSea** (`https://mcp.agentsea.space`), built under Apache-2.0 with `ai-sdlc` (`AGS-BA` + `AGS-Builder` + Deterministic Layers + Armor).

- **Mode A (Personal / Solo Free Self-Host):** `AUTH_MODE=personal` (constant-time SHA-256 PAT) or `AUTH_MODE=disabled` (loopback-only), zero external OAuth required, 1-command Node/Docker startup.
- **Mode B (Hosted Multi-User & Monetization):** `AUTH_MODE=required` (OAuth 2.1 JWKS RFC 9728/8707), strict tenant isolation, tiered plan quotas (`free` / `pro` / `team`), and Paid Skill Kit leases (`900s`).
- **Coexists with `ags-gateway-shield`:** `ags-gateway-shield` routes LLM model inference; `@agentsea/mcp-gateway` routes MCP tools, skills, federation, quarantine, approvals, jobs, webhooks, and artifacts, with a read-only `shield_quota_status` bridge.

## Architecture

- `packages/core` — `@agentsea/mcp-gateway`: domain modules, Streamable HTTP MCP transport, Skills over MCP, MCP-over-MCP Federation + SHA-256 Quarantine, AES-256-GCM Vault, SSRF guard, Policy/Approvals/SoD, BM25 Discovery, Durable Jobs, Outbox Webhooks, FS Artifacts, Observability, REST `/api/v1/*`.
- `packages/console` — `@agentsea/mcp-console`: static Preact SPA (`--ags-*`, `AS` monogram, EN/VI, zero CDN, strict CSP).
- `apps/node` — `@agentsea/mcp-gateway-node`: Node.js >=22.13 runtime entrypoint + Docker non-root packaging.
- `test/conformance` — protocol, dual-mode, isolation, and 3-mutant security verification suite.
- `docs/mcp-gateway/` — `AGS-BA` SRS/Flow/Wireframe/Prototype/API-Map/UserStories/Data-Model, `TECH-SPEC.md`, `PLAN-10-WORKERS.md`, `LAYERS.md`, and `armor/`.

## License

Apache License 2.0 — see [LICENSE](./LICENSE), [NOTICE](./NOTICE), and [TRADEMARKS.md](./TRADEMARKS.md).
