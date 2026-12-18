# AgentSea MCP Gateway — SPEC.md

**Architecture:** Apache-2.0 dual-mode gateway, `@agentsea/mcp-gateway`, deployed at `https://mcp.agentsea.space`.

| Component | Decision |
|---|---|
| Runtime | Node.js ≥22.13, TypeScript 5, ESM, pnpm |
| Backend | Hono, Zod 4, `jose`, SQLite WAL |
| Console | Preact, esbuild, local AgentSea assets |
| Personal | Hashed PAT or loopback-only disabled authentication |
| Hosted | OAuth 2.1, RFC 9728/8707, isolated tenants |
| Monetization | Free/Pro/Team quotas, signed Skill Kit leases refreshed every 900 seconds |
| Security | AES-256-GCM, SSRF protection, tool quarantine, scope separation, single-use approvals |
| Deployment | Non-root Docker, Caddy TLS, Cloudflare |
| Release gate | Vitest, protocol conformance, three security mutants killed |

**Protocol constraint:** Treat `2026-07-28` as an unverified compatibility target until its authoritative specification and conformance fixtures are available. Never advertise unimplemented protocol versions.

## Personal deployment

```bash
AUTH_MODE=disabled HOST=127.0.0.1 pnpm start
```

```bash
docker compose up --build
```

## Hosted deployment

```bash
AUTH_MODE=required \
PUBLIC_BASE_URL=https://mcp.agentsea.space \
KIT_SKILLS_ENABLED=true \
docker compose --env-file .env.production up -d --build
```

## Mandatory release gates

```bash
pnpm install --frozen-lockfile
pnpm -r typecheck
pnpm -r build
pnpm exec vitest run
pnpm test:conformance
pnpm test:security-mutants
curl --fail https://mcp.agentsea.space/healthz
```

**Release decision:** Block deployment unless tenant isolation, approval replay prevention, and tool-quarantine bypass mutants are all detected.