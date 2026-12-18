# PLAN-10-WORKERS — MCP Gateway

**Package:** `@agentsea/mcp-gateway` · **Origin:** `https://mcp.agentsea.space`
**Host:** `vps-cloud` · **Parallelism:** 10 worktrees / 10 agents / zero file overlap
**Model:** `gemini-4-neon-xhigh` · **Coordinator:** `W-MERGE`

## 1. Execution contract

- Freeze baseline, factory signatures, schema and acceptance IDs before dispatch.
- All workers branch from the same immutable commit.
- Ownership is exclusive; unlisted files are read-only.
- No cross-worker edits, shared barrels, dependency changes or lockfile updates.
- Inject foreign dependencies through typed ports; use local test doubles.
- No worker merges, rebases, deploys or modifies another worktree.
- W-MERGE owns shared contracts, dependency manifests and final composition.
- BR/E identifiers below are plan-local; reconcile against BA audit before dispatch.

## 2. Worktree bootstrap

Run on `vps-cloud` from the canonical repository root:

```bash
set -euo pipefail
BASE=$(git rev-parse HEAD)
ROOT="$HOME/worktrees/mcp-gateway"
mkdir -p "$ROOT"
for n in $(seq -w 1 10); do
  git worktree add -b "mcp/w$n" "$ROOT/W$n" "$BASE"
done
git worktree add -b mcp/merge "$ROOT/W-MERGE" "$BASE"
```

Launch one agent per worktree, assigning its matching section as task:

```bash
for n in $(seq -w 1 10); do
  tmux new-session -d -s "mcp-W$n" \
    -c "$ROOT/W$n" \
    'agy-worker --mode code --model gemini-4-neon-xhigh'
done
```

## 3. Frozen shared contracts — W-MERGE only

`packages/core/src/contracts.ts`:

```ts
export type TenantId = string;
export type Principal = {
  tenantId: TenantId;
  subject: string;
  roles: readonly string[];
};
export type Context = {
  principal: Principal;
  traceId: string;
  signal: AbortSignal;
};
export type Decision = "allow" | "deny" | "approve";
export type Clock = { now(): number }; // Unix milliseconds
export type Db = {
  run(sql: string, ...args: unknown[]): { changes: number };
  get<T>(sql: string, ...args: unknown[]): T | undefined;
  all<T>(sql: string, ...args: unknown[]): T[];
  transaction<T>(fn: () => T): T;
};
export type Deps = {
  db: Db;
  clock: Clock;
  id: () => string;
};
export type Handler = (request: Request) => Promise<Response>;
```

- Factory convention: `createX(deps: Deps & XPorts): X`.
- Each owner exports its own `XPorts` and `X` interfaces.
- Pure utilities may omit `Deps`; no module-level mutable state.
- Tenant-scoped queries mandatory; timestamps UTC Unix milliseconds.
- Error envelope: `{ code, message, traceId }`; never expose secrets.
- Paths below are repository-relative; braces expand to exact filenames.
- Run all Vitest commands from repository root.

## 4. SQLite baseline — W01 only

`packages/core/src/store/schema.ts` owns all DDL and migrations.

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS gateway_records (
  tenant_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  id TEXT NOT NULL,
  body TEXT NOT NULL CHECK(json_valid(body)),
  version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
  expires_at INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, kind, id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_gateway_expiry
ON gateway_records(kind, expires_at);

CREATE TABLE IF NOT EXISTS approvals (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  requester TEXT NOT NULL,
  approver TEXT NOT NULL,
  action_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CHECK(requester <> approver),
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS work_queue (
  tenant_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('job','outbox')),
  id TEXT NOT NULL,
  payload TEXT NOT NULL CHECK(json_valid(payload)),
  state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  available_at INTEGER NOT NULL,
  lease_until INTEGER,
  lease_token TEXT,
  PRIMARY KEY (tenant_id, kind, id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_work_ready
ON work_queue(kind, state, available_at);
```

- Record kinds: `identity`, `vault`, `skill`, `skill_version`, `lease`,
  `upstream`, `fingerprint`, `policy`, `quota`, `artifact`, `audit`,
  `trace`, `usage`, `attention`.
- W01 freezes migration version and SQL fixtures before parallel execution.

## 5. Parallel worker slices

### W01 — Foundation / Auth / Persistence

- **Files:** `packages/core/src/config/{index,env,validate}.ts`
- **Files:** `packages/core/src/auth/{index,identity,apikey,session}.ts`
- **Files:** `packages/core/src/store/schema.ts`
- **Tests:** `packages/core/test/w01-{config,auth,schema}.test.ts`
- **Exports:** `createConfig`, `createAuth`, `createSchemaMigrator`.
- **BR01–03:** validated configuration, tenant identity, durable bootstrap.
- **E01–03:** invalid environment, revoked credentials, repeated migration.
- **Test:** `pnpm exec vitest run packages/core/test/w01-*.test.ts`
- **DoD:** fail-closed auth; hashed keys; isolated tenants; idempotent migrations.

### W02 — Security primitives

- **Files:** `packages/core/src/security/{index,vault,ssrf,schema}.ts`
- **Tests:** `packages/core/test/w02-{vault,ssrf,schema}.test.ts`
- **Exports:** `createVault`, `createSsrfGuard`, `createSchemaValidator`.
- **BR04–06:** AES-256-GCM vault, outbound URL guard, bounded schema validation.
- **E04–06:** tampered ciphertext, private-address redirects, unsafe regex.
- **Test:** `pnpm exec vitest run packages/core/test/w02-*.test.ts`
- **DoD:** unique 96-bit IV; tenant-bound AAD; authenticated decryption.
- Validate DNS at connection and redirects; reject unsafe patterns and excessive depth.

### W03 — MCP transport / Public landing

- **Files:** `packages/core/src/protocol/{index,http,jsonrpc,session,hardening}.ts`
- **Files:** `packages/core/src/landing/{index,html,styles,logo,llms}.ts`
- **Tests:** `packages/core/test/w03-{http,hardening,landing}.test.ts`
- **Exports:** `createMcpHandler`, `createHardening`, `createLandingHandler`.
- **BR07–09:** Streamable HTTP, transport hardening, `/` and `/llms.txt`.
- **E07–09:** invalid JSON-RPC, hostile Origin, expired session.
- **Test:** `pnpm exec vitest run packages/core/test/w03-*.test.ts`
- **DoD:** initialization, negotiation, POST/GET/DELETE semantics and size limits.
- AgentSea `--ags-*` tokens, original inline SVG, accessible responsive landing.

### W04 — Skills / Library / Paid Kit

- **Files:** `packages/core/src/skills/{index,registry,builtins,library,lease,mcp}.ts`
- **Tests:** `packages/core/test/w04-{skills,library,lease}.test.ts`
- **Exports:** `createSkillRegistry`, `createBuiltins`, `createSkillLibrary`, `createKitLease`.
- **BR10–12:** MCP skill discovery/execution, version rollback, paid entitlement.
- **E10–12:** unknown skill, missing rollback version, expired entitlement.
- **Test:** `pnpm exec vitest run packages/core/test/w04-*.test.ts`
- **DoD:** deterministic built-ins; retain latest three versions; atomic rollback.
- Enforce 900-second tenant-bound Paid Kit lease using injected clock.

### W05 — Upstream federation

- **Files:** `packages/core/src/federation/{index,client,catalog,fingerprint,quarantine,profiles}.ts`
- **Tests:** `packages/core/test/w05-{federation,fingerprint,profiles}.test.ts`
- **Exports:** `createFederation`, `createFingerprint`, `createQuarantine`, `createExposureProfiles`.
- **BR13–15:** upstream aggregation, SHA-256 tool identity, three exposure profiles.
- **E13–15:** upstream timeout, changed tool schema, unauthorized exposure.
- **Test:** `pnpm exec vitest run packages/core/test/w05-*.test.ts`
- **DoD:** canonical fingerprints; quarantine changed tools until explicit review.
- Profiles `minimal`, `curated`, `full`; none bypass quarantine or governance.

### W06 — Governance / Approvals / Limits

- **Files:** `packages/core/src/governance/{index,policy,approval,sod,limiter}.ts`
- **Tests:** `packages/core/test/w06-{policy,approval,sod,limiter}.test.ts`
- **Exports:** `createPolicyEngine`, `createApprovalStore`, `createWriteGuard`, `createRateLimiter`.
- **BR16–19:** policy decisions, single-use approval, separation of duties, tier quotas.
- **E16–19:** implicit denial, approval replay, self-approval, exhausted quota.
- **Test:** `pnpm exec vitest run packages/core/test/w06-*.test.ts`
- **DoD:** atomic conditional approval consumption bound to tenant and action hash.
- SoD violations return `403`; tier exhaustion returns `429` with `Retry-After`.

### W07 — Discovery / Shield bridge

- **Files:** `packages/core/src/discovery/{index,bm25,decision}.ts`
- **Files:** `packages/core/src/shield/{index,bridge,quota}.ts`
- **Tests:** `packages/core/test/w07-{bm25,decision,shield}.test.ts`
- **Exports:** `createBm25Index`, `createDecisionLayer`, `createShieldBridge`.
- **BR20–22:** ranked discovery, deterministic selection, `shield_quota_status`.
- **E20–22:** empty corpus, unauthorized candidate, unavailable Shield.
- **Test:** `pnpm exec vitest run packages/core/test/w07-*.test.ts`
- **DoD:** deterministic BM25 ties; filter visibility before ranking.
- Read-only quota bridge; unavailable status never grants additional quota.

### W08 — Jobs / Outbox / Artifacts

- **Files:** `packages/core/src/jobs/{index,queue,runner}.ts`
- **Files:** `packages/core/src/events/{index,outbox,webhook}.ts`
- **Files:** `packages/core/src/artifacts/{index,filesystem,gateway}.ts`
- **Tests:** `packages/core/test/w08-{jobs,outbox,artifacts}.test.ts`
- **Exports:** `createJobQueue`, `createJobRunner`, `createOutbox`, `createArtifactGateway`.
- **BR23–25:** durable execution, HMAC-signed delivery, filesystem artifacts.
- **E23–25:** expired worker lease, duplicate delivery, path traversal.
- **Test:** `pnpm exec vitest run packages/core/test/w08-*.test.ts`
- **DoD:** recoverable leases; fenced completion; bounded retries; idempotency keys.
- Transactional outbox; timestamped HMAC-SHA256; tenant-rooted symlink-safe access.

### W09 — Observability / REST

- **Files:** `packages/core/src/observability/{index,audit,trace,usage,attention,csv}.ts`
- **Files:** `packages/core/src/rest/{index,router,handlers,errors}.ts`
- **Tests:** `packages/core/test/w09-{audit,usage,attention,csv,rest}.test.ts`
- **Exports:** `createAuditLog`, `createTracer`, `createUsageMeter`, `createAttentionInbox`, `createCsvExporter`, `createRestHandler`.
- **BR26–30:** audit/trace, usage, attention inbox, CSV export, `/api/v1/*`.
- **E26–30:** secret leakage, duplicate usage, stale inbox update, CSV injection, IDOR.
- **Test:** `pnpm exec vitest run packages/core/test/w09-*.test.ts`
- **DoD:** redacted correlated records; tenant-filtered pagination; guarded mutations.
- Stable error envelopes; spreadsheet-safe CSV; no direct governance bypass.

### W10 — Console / Runtime / Packaging / Conformance

- **Files:** `packages/console/{package.json,build.mjs,index.html}`
- **Files:** `packages/console/src/{main,app,pages}.tsx`
- **Files:** `packages/console/src/{api,i18n}.ts`, `packages/console/src/styles.css`
- **Files:** `apps/node/{package.json,src/index.ts,src/server.ts}`
- **Files:** `Dockerfile`, `compose.yaml`
- **Tests:** `test/conformance/{mcp,console,runtime,mutants}.test.ts`
- **Exports:** `createConsole`, `createApiClient`, `createNodeServer`.
- **BR31–34:** Preact admin UI, Node runtime, Docker deployment, conformance.
- **E31–34:** CSP violation, invalid locale, unhealthy runtime, surviving mutant.
- **Test:** `pnpm exec vitest run test/conformance/`
- **DoD:** `--ags-*`, custom `AS` mark, EN/VI, esbuild, strict CSP.
- Non-root container; persistent data; healthcheck; graceful shutdown.
- Kill three test-only mutants: auth bypass, approval replay, quarantine bypass.
- Node entry consumes frozen composition factory; no core barrel edits.

## 6. W-MERGE — Coordinator wiring and gates

**Exclusive files:** `packages/core/src/{index,contracts,compose}.ts`,
`packages/core/package.json`, `package.json`, `pnpm-lock.yaml`,
`pnpm-workspace.yaml`, `tsconfig.json`, `vitest.config.ts`,
`docs/mcp-gateway/PLAN-10-WORKERS.md`.

### Pre-dispatch

```bash
ai-sdlc ba --audit
ai-sdlc builder --plan
ai-sdlc layers --audit
```

- Reconcile BR/E IDs, freeze ports, dependency versions and SQLite contract.
- Commit baseline before worktree creation; install dependencies per worktree.
- Reject overlapping ownership or unresolved interface changes.

### Integration

```bash
cd "$HOME/worktrees/mcp-gateway/W-MERGE"
for n in $(seq -w 1 10); do
  git merge --no-ff "mcp/w$n" -m "merge: W$n"
done
pnpm install
```

- Verify every branch diff against its allowlist before merging.
- Export `createGateway(deps: Deps & GatewayPorts): Handler`.
- Wire `config → schema → auth → security → governance`.
- Wire `skills + federation → discovery → decision → execution`.
- Wire `jobs → outbox → webhooks`; attach artifacts and observability.
- Mount `/`, `/llms.txt`, `/mcp`, `/api/v1/*`, `/console/`, `/healthz`.
- Apply authentication, tenant isolation and write guards before protected handlers.
- W-MERGE resolves interface drift only in coordinator-owned files.
- Return implementation defects to originating worker; never patch foreign files.

### Release gates

```bash
pnpm install --frozen-lockfile
pnpm -r build
pnpm -r typecheck
pnpm exec vitest run packages/core/test/ test/conformance/
docker compose config --quiet
docker compose build
docker compose up -d --wait
ai-sdlc layers --audit
ai-sdlc armor-audit
ai-sdlc verify
```

**GO:** 10/10 slices green; zero ownership violations; BR01–34/E01–34 covered; 3/3 mutants killed; all audits and verification pass.

**NO-GO:** any failed gate, cross-tenant leak, approval replay, quarantine bypass, plaintext secret or unresolved critical/high finding.