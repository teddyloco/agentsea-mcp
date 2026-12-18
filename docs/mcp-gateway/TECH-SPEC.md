# AgentSea MCP Gateway — Technical Specification

**File:** `docs/mcp-gateway/TECH-SPEC.md`  
**Package:** `@agentsea/mcp-gateway` · **License:** Apache-2.0  
**Endpoint:** `https://mcp.agentsea.space`  
**Governance:** `ai-sdlc` · `AGS-BA` · `BR-mcp-gateway-001..008` · `E-mcp-gateway-001..008`

## 1. Architecture

Single TypeScript codebase; environment-selected authentication and entitlement modes.
Gateway owns MCP orchestration, skills, policies, approvals, persistence and observability.
`ags-gateway-shield` remains an independent service; integrate through HTTP, never shared storage.

```text
packages/
  core/                 # @agentsea/mcp-gateway; transport-independent domain
    src/
      contracts/        # Shared types and runtime schemas
      auth/             # Authentication, principals, entitlements
      db/               # SQLite migrations and repositories
      vault/            # Credential encryption and rotation
      skills/           # Registry, execution, leases
      upstream/         # MCP clients, catalog, quarantine
      policy/           # Decisions and approvals
      jobs/             # Durable execution and webhook delivery
      telemetry/        # Audit, traces and metrics
      shield/           # Optional Shield HTTP adapter
  console/              # Browser console; REST client only
apps/
  node/                 # HTTP server, MCP transport, worker, static assets
test/
  conformance/          # Protocol, mode, isolation and mutation tests
```

Runtime: Node.js ≥22, TypeScript strict, ESM, pnpm workspaces, SQLite ≥3.37.
Use the official MCP TypeScript SDK, JSON Schema validation and `jose`.
Core MUST NOT import Node application or console modules.

## 2. Dual-Mode Open-Core

Same public distribution and schema in both modes. No OAuth dependency in Mode A.

| Environment variable | A — Personal Free | B — Hosted Multi-User |
|---|---|---|
| `AUTH_MODE` | `personal` or `disabled` | `required` |
| `PERSONAL_ACCESS_TOKEN` | Required for `personal` | Ignored |
| `HOST` | `127.0.0.1` default | Deployment-defined |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:8787` | `https://mcp.agentsea.space` |
| `OAUTH_ISSUER` | Unset | Required HTTPS issuer |
| `OAUTH_AUDIENCE` | Unset | Required resource audience |
| `OAUTH_JWKS_URL` | Unset | Required HTTPS JWKS endpoint |
| `PLAN_LIMITS_JSON` | No commercial quotas | Required per-tier limits |
| `KIT_SKILLS_ENABLED` | `false` default | `false` default; opt-in |
| `KIT_SKILLS_LEASE_SECONDS` | `900` | `900` |
| `DATABASE_PATH` | `./data/gateway.db` | Persistent volume required |
| `VAULT_KEYRING_JSON` | Required | Required; secret injection |
| `AGS_SHIELD_URL` | Optional | Optional |
| `AGS_SHIELD_TOKEN` | Required when connected | Required when connected |

- Default `AUTH_MODE=personal`; reject missing token or invalid configuration at startup.
- `disabled` MUST bind exclusively to loopback; reject forwarded external access.
- Personal principal: `tenantId=personal`, `subject=owner`, `plan=free`.
- Hosted: OAuth 2.1 resource server; verify signature, algorithm allowlist, issuer, audience, expiry and scopes.
- Resolve tenant and plan exclusively from trusted identity claims or server-side membership.
- Hosted limits: `Record<PlanTier,{callsPerDay:number;connections:number;concurrentJobs:number}>`.
- Require nonnegative integer limits for `free`, `pro`, `team`; zero disables the resource.
- Reserve quotas atomically per tenant; reset daily usage at 00:00 UTC. Return `429` with `Retry-After`.
- Kit skill leases expire after 900 seconds; bind to tenant, subject and skill; reauthorize renewal.
- Mode A bypasses commercial quotas, never security policies, resource ceilings or sandboxing.

## 3. Shared Contracts

`packages/core/src/contracts/types.ts`

```ts
export type PlanTier = "free" | "pro" | "team";
export type Json = null | boolean | number | string | Json[] | {[k:string]:Json};
export type Obj = {[k:string]:Json};
export type Binding = string | number | null | Uint8Array;
export type Limits = {callsPerDay:number; connections:number; concurrentJobs:number};

export interface GatewayConfig {
  authMode:"personal"|"disabled"|"required"; host:string; publicBaseUrl:string;
  databasePath:string; personalAccessToken?:string;
  oauth?:{issuer:string; audience:string; jwksUrl:string};
  planLimits?:Record<PlanTier,Limits>; kitSkillsEnabled:boolean;
  kitSkillsLeaseSeconds:900; shield?:{url:string; token:string};
}
export interface Principal {
  tenantId:string; subject:string; plan:PlanTier; scopes:readonly string[];
}
export interface SqlDatabase {
  exec(sql:string):void;
  run(sql:string, params?:readonly Binding[]):{changes:number};
  get<T>(sql:string, params?:readonly Binding[]):T|undefined;
  all<T>(sql:string, params?:readonly Binding[]):T[];
  transaction<T>(fn:()=>T):T;
}
export interface VaultKeyring {
  activeKeyId:string;
  seal(plaintext:Uint8Array, aad:string):Promise<{keyId:string; ciphertext:string}>;
  open(keyId:string, ciphertext:string, aad:string):Promise<Uint8Array>;
}
export interface Entity {tenantId:string; id:string}
export interface SkillRecord extends Entity {
  name:string; version:string; manifest:Obj; enabled:boolean; kit:boolean;
}
export interface UpstreamConnection extends Entity {
  name:string; url:string; secretId:string|null; enabled:boolean;
}
export interface CatalogTool extends Entity {
  connectionId:string; name:string; inputSchema:Obj; digest:string;
  status:"quarantined"|"approved"|"blocked";
}
export interface PolicyRule extends Entity {
  priority:number; match:Obj; effect:"allow"|"deny"|"approval"; enabled:boolean;
}
export interface ApprovalRecord extends Entity {
  subject:string; toolId:string; requestHash:string; expiresAt:number;
  status:"pending"|"approved"|"denied"|"consumed"; decidedBy:string|null;
}
export interface DurableJob extends Entity {
  subject:string; kind:string; payload:Obj; result:Json; attempts:number;
  status:"queued"|"running"|"succeeded"|"failed"|"cancelled";
  availableAt:number; leaseUntil:number|null; leaseToken:string|null;
}
export interface WebhookSubscription extends Entity {
  url:string; events:string[]; secretId:string; enabled:boolean;
}
export interface ArtifactRecord extends Entity {
  subject:string; mimeType:string; size:number; sha256:string; storageKey:string;
}
export interface AuditEvent extends Entity {
  subject:string; action:string; resource:string; outcome:string; at:number; detail:Obj;
}
export interface TraceSpan extends Entity {
  traceId:string; parentId:string|null; name:string; startAt:number;
  endAt:number|null; status:string; attributes:Obj;
}
export interface ShieldQuotaStatus {
  available:boolean; limit:number|null; remaining:number|null;
  resetAt:number|null; source:"ags-gateway-shield";
}
```

Timestamps are UTC Unix milliseconds; IDs are UUIDv7; digests are lowercase SHA-256 hex.
Validate all external input at runtime. Map SQL snake_case to TypeScript camelCase.

## 4. Persistence

`packages/core/src/db/migrations/001_initial.sql`

```sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA synchronous=FULL;

CREATE TABLE IF NOT EXISTS tenants(
 id TEXT PRIMARY KEY, plan TEXT NOT NULL CHECK(plan IN('free','pro','team'))) STRICT;
CREATE TABLE IF NOT EXISTS vault_secrets(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, key_id TEXT NOT NULL,
 ciphertext TEXT NOT NULL, PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS skills(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, name TEXT NOT NULL, version TEXT NOT NULL,
 manifest TEXT NOT NULL CHECK(json_valid(manifest)), enabled INTEGER NOT NULL DEFAULT 0,
 kit INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,name,version)) STRICT;
CREATE TABLE IF NOT EXISTS skill_leases(
 tenant_id TEXT, id TEXT, skill_id TEXT NOT NULL, subject TEXT NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,skill_id) REFERENCES skills(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS upstream_connections(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, name TEXT NOT NULL, url TEXT NOT NULL,
 secret_id TEXT, enabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,secret_id) REFERENCES vault_secrets(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS catalog_tools(
 tenant_id TEXT, id TEXT, connection_id TEXT NOT NULL, name TEXT NOT NULL,
 input_schema TEXT NOT NULL CHECK(json_valid(input_schema)), digest TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'quarantined' CHECK(status IN('quarantined','approved','blocked')),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,connection_id,name),
 FOREIGN KEY(tenant_id,connection_id) REFERENCES upstream_connections(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS policy_rules(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, priority INTEGER NOT NULL,
 match TEXT NOT NULL CHECK(json_valid(match)), effect TEXT NOT NULL CHECK(effect IN('allow','deny','approval')),
 enabled INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS approvals(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, subject TEXT NOT NULL, tool_id TEXT NOT NULL,
 request_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, decided_by TEXT,
 status TEXT NOT NULL CHECK(status IN('pending','approved','denied','consumed')),
 PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS jobs(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, subject TEXT NOT NULL, kind TEXT NOT NULL,
 payload TEXT NOT NULL CHECK(json_valid(payload)), result TEXT CHECK(json_valid(result)),
 status TEXT NOT NULL CHECK(status IN('queued','running','succeeded','failed','cancelled')),
 attempts INTEGER NOT NULL DEFAULT 0, available_at INTEGER NOT NULL, lease_until INTEGER,
 lease_token TEXT, PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS webhook_subscriptions(
 tenant_id TEXT, id TEXT, url TEXT NOT NULL, events TEXT NOT NULL CHECK(json_valid(events)),
 secret_id TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(tenant_id,id),
 FOREIGN KEY(tenant_id,secret_id) REFERENCES vault_secrets(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS artifacts(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, subject TEXT NOT NULL, mime_type TEXT NOT NULL,
 size INTEGER NOT NULL CHECK(size>=0), sha256 TEXT NOT NULL, storage_key TEXT NOT NULL,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,storage_key)) STRICT;
CREATE TABLE IF NOT EXISTS audit_events(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, subject TEXT NOT NULL, action TEXT NOT NULL,
 resource TEXT NOT NULL, outcome TEXT NOT NULL, at INTEGER NOT NULL,
 detail TEXT NOT NULL CHECK(json_valid(detail)), PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS trace_spans(
 tenant_id TEXT REFERENCES tenants(id), id TEXT, trace_id TEXT NOT NULL, parent_id TEXT,
 name TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER, status TEXT NOT NULL,
 attributes TEXT NOT NULL CHECK(json_valid(attributes)), PRIMARY KEY(tenant_id,id)) STRICT;
CREATE TABLE IF NOT EXISTS quota_usage(
 tenant_id TEXT REFERENCES tenants(id), day TEXT, calls INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,day)) STRICT;
CREATE TABLE IF NOT EXISTS idempotency_keys(
 tenant_id TEXT REFERENCES tenants(id), subject TEXT, key TEXT, request_hash TEXT NOT NULL,
 response TEXT CHECK(json_valid(response)), expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,subject,key)) STRICT;
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(status,available_at,lease_until);
CREATE INDEX IF NOT EXISTS audit_lookup ON audit_events(tenant_id,at);
CREATE INDEX IF NOT EXISTS trace_lookup ON trace_spans(tenant_id,trace_id);
CREATE INDEX IF NOT EXISTS approval_lookup ON approvals(tenant_id,status,expires_at);
```

Apply connection-local PRAGMAs on every connection. Track migrations via `PRAGMA user_version`.
Use `BEGIN IMMEDIATE` for quota reservations, approval consumption and job claims.
Never hold SQLite transactions across network calls. Store artifact bytes outside SQLite.

## 5. HTTP Contracts

| Method | Route | Contract |
|---|---|---|
| GET | `/` | Public service metadata and documentation links |
| GET | `/healthz` | `200 {status:"ok"}`; `503` on local dependency failure |
| GET | `/llms.txt` | Public `text/plain` integration instructions |
| GET | `/console/*` | Static SPA; no embedded credentials |
| GET | `/.well-known/oauth-protected-resource` | Hosted OAuth resource metadata |
| POST, GET, DELETE | `/mcp` | MCP Streamable HTTP; negotiated protocol and session lifecycle |
| GET | `/api/v1/capabilities` | Public version, auth mode, transports and feature flags |
| GET, POST | `/api/v1/{skills,connections,policies,webhooks}` | List or create |
| GET, PATCH, DELETE | `/api/v1/{skills,connections,policies,webhooks}/:id` | Resource CRUD |
| POST | `/api/v1/skills/:id/run` | `{input,approvalId?}` → result or job |
| POST | `/api/v1/connections/:id/sync` | Refresh quarantined catalog |
| GET | `/api/v1/tools` | Authorized catalog |
| POST | `/api/v1/tools/:id/{call,approve,block}` | Execute or administer catalog |
| POST | `/api/v1/decisions` | Evaluate policy without execution |
| GET | `/api/v1/approvals` | List visible approvals |
| POST | `/api/v1/approvals/:id/{approve,deny}` | Authorized decision |
| GET | `/api/v1/jobs[/:id]` | List or inspect jobs |
| POST | `/api/v1/jobs/:id/{cancel,retry}` | Validated state transition |
| GET, POST | `/api/v1/artifacts` | List or upload |
| GET, DELETE | `/api/v1/artifacts/:id` | Authorized download or deletion |
| GET | `/api/v1/{audit,traces,metrics,shield/quota}` | Scoped observability |

- Authenticate every non-public route; console uses the same API authorization.
- REST success: `{data,meta?:{nextCursor?,requestId}}`; errors: `{error:{code,message,requestId}}`.
- Pagination: opaque `cursor`, `limit=50`, maximum `200`; deterministic ordering.
- Status: `201` created, `202` queued, `204` deleted, `400/401/403/404/409/422/429/503` failures.
- Execution POSTs accept `Idempotency-Key`; reject reuse with different request hash (`409`).
- MCP supports `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `ping`.
- Bind MCP sessions to authenticated principals; validate `Origin` and `MCP-Protocol-Version`.
- Return JSON-RPC errors for protocol failures; tool failures use `isError:true`.

## 6. MCP Tools Catalog

All tools expose JSON Schema inputs and structured outputs; reject unknown properties.
REST and MCP MUST share the same domain handlers, authorization and quota accounting.

| Group | Tools | Input → output |
|---|---|---|
| Skills | `skills_list`, `skills_get` | `{cursor?}` / `{id}` → manifests |
| Skills | `skills_run`, `skills_lease` | `{id,input,approvalId?}` / `{id}` → result / lease |
| Compatibility | `list_skills`, `get_skill`, `run_skill` | Exact aliases of canonical handlers |
| MCP-over-MCP | `mcp_connections_list`, `mcp_connection_get` | `{}` / `{id}` → sanitized connections |
| MCP-over-MCP | `mcp_tools_sync`, `mcp_tools_list` | `{connectionId}` → sync report / catalog |
| MCP-over-MCP | `mcp_tool_get`, `mcp_tool_call` | `{id}` / `{id,arguments,approvalId?}` → schema / result |
| Discovery | `discover_tools`, `describe_tool` | `{query,limit?}` / `{id}` → ranked matches / metadata |
| Decision | `evaluate_policy`, `request_approval` | `{toolId,arguments}` → decision / pending approval |
| Artifacts | `artifact_put`, `artifact_get`, `artifacts_list` | `{mimeType,dataBase64}` / `{id}` / `{cursor?}` |
| Jobs | `jobs_list`, `job_get`, `job_cancel` | `{cursor?}` / `{id}` → job metadata |
| Observability | `audit_list`, `trace_get`, `metrics_get` | `{cursor?}` / `{traceId}` / `{}` |
| Shield | `shield_quota_status` | `{}` → `ShieldQuotaStatus` |

- Advertise only authorized, enabled tools; aliases never bypass canonical checks.
- Discovery excludes quarantined and blocked tools; administrative catalog exposes status.
- Upstream sync hashes canonical name, description, input and output schemas.
- New or changed upstream definitions enter quarantine before becoming callable.
- Shield adapter: `GET ${AGS_SHIELD_URL}/api/v1/quota/status`; bearer service credential.
- Propagate trusted tenant context; validate response schema; timeout 3 seconds.
- Unconfigured/unavailable Shield returns `available:false` and null counters, never fabricated quota.
- Shield status is informational; Gateway limits remain independently enforced.

## 7. Security Invariants

1. **Tenant isolation:** derive tenant from principal; scope every repository operation, cache key,
   artifact path, lease, job, trace and upstream credential. Cross-tenant lookup returns `404`.
2. **Authorization:** enforce scopes before dispatch; deny overrides approval, approval overrides allow;
   unmatched execution defaults to deny. Reevaluate immediately before execution.
3. **Approval replay:** hash RFC 8785 canonical `{tenantId,subject,toolId,digest,arguments}`.
   Require distinct authorized approver; atomically consume an unexpired matching approval once.
4. **Quarantine:** verify enabled connection, approved status and unchanged digest at dispatch,
   including compatibility aliases, nested skill calls, scheduled jobs and retries.
5. **Vault:** AES-256-GCM, fresh 96-bit nonce, tenant/secret-bound AAD, versioned keys;
   never expose plaintext secrets through APIs, logs, traces or MCP results.
6. **Network:** HTTPS upstream allowlist; reject private, loopback, link-local and metadata addresses;
   validate resolved destinations and redirects. Explicitly configured local development exceptions only.
7. **Execution:** sandbox untrusted skills; prohibit host shell access, implicit environment inheritance
   and arbitrary filesystem access. Bound payload size, runtime, output and nested invocation depth.
8. **Jobs:** atomic lease claims with fencing tokens; bounded exponential retry; no automatic retry
   of non-idempotent external side effects. Sign webhook deliveries with timestamped HMAC-SHA256.
9. **Audit:** append-only application writes; redact credentials and sensitive arguments.
   Record decisions, approval transitions, catalog changes, executions and denied attempts.
10. **Transport:** TLS in hosted mode; constant-time personal token comparison; restrictive CORS;
    never accept credentials in query strings or trust client-provided tenant headers.

## 8. 3-Mutant Verification Gate

`test/conformance/mutants/` — each mutant MUST fail its designated test independently.

| Mutant | Deliberate mutation | Required failing assertion |
|---|---|---|
| M1 — Tenant isolation | Remove tenant predicate from resource lookup | Tenant B cannot read Tenant A's seeded resource |
| M2 — Approval replay | Remove atomic consumed-state guard | Two concurrent identical calls produce exactly one upstream execution |
| M3 — Quarantine bypass | Skip dispatch-time catalog status check | Quarantined or changed tool produces zero upstream executions |

Baseline MUST pass; mutation score MUST equal `3/3`. Timeout, compilation failure or infrastructure
failure does not count as a killed mutant. Run against real SQLite and instrumented mock upstream.

## 9. Requirements Traceability

| BR / Epic suffix | Acceptance boundary |
|---|---|
| `001` | Monorepo, packaging, standalone startup |
| `002` | Personal and hosted authentication, entitlements |
| `003` | Skills, compatibility aliases, Kit leases |
| `004` | MCP federation, synchronization, quarantine |
| `005` | Discovery, policies and single-use approvals |
| `006` | Durable jobs, artifacts and webhooks |
| `007` | Console, observability and Shield integration |
| `008` | Security invariants, conformance and mutation gate |

Each suffix maps to `BR-mcp-gateway-NNN` and `E-mcp-gateway-NNN`.
Release requires all eight acceptance boundaries and the `ai-sdlc` verification gate.

## 10. Build & Verification

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm -r build
pnpm -r typecheck
pnpm -r lint
pnpm -r test
pnpm test:conformance
pnpm test:mutants
pnpm --dir apps/node start
```