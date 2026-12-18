/**
 * Frozen SQLite WAL database adapter & bootstrap schema for @agentsea/mcp-gateway.
 * Uses Node.js >=22.13 built-in `node:sqlite` (zero native compilation dependencies).
 * Owned exclusively by Coordinator (W-MERGE). Read-only for W01..W10.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Db, PlanTier, SqlBinding } from "../contracts.js";

export const SCHEMA_VERSION = 1;

export const BOOTSTRAP_DDL = `
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  plan TEXT NOT NULL CHECK(plan IN ('free', 'pro', 'team')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS vault_secrets (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS skills (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
  content TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  manifest TEXT NOT NULL CHECK(json_valid(manifest)),
  enabled INTEGER NOT NULL DEFAULT 1,
  builtin INTEGER NOT NULL DEFAULT 0,
  kit INTEGER NOT NULL DEFAULT 0,
  kit_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, slug)
) STRICT;

CREATE TABLE IF NOT EXISTS skill_versions (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  skill_id TEXT NOT NULL,
  version_num INTEGER NOT NULL CHECK(version_num > 0),
  content TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  manifest TEXT NOT NULL CHECK(json_valid(manifest)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, skill_id, version_num),
  FOREIGN KEY (tenant_id, skill_id) REFERENCES skills(tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS skill_leases (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  skill_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, skill_id) REFERENCES skills(tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS upstream_connections (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  secret_id TEXT,
  exposure_profile TEXT NOT NULL DEFAULT 'on_demand' CHECK(exposure_profile IN ('on_demand', 'hybrid', 'direct')),
  enabled INTEGER NOT NULL DEFAULT 1,
  last_sync_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, secret_id) REFERENCES vault_secrets(tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS catalog_tools (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  input_schema TEXT NOT NULL CHECK(json_valid(input_schema)),
  output_schema TEXT CHECK(output_schema IS NULL OR json_valid(output_schema)),
  annotations TEXT CHECK(annotations IS NULL OR json_valid(annotations)),
  digest TEXT NOT NULL,
  approved_digest TEXT,
  read_only_hint INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'quarantined' CHECK(status IN ('quarantined', 'approved', 'blocked')),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, connection_id, name),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES upstream_connections(tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS policy_rules (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  priority INTEGER NOT NULL,
  match TEXT NOT NULL CHECK(json_valid(match)),
  effect TEXT NOT NULL CHECK(effect IN ('allow', 'deny', 'approval')),
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS approvals (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  subject TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  tool_digest TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'denied', 'consumed')),
  decided_by TEXT,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS decision_configs (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision > 0),
  rules TEXT NOT NULL CHECK(json_valid(rules)),
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS jobs (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  subject TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL CHECK(json_valid(payload)),
  result TEXT CHECK(result IS NULL OR json_valid(result)),
  status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  idempotency_key TEXT,
  available_at INTEGER NOT NULL,
  lease_until INTEGER,
  lease_token TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  url TEXT NOT NULL,
  events TEXT NOT NULL CHECK(json_valid(events)),
  secret_id TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, secret_id) REFERENCES vault_secrets(tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS webhook_outbox (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  subscription_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload TEXT NOT NULL CHECK(json_valid(payload)),
  status TEXT NOT NULL CHECK(status IN ('pending', 'delivered', 'failed', 'dead_letter')),
  attempts INTEGER NOT NULL DEFAULT 0,
  available_at INTEGER NOT NULL,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, subscription_id) REFERENCES webhook_subscriptions(tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS artifacts (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  subject TEXT NOT NULL,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size INTEGER NOT NULL CHECK(size >= 0),
  sha256 TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, storage_key)
) STRICT;

CREATE TABLE IF NOT EXISTS audit_events (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  subject TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  outcome TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  detail TEXT NOT NULL CHECK(json_valid(detail)),
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS trace_spans (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  parent_id TEXT,
  name TEXT NOT NULL,
  start_at INTEGER NOT NULL,
  end_at INTEGER,
  status TEXT NOT NULL,
  attributes TEXT NOT NULL CHECK(json_valid(attributes)),
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS quota_usage (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  bucket TEXT NOT NULL,
  calls INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  total_latency_ms INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, bucket)
) STRICT;

CREATE TABLE IF NOT EXISTS attention_items (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical')),
  title TEXT NOT NULL,
  detail TEXT NOT NULL CHECK(json_valid(detail)),
  status TEXT NOT NULL CHECK(status IN ('open', 'acknowledged', 'resolved')),
  revision INTEGER NOT NULL DEFAULT 1 CHECK(revision > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
) STRICT;

CREATE TABLE IF NOT EXISTS idempotency_keys (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  subject TEXT NOT NULL,
  key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response TEXT CHECK(response IS NULL OR json_valid(response)),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, subject, key)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_skill_versions_lookup ON skill_versions(tenant_id, skill_id, version_num DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_ready ON jobs(status, available_at, lease_until);
CREATE INDEX IF NOT EXISTS idx_outbox_ready ON webhook_outbox(status, available_at);
CREATE INDEX IF NOT EXISTS idx_audit_lookup ON audit_events(tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_trace_lookup ON trace_spans(tenant_id, trace_id);
CREATE INDEX IF NOT EXISTS idx_approval_lookup ON approvals(tenant_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_attention_lookup ON attention_items(tenant_id, status, updated_at DESC);
`;

export function applyBootstrapSchema(db: Db): void {
  db.exec(BOOTSTRAP_DDL);
}

export function ensureTenant(
  db: Db,
  tenantId: string,
  plan: PlanTier = "free",
  now: number = Date.now()
): void {
  db.run(
    `INSERT OR IGNORE INTO tenants (id, plan, created_at, updated_at) VALUES (?, ?, ?, ?)`,
    [tenantId, plan, now, now]
  );
}

export function createSqliteDb(
  dbPath: string = ":memory:",
  opts?: { initSchema?: boolean }
): Db {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const raw = new DatabaseSync(dbPath);
  raw.exec("PRAGMA foreign_keys = ON;");
  raw.exec("PRAGMA busy_timeout = 5000;");
  if (dbPath !== ":memory:") {
    raw.exec("PRAGMA journal_mode = WAL;");
    raw.exec("PRAGMA synchronous = FULL;");
  }

  let txDepth = 0;

  const db: Db = {
    exec(sql: string): void {
      raw.exec(sql);
    },
    run(sql: string, params: readonly SqlBinding[] = []): { changes: number } {
      const stmt = raw.prepare(sql);
      const res = stmt.run(...params);
      return { changes: Number(res.changes) };
    },
    get<T>(sql: string, params: readonly SqlBinding[] = []): T | undefined {
      const stmt = raw.prepare(sql);
      return stmt.get(...params) as T | undefined;
    },
    all<T>(sql: string, params: readonly SqlBinding[] = []): T[] {
      const stmt = raw.prepare(sql);
      return stmt.all(...params) as T[];
    },
    transaction<T>(fn: () => T): T {
      const spName = `sp_${txDepth}`;
      if (txDepth === 0) {
        raw.exec("BEGIN IMMEDIATE;");
      } else {
        raw.exec(`SAVEPOINT ${spName};`);
      }
      txDepth += 1;
      try {
        const result = fn();
        txDepth -= 1;
        if (txDepth === 0) {
          raw.exec("COMMIT;");
        } else {
          raw.exec(`RELEASE SAVEPOINT ${spName};`);
        }
        return result;
      } catch (err) {
        txDepth -= 1;
        if (txDepth === 0) {
          raw.exec("ROLLBACK;");
        } else {
          raw.exec(`ROLLBACK TO SAVEPOINT ${spName};`);
          raw.exec(`RELEASE SAVEPOINT ${spName};`);
        }
        throw err;
      }
    },
    close(): void {
      raw.close();
    },
  };

  if (opts?.initSchema !== false) {
    applyBootstrapSchema(db);
  }

  return db;
}
