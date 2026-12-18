import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { GatewayError, type Db } from "../src/contracts.js";
import { createSqliteDb, SCHEMA_VERSION } from "../src/store/sqlite.js";
import {
  createSchemaMigrator,
  MIGRATIONS,
  PERSONAL_DEFAULT_TENANT_ID,
  type Migration,
} from "../src/store/schema.js";

const EXPECTED_TABLES = [
  "tenants",
  "vault_secrets",
  "skills",
  "skill_versions",
  "skill_leases",
  "upstream_connections",
  "catalog_tools",
  "policy_rules",
  "approvals",
  "decision_configs",
  "jobs",
  "webhook_subscriptions",
  "webhook_outbox",
  "artifacts",
  "audit_events",
  "trace_spans",
  "quota_usage",
  "attention_items",
  "idempotency_keys",
] as const;

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("W01 Schema Migrator — Idempotent SQLite WAL Migrations & Integrity", () => {
  it("migrates an empty SQLite database, seeds personal tenant, and verifies pragmas", () => {
    const now = 1_760_000_000_000;
    const db = createSqliteDb(":memory:", { initSchema: false });
    const migrator = createSchemaMigrator({ db, clock: { now: () => now } });

    expect(migrator.getVersion()).toBe(0);

    const first = migrator.migrate();
    expect(first).toEqual({
      fromVersion: 0,
      toVersion: SCHEMA_VERSION,
      applied: [1],
      integrityOk: true,
    });
    expect(migrator.getVersion()).toBe(SCHEMA_VERSION);
    expect(migrator.isForeignKeysEnabled()).toBe(true);
    expect(migrator.verifyIntegrity()).toBe(true);

    // Every canonical STRICT table exists
    const tableRows = db.all<{ name: string }>(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
    );
    const tableNames = new Set(tableRows.map((r) => String(r.name)));
    for (const expected of EXPECTED_TABLES) {
      expect(tableNames.has(expected)).toBe(true);
    }

    // Default 'personal' tenant is seeded with plan 'free'
    const tenant = db.get<{
      id: string;
      plan: string;
      created_at: number;
      updated_at: number;
    }>(`SELECT id, plan, created_at, updated_at FROM tenants WHERE id = ?`, [
      PERSONAL_DEFAULT_TENANT_ID,
    ]);
    expect(tenant).toBeDefined();
    expect(tenant?.id).toBe("personal");
    expect(tenant?.plan).toBe("free");
    expect(tenant?.created_at).toBe(now);

    db.close();
  });

  it("is strictly idempotent across repeated migrate() runs and preserves existing data", () => {
    const db = createSqliteDb(":memory:", { initSchema: false });
    const migrator = createSchemaMigrator(db);

    const run1 = migrator.migrate();
    expect(run1.applied).toEqual([1]);

    // Insert real tenant-scoped data before repeating migrations
    db.run(
      `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      ["personal", "sec-1", "k1", "v1.sealed", 1000, 1000]
    );

    const run2 = migrator.migrate();
    expect(run2).toEqual({
      fromVersion: 1,
      toVersion: 1,
      applied: [],
      integrityOk: true,
    });

    const run3 = migrator.migrate();
    expect(run3.applied).toEqual([]);
    expect(run3.integrityOk).toBe(true);

    const secret = db.get<{ id: string; ciphertext: string }>(
      `SELECT id, ciphertext FROM vault_secrets WHERE tenant_id = ? AND id = ?`,
      ["personal", "sec-1"]
    );
    expect(secret?.ciphertext).toBe("v1.sealed");

    const tenantCount = db.get<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM tenants WHERE id = 'personal'`
    );
    expect(tenantCount?.cnt).toBe(1);

    db.close();
  });

  it("migrates cleanly over a pre-bootstrapped createSqliteDb(':memory:') database", () => {
    const db = createSqliteDb(":memory:");
    const migrator = createSchemaMigrator({ db });

    expect(migrator.getVersion()).toBe(0);
    const res = migrator.migrate();
    expect(res).toEqual({
      fromVersion: 0,
      toVersion: 1,
      applied: [1],
      integrityOk: true,
    });
    expect(migrator.getVersion()).toBe(1);

    db.close();
  });

  it("enforces foreign key constraints and ON DELETE CASCADE after migration", () => {
    const db = createSqliteDb(":memory:", { initSchema: false });
    // Deliberately disable foreign keys before migrate() to verify migrate() re-enables them
    db.exec("PRAGMA foreign_keys = OFF;");
    const migrator = createSchemaMigrator({ db });
    expect(migrator.isForeignKeysEnabled()).toBe(false);

    migrator.migrate();
    expect(migrator.isForeignKeysEnabled()).toBe(true);

    // Writing a child row for an unknown tenant MUST fail with FK violation
    expect(() =>
      db.run(
        `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        ["ghost-tenant", "s1", "k1", "ct", 1000, 1000]
      )
    ).toThrow(/FOREIGN KEY/i);

    // Deleting a skill cascades to skill_versions and skill_leases
    db.run(
      `INSERT INTO skills (tenant_id, id, slug, name, description, version, content, sha256, manifest, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, 'body', 'abc', '{}', 1000, 1000)`,
      ["personal", "sk-1", "demo-skill", "Demo", "Desc"]
    );
    db.run(
      `INSERT INTO skill_versions (tenant_id, id, skill_id, version_num, content, sha256, manifest, created_at)
       VALUES (?, ?, ?, 1, 'body', 'abc', '{}', 1000)`,
      ["personal", "sv-1", "sk-1"]
    );
    db.run(
      `INSERT INTO skill_leases (tenant_id, id, skill_id, subject, expires_at, created_at)
       VALUES (?, ?, ?, 'owner', 2000, 1000)`,
      ["personal", "sl-1", "sk-1"]
    );

    db.run(`DELETE FROM skills WHERE tenant_id = ? AND id = ?`, [
      "personal",
      "sk-1",
    ]);

    const verCount = db.get<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM skill_versions`
    );
    const leaseCount = db.get<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM skill_leases`
    );
    expect(verCount?.cnt).toBe(0);
    expect(leaseCount?.cnt).toBe(0);

    db.close();
  });

  it("applies incremental migrations atomically and rolls back version on failure", () => {
    const db = createSqliteDb(":memory:", { initSchema: false });

    const failingV2: Migration = {
      version: 2,
      name: "002_failing_migration",
      up(database: Db): void {
        database.exec(
          `CREATE TABLE test_rollback_marker (id TEXT PRIMARY KEY) STRICT;`
        );
        throw new Error("Simulated migration crash");
      },
    };

    const migratorWithCrash = createSchemaMigrator({
      db,
      migrations: [...MIGRATIONS, failingV2],
    });

    // Migration 1 commits, migration 2 rolls back atomically
    expect(() => migratorWithCrash.migrate()).toThrow("Simulated migration crash");
    expect(migratorWithCrash.getVersion()).toBe(1);

    const markerTable = db.get<{ name: string }>(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'test_rollback_marker'`
    );
    expect(markerTable).toBeUndefined();

    // Succeeding v2 migration then advances cleanly from 1 -> 2
    const goodV2: Migration = {
      version: 2,
      name: "002_add_meta_table",
      up(database: Db): void {
        database.exec(
          `CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;`
        );
      },
    };
    const migratorV2 = createSchemaMigrator({
      db,
      migrations: [...MIGRATIONS, goodV2],
    });
    const result = migratorV2.migrate();
    expect(result).toEqual({
      fromVersion: 1,
      toVersion: 2,
      applied: [2],
      integrityOk: true,
    });

    // Attempting to open with an older migration set fails closed (prevents silent downgrade)
    const olderMigrator = createSchemaMigrator({ db, migrations: MIGRATIONS });
    expect(() => olderMigrator.migrate()).toThrow(GatewayError);

    db.close();
  });

  it("works end-to-end on a file-backed WAL SQLite database", () => {
    const dir = mkdtempSync(join(tmpdir(), "ags-mcp-w01-"));
    tempDirs.push(dir);
    const dbPath = join(dir, "gateway.db");

    const db = createSqliteDb(dbPath, { initSchema: false });
    const migrator = createSchemaMigrator({ db });
    const result = migrator.migrate();
    expect(result).toEqual({
      fromVersion: 0,
      toVersion: 1,
      applied: [1],
      integrityOk: true,
    });

    const journalRow = db.get<{ journal_mode: string }>("PRAGMA journal_mode;");
    expect(String(journalRow?.journal_mode).toLowerCase()).toBe("wal");
    db.close();

    // Reopening the persisted DB sees user_version = 1 and applies 0 migrations
    const reopened = createSqliteDb(dbPath, { initSchema: false });
    const migrator2 = createSchemaMigrator({ db: reopened });
    expect(migrator2.getVersion()).toBe(1);
    const rerun = migrator2.migrate();
    expect(rerun.applied).toEqual([]);
    expect(rerun.integrityOk).toBe(true);
    expect(migrator2.checkIntegrity()).toEqual({ ok: true, messages: ["ok"] });
    reopened.close();
  });

  it("rejects non-ascending or invalid migration definitions", () => {
    const db = createSqliteDb(":memory:", { initSchema: false });

    expect(() =>
      createSchemaMigrator({
        db,
        migrations: [
          { version: 0, name: "bad_zero", up() {} },
        ],
      })
    ).toThrow(GatewayError);

    expect(() =>
      createSchemaMigrator({
        db,
        migrations: [
          { version: 2, name: "v2", up() {} },
          { version: 1, name: "v1_out_of_order", up() {} },
        ],
      })
    ).toThrow(GatewayError);

    db.close();
  });
});
