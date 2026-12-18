/**
 * Idempotent SQLite schema migrator for @agentsea/mcp-gateway.
 * Tracks schema versions via `PRAGMA user_version`, runs each migration atomically
 * inside a transaction, verifies `PRAGMA foreign_keys = 1` and `PRAGMA integrity_check`,
 * and guarantees the default `personal` tenant exists.
 */

import {
  defaultClock,
  GatewayError,
  type Clock,
  type Db,
} from "../contracts.js";
import {
  applyBootstrapSchema,
  ensureTenant,
  SCHEMA_VERSION,
} from "./sqlite.js";

export interface Migration {
  readonly version: number;
  readonly name: string;
  up(db: Db, nowMs: number): void;
}

export interface MigrationResult {
  fromVersion: number;
  toVersion: number;
  applied: number[];
  integrityOk: boolean;
}

export interface IntegrityCheckReport {
  ok: boolean;
  messages: readonly string[];
}

export interface SchemaMigratorDeps {
  db: Db;
  clock?: Clock;
  migrations?: readonly Migration[];
  ensurePersonalTenant?: boolean;
}

export interface SchemaMigrator {
  migrate(): MigrationResult;
  getVersion(): number;
  verifyIntegrity(): boolean;
  checkIntegrity(): IntegrityCheckReport;
  isForeignKeysEnabled(): boolean;
}

export const PERSONAL_DEFAULT_TENANT_ID = "personal";

export const MIGRATIONS: readonly Migration[] = Object.freeze([
  Object.freeze({
    version: SCHEMA_VERSION,
    name: "001_bootstrap_gateway_schema",
    up(db: Db, nowMs: number): void {
      applyBootstrapSchema(db);
      ensureTenant(db, PERSONAL_DEFAULT_TENANT_ID, "free", nowMs);
    },
  }),
]);

function isDbInstance(input: SchemaMigratorDeps | Db): input is Db {
  return (
    typeof (input as Db).exec === "function" &&
    typeof (input as Db).transaction === "function" &&
    !("db" in input)
  );
}

function validateMigrationsList(migrations: readonly Migration[]): void {
  let prev = 0;
  for (const m of migrations) {
    if (!Number.isInteger(m.version) || m.version <= 0) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        `Invalid migration version '${String(m.version)}'; expected positive integer`
      );
    }
    if (m.version <= prev) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        `Migrations must be strictly ascending; version ${m.version} follows ${prev}`
      );
    }
    prev = m.version;
  }
}

/**
 * Create an idempotent SQLite schema migrator.
 * Accepts either `{ db, clock?, migrations?, ensurePersonalTenant? }` or a `Db` instance directly.
 */
export function createSchemaMigrator(
  input: SchemaMigratorDeps | Db
): SchemaMigrator {
  const deps: SchemaMigratorDeps = isDbInstance(input) ? { db: input } : input;
  const db = deps.db;
  const clock: Clock = deps.clock ?? defaultClock;
  const migrations = deps.migrations ?? MIGRATIONS;
  const shouldEnsurePersonalTenant = deps.ensurePersonalTenant ?? true;

  validateMigrationsList(migrations);

  function getVersion(): number {
    const row = db.get<{ user_version?: number }>("PRAGMA user_version;");
    return row !== undefined && typeof row.user_version === "number"
      ? row.user_version
      : 0;
  }

  function isForeignKeysEnabled(): boolean {
    const row = db.get<{ foreign_keys?: number }>("PRAGMA foreign_keys;");
    return row !== undefined && Number(row.foreign_keys) === 1;
  }

  function checkIntegrity(): IntegrityCheckReport {
    const rows = db.all<{ integrity_check?: string }>("PRAGMA integrity_check;");
    const messages = rows.map((row) => String(row.integrity_check ?? ""));
    const ok = messages.length === 1 && messages[0] === "ok";
    return { ok, messages };
  }

  function verifyIntegrity(): boolean {
    return checkIntegrity().ok;
  }

  function migrate(): MigrationResult {
    // Enable foreign keys outside any transaction (SQLite ignores PRAGMA foreign_keys inside a tx)
    db.exec("PRAGMA foreign_keys = ON;");
    db.exec("PRAGMA busy_timeout = 5000;");

    if (!isForeignKeysEnabled()) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        "SQLite foreign_keys enforcement could not be enabled"
      );
    }

    const fromVersion = getVersion();
    const latestVersion =
      migrations.length > 0 ? migrations[migrations.length - 1].version : 0;

    if (fromVersion > latestVersion) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        `Database schema version (${fromVersion}) is newer than supported version (${latestVersion})`
      );
    }

    const applied: number[] = [];

    for (const migration of migrations) {
      if (migration.version <= fromVersion) {
        continue;
      }
      db.transaction(() => {
        migration.up(db, clock.now());
        db.exec(`PRAGMA user_version = ${migration.version};`);
      });
      applied.push(migration.version);
    }

    // Guarantee baseline default personal tenant exists even on repeated no-op runs
    if (shouldEnsurePersonalTenant && getVersion() >= 1) {
      db.transaction(() => {
        ensureTenant(db, PERSONAL_DEFAULT_TENANT_ID, "free", clock.now());
      });
    }

    if (!isForeignKeysEnabled()) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        "SQLite foreign_keys enforcement is disabled after migration"
      );
    }

    const integrity = checkIntegrity();
    if (!integrity.ok) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        `SQLite integrity_check failed: ${integrity.messages.join("; ")}`
      );
    }

    return {
      fromVersion,
      toVersion: getVersion(),
      applied,
      integrityOk: integrity.ok,
    };
  }

  return {
    migrate,
    getVersion,
    verifyIntegrity,
    checkIntegrity,
    isForeignKeysEnabled,
  };
}
