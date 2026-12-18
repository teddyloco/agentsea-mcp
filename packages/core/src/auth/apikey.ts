/**
 * Personal Access Token (PAT) constant-time hashing/verification and
 * Service Principal API key (`ags_sp_<id>.<secret>`) management.
 */

import { randomBytes, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import {
  SCOPES,
  sha256Hex,
  type Db,
  type PlanTier,
  type Principal,
  type Scope,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";

export const SERVICE_PRINCIPAL_PREFIX = "ags_sp_";
const SERVICE_PRINCIPAL_VAULT_KEY_ID = "sp-sha256-v1";
const SERVICE_PRINCIPAL_ID_PREFIX = "sp:";
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const SP_ID_RE = /^[A-Za-z0-9_-]{4,64}$/;
const DUMMY_SHA256_BYTES = Buffer.alloc(32, 0);

/**
 * Service Principals are strictly capped to read-only skill access and MCP tool invocation.
 * They MUST NEVER receive `mcp:manage` or write/admin scopes.
 */
export const SERVICE_PRINCIPAL_MAX_SCOPES: readonly Scope[] = Object.freeze([
  SCOPES.SKILLS_READ,
  SCOPES.MCP_INVOKE,
]);

const SERVICE_PRINCIPAL_ALLOWED_SET = new Set<string>(SERVICE_PRINCIPAL_MAX_SCOPES);

export interface ServicePrincipalRecord {
  id: string;
  tenantId: TenantId;
  subject: string;
  plan: PlanTier;
  secretHash: string;
  scopes: readonly Scope[];
  revoked?: boolean;
  expiresAt?: number | null;
}

export interface ServicePrincipalStore {
  findById(
    id: string
  ): Promise<ServicePrincipalRecord | undefined> | ServicePrincipalRecord | undefined;
}

export interface MutableServicePrincipalStore extends ServicePrincipalStore {
  findById(id: string): ServicePrincipalRecord | undefined;
  put(record: ServicePrincipalRecord): void;
  revoke(id: string): boolean;
  list(tenantId?: TenantId): ServicePrincipalRecord[];
}

export interface IssuedServicePrincipal {
  token: string;
  record: ServicePrincipalRecord;
}

const STORED_SP_PAYLOAD_SCHEMA = z
  .object({
    subject: z.string().min(1),
    plan: z.enum(["free", "pro", "team"]),
    secretHash: z.string().regex(SHA256_HEX_RE),
    scopes: z.array(z.string()),
    revoked: z.boolean().optional(),
    expiresAt: z.number().int().nullable().optional(),
  })
  .strict();

/** Compute the lowercase SHA-256 hex digest of a Personal Access Token. */
export function hashPersonalToken(token: string): string {
  return sha256Hex(token);
}

/**
 * Compare a candidate token against an expected 64-char SHA-256 hex digest
 * using constant-time `crypto.timingSafeEqual`.
 */
export function verifyPersonalToken(
  candidate: string,
  expectedHash: string
): boolean {
  if (!candidate || !SHA256_HEX_RE.test(expectedHash)) {
    return false;
  }
  const candidateDigest = Buffer.from(sha256Hex(candidate), "hex");
  const expectedDigest = Buffer.from(expectedHash.toLowerCase(), "hex");
  if (candidateDigest.length !== 32 || expectedDigest.length !== 32) {
    return false;
  }
  return timingSafeEqual(candidateDigest, expectedDigest);
}

/**
 * Strictly cap requested scopes to the allowed Service Principal ceiling
 * (`["skills:read", "mcp:invoke"]`), guaranteeing `mcp:manage` is never granted.
 */
export function capServicePrincipalScopes(
  requested?: readonly string[]
): readonly Scope[] {
  if (!requested) {
    return [...SERVICE_PRINCIPAL_MAX_SCOPES];
  }
  const seen = new Set<Scope>();
  const capped: Scope[] = [];
  for (const raw of requested) {
    if (SERVICE_PRINCIPAL_ALLOWED_SET.has(raw)) {
      const scope = raw as Scope;
      if (!seen.has(scope)) {
        seen.add(scope);
        capped.push(scope);
      }
    }
  }
  return Object.freeze(capped);
}

/** Parse a Service Principal API key of the form `ags_sp_<id>.<secret>`. */
export function parseServicePrincipalToken(
  token: string
): { id: string; secret: string } | null {
  if (!token.startsWith(SERVICE_PRINCIPAL_PREFIX)) {
    return null;
  }
  const remainder = token.slice(SERVICE_PRINCIPAL_PREFIX.length);
  const dotIdx = remainder.indexOf(".");
  if (dotIdx <= 0 || dotIdx !== remainder.lastIndexOf(".")) {
    return null;
  }
  const id = remainder.slice(0, dotIdx);
  const secret = remainder.slice(dotIdx + 1);
  if (!SP_ID_RE.test(id) || secret.length < 16 || /\s/.test(secret)) {
    return null;
  }
  return { id, secret };
}

/**
 * Mint a new Service Principal API key (`ags_sp_<id>.<secret>`).
 * Only the SHA-256 hash of `<secret>` is placed on `record`; callers must return `token` once.
 */
export function issueServicePrincipalKey(input: {
  id?: string;
  tenantId: TenantId;
  subject: string;
  plan?: PlanTier;
  scopes?: readonly string[];
  expiresAt?: number | null;
}): IssuedServicePrincipal {
  const id = input.id ?? randomBytes(9).toString("base64url");
  if (!SP_ID_RE.test(id)) {
    throw new Error(`Invalid service principal id '${id}'`);
  }
  const secret = randomBytes(32).toString("base64url");
  const token = `${SERVICE_PRINCIPAL_PREFIX}${id}.${secret}`;
  const record: ServicePrincipalRecord = {
    id,
    tenantId: input.tenantId,
    subject: input.subject,
    plan: input.plan ?? "free",
    secretHash: sha256Hex(secret),
    scopes: capServicePrincipalScopes(input.scopes),
    revoked: false,
    expiresAt: input.expiresAt ?? null,
  };
  return { token, record };
}

/** Create an in-memory Service Principal store (for config-seeded keys or unit tests). */
export function createMemoryServicePrincipalStore(
  initial: readonly ServicePrincipalRecord[] = []
): MutableServicePrincipalStore {
  const map = new Map<string, ServicePrincipalRecord>();
  for (const rec of initial) {
    map.set(rec.id, {
      ...rec,
      scopes: capServicePrincipalScopes(rec.scopes),
    });
  }

  return {
    findById(id: string): ServicePrincipalRecord | undefined {
      return map.get(id);
    },
    put(record: ServicePrincipalRecord): void {
      map.set(record.id, {
        ...record,
        scopes: capServicePrincipalScopes(record.scopes),
      });
    },
    revoke(id: string): boolean {
      const existing = map.get(id);
      if (!existing) {
        return false;
      }
      map.set(id, { ...existing, revoked: true });
      return true;
    },
    list(tenantId?: TenantId): ServicePrincipalRecord[] {
      const out: ServicePrincipalRecord[] = [];
      for (const rec of map.values()) {
        if (!tenantId || rec.tenantId === tenantId) {
          out.push(rec);
        }
      }
      return out;
    },
  };
}

interface VaultSecretSpRow {
  tenant_id: string;
  id: string;
  ciphertext: string;
}

/**
 * Create a SQLite-backed Service Principal store persisted inside `vault_secrets`
 * (storing only hashed secret metadata, never plaintext API secrets).
 */
export function createDbServicePrincipalStore(
  db: Db,
  opts?: { tenantId?: TenantId; now?: () => number }
): MutableServicePrincipalStore {
  const nowFn = opts?.now ?? (() => Date.now());

  function rowToRecord(row: VaultSecretSpRow): ServicePrincipalRecord | undefined {
    const rawId = String(row.id);
    if (!rawId.startsWith(SERVICE_PRINCIPAL_ID_PREFIX)) {
      return undefined;
    }
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(String(row.ciphertext));
    } catch {
      return undefined;
    }
    const parsed = STORED_SP_PAYLOAD_SCHEMA.safeParse(parsedJson);
    if (!parsed.success) {
      return undefined;
    }
    return {
      id: rawId.slice(SERVICE_PRINCIPAL_ID_PREFIX.length),
      tenantId: String(row.tenant_id),
      subject: parsed.data.subject,
      plan: parsed.data.plan,
      secretHash: parsed.data.secretHash,
      scopes: capServicePrincipalScopes(parsed.data.scopes),
      revoked: parsed.data.revoked ?? false,
      expiresAt: parsed.data.expiresAt ?? null,
    };
  }

  return {
    findById(id: string): ServicePrincipalRecord | undefined {
      const storageId = `${SERVICE_PRINCIPAL_ID_PREFIX}${id}`;
      const row = opts?.tenantId
        ? db.get<VaultSecretSpRow>(
            `SELECT tenant_id, id, ciphertext
             FROM vault_secrets
             WHERE tenant_id = ? AND id = ? AND key_id = ?`,
            [opts.tenantId, storageId, SERVICE_PRINCIPAL_VAULT_KEY_ID]
          )
        : db.get<VaultSecretSpRow>(
            `SELECT tenant_id, id, ciphertext
             FROM vault_secrets
             WHERE id = ? AND key_id = ?`,
            [storageId, SERVICE_PRINCIPAL_VAULT_KEY_ID]
          );
      return row ? rowToRecord(row) : undefined;
    },
    put(record: ServicePrincipalRecord): void {
      const now = nowFn();
      const storageId = `${SERVICE_PRINCIPAL_ID_PREFIX}${record.id}`;
      const payload = JSON.stringify({
        subject: record.subject,
        plan: record.plan,
        secretHash: record.secretHash.toLowerCase(),
        scopes: [...capServicePrincipalScopes(record.scopes)],
        revoked: record.revoked ?? false,
        expiresAt: record.expiresAt ?? null,
      });
      db.transaction(() => {
        ensureTenant(db, record.tenantId, record.plan, now);
        db.run(
          `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (tenant_id, id) DO UPDATE SET
             key_id = excluded.key_id,
             ciphertext = excluded.ciphertext,
             updated_at = excluded.updated_at`,
          [
            record.tenantId,
            storageId,
            SERVICE_PRINCIPAL_VAULT_KEY_ID,
            payload,
            now,
            now,
          ]
        );
      });
    },
    revoke(id: string): boolean {
      const existing = this.findById(id);
      if (!existing) {
        return false;
      }
      this.put({ ...existing, revoked: true });
      return true;
    },
    list(tenantId?: TenantId): ServicePrincipalRecord[] {
      const effectiveTenant = tenantId ?? opts?.tenantId;
      const rows = effectiveTenant
        ? db.all<VaultSecretSpRow>(
            `SELECT tenant_id, id, ciphertext
             FROM vault_secrets
             WHERE tenant_id = ? AND key_id = ?`,
            [effectiveTenant, SERVICE_PRINCIPAL_VAULT_KEY_ID]
          )
        : db.all<VaultSecretSpRow>(
            `SELECT tenant_id, id, ciphertext
             FROM vault_secrets
             WHERE key_id = ?`,
            [SERVICE_PRINCIPAL_VAULT_KEY_ID]
          );
      const out: ServicePrincipalRecord[] = [];
      for (const row of rows) {
        const rec = rowToRecord(row);
        if (rec) {
          out.push(rec);
        }
      }
      return out;
    },
  };
}

/**
 * Verify a Service Principal API key (`ags_sp_<id>.<secret>`) against a store using
 * constant-time digest comparison and enforcing strict scope capping.
 */
export async function verifyServicePrincipalToken(
  token: string,
  store: ServicePrincipalStore,
  nowMs: number = Date.now()
): Promise<Principal | null> {
  const parsed = parseServicePrincipalToken(token);
  if (!parsed) {
    return null;
  }
  const candidateDigest = Buffer.from(sha256Hex(parsed.secret), "hex");
  const record = await store.findById(parsed.id);

  if (!record || !SHA256_HEX_RE.test(record.secretHash)) {
    // Perform a dummy constant-time compare to avoid timing side-channels on key existence
    timingSafeEqual(candidateDigest, DUMMY_SHA256_BYTES);
    return null;
  }

  const expectedDigest = Buffer.from(record.secretHash.toLowerCase(), "hex");
  const matches = timingSafeEqual(candidateDigest, expectedDigest);
  if (!matches) {
    return null;
  }

  if (record.revoked) {
    return null;
  }

  if (
    record.expiresAt !== undefined &&
    record.expiresAt !== null &&
    record.expiresAt <= nowMs
  ) {
    return null;
  }

  return {
    tenantId: record.tenantId,
    subject: record.subject,
    plan: record.plan,
    scopes: capServicePrincipalScopes(record.scopes),
    roles: ["service_principal"],
    authMethod: "service_principal",
  };
}
