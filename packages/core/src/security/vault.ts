/**
 * AES-256-GCM rotating keyring vault and tenant-scoped secret repository.
 * Implements BR-mcp-gateway-004 (@policy security.ssrf_and_vault).
 */

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  GatewayError,
  type Deps,
  type SealedSecret,
  type TenantId,
  type VaultKeyEntry,
  type VaultKeyring,
} from "../contracts.js";

const CIPHER_ALGORITHM = "aes-256-gcm";
const CIPHERTEXT_VERSION = "v1";
const KEY_BYTES = 32;
const IV_BYTES = 12; // 96-bit nonce
const TAG_BYTES = 16; // 128-bit GCM auth tag

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const BASE64_RE = /^[A-Za-z0-9+/_-]+=*$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export class VaultAuthenticationError extends GatewayError {
  constructor(message: string) {
    super("INTERNAL_ERROR", message);
    this.name = "VaultAuthenticationError";
  }
}

export interface VaultOptions {
  keys: readonly VaultKeyEntry[];
  activeKeyId: string;
}

export interface Vault extends VaultKeyring {
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];
  seal(plaintext: Uint8Array, aad: string): Promise<SealedSecret>;
  open(keyId: string, ciphertext: string, aad: string): Promise<Uint8Array>;
  sealString(plaintext: string, aad: string): Promise<SealedSecret>;
  openString(keyId: string, ciphertext: string, aad: string): Promise<string>;
  reencrypt(keyId: string, ciphertext: string, aad: string): Promise<SealedSecret>;
}

export interface VaultSecretMeta {
  tenantId: TenantId;
  id: string;
  keyId: string;
  createdAt: number;
  updatedAt: number;
}

export interface VaultRotationReport {
  tenantId: TenantId;
  activeKeyId: string;
  total: number;
  rotated: number;
  skipped: number;
}

export interface VaultRepositoryDeps extends Deps {
  vault: VaultKeyring;
}

export interface VaultRepository {
  putSecret(
    tenantId: TenantId,
    id: string,
    plaintext: string | Uint8Array
  ): Promise<VaultSecretMeta>;
  getSecret(tenantId: TenantId, id: string): Promise<string>;
  getSecretBytes(tenantId: TenantId, id: string): Promise<Uint8Array>;
  deleteSecret(tenantId: TenantId, id: string): Promise<boolean>;
  rotateTenantSecrets(
    tenantId: TenantId,
    opts?: { force?: boolean }
  ): Promise<VaultRotationReport>;
}

interface VaultSecretRow {
  tenant_id: string;
  id: string;
  key_id: string;
  ciphertext: string;
  created_at: number;
  updated_at: number;
}

function decodeKeyMaterial(keyId: string, rawMaterial: string): Buffer {
  const trimmed = rawMaterial.trim();
  if (trimmed.length === 0) {
    throw new GatewayError("BAD_REQUEST", `Vault key '${keyId}' has empty key material`);
  }

  let decoded: Buffer;
  if (HEX_64_RE.test(trimmed)) {
    decoded = Buffer.from(trimmed, "hex");
  } else if (BASE64_RE.test(trimmed)) {
    const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    decoded = Buffer.from(normalized, "base64");
  } else {
    throw new GatewayError(
      "BAD_REQUEST",
      `Vault key '${keyId}' must be 32-byte base64 or 64-char hex`
    );
  }

  if (decoded.length !== KEY_BYTES) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Vault key '${keyId}' must decode to exactly ${KEY_BYTES} bytes`
    );
  }

  return decoded;
}

function assertNonEmptyAad(aad: string): Buffer {
  if (typeof aad !== "string" || aad.length === 0) {
    throw new GatewayError("BAD_REQUEST", "Vault AAD must be a non-empty string");
  }
  return Buffer.from(aad, "utf8");
}

function assertTenantSecretIds(tenantId: TenantId, id: string): void {
  if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Vault tenantId must be non-empty");
  }
  if (typeof id !== "string" || id.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Vault secret id must be non-empty");
  }
}

function buildSecretAad(tenantId: TenantId, id: string): string {
  return `${tenantId}:${id}`;
}

function decodeBase64UrlStrict(segment: string, label: string): Buffer {
  if (!BASE64URL_RE.test(segment)) {
    throw new VaultAuthenticationError(`Malformed vault ciphertext ${label}`);
  }
  const buf = Buffer.from(segment, "base64url");
  if (buf.toString("base64url") !== segment) {
    throw new VaultAuthenticationError(`Non-canonical vault ciphertext ${label}`);
  }
  return buf;
}

function parseCiphertextEnvelope(ciphertext: string): {
  iv: Buffer;
  tag: Buffer;
  payload: Buffer;
} {
  if (typeof ciphertext !== "string") {
    throw new VaultAuthenticationError("Vault ciphertext must be a string");
  }
  const parts = ciphertext.split(".");
  if (parts.length !== 4 || parts[0] !== CIPHERTEXT_VERSION) {
    throw new VaultAuthenticationError("Unsupported or malformed vault ciphertext envelope");
  }

  const iv = decodeBase64UrlStrict(parts[1], "IV");
  const tag = decodeBase64UrlStrict(parts[2], "auth tag");
  const payload = decodeBase64UrlStrict(parts[3], "payload");

  if (iv.length !== IV_BYTES) {
    throw new VaultAuthenticationError("Invalid vault IV length");
  }
  if (tag.length !== TAG_BYTES) {
    throw new VaultAuthenticationError("Invalid vault auth tag length");
  }

  return { iv, tag, payload };
}

export function createVault(options: VaultOptions): Vault {
  if (!options || !Array.isArray(options.keys) || options.keys.length === 0) {
    throw new GatewayError("BAD_REQUEST", "Vault requires at least one key entry");
  }

  const keyMap = new Map<string, Buffer>();
  for (const entry of options.keys) {
    if (!entry || typeof entry.keyId !== "string" || entry.keyId.trim().length === 0) {
      throw new GatewayError("BAD_REQUEST", "Vault keyId must be a non-empty string");
    }
    if (keyMap.has(entry.keyId)) {
      throw new GatewayError("BAD_REQUEST", `Duplicate vault keyId '${entry.keyId}'`);
    }
    keyMap.set(entry.keyId, decodeKeyMaterial(entry.keyId, entry.keyMaterial));
  }

  if (!keyMap.has(options.activeKeyId)) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Active vault keyId '${options.activeKeyId}' is not present in keyring`
    );
  }

  const activeKeyId = options.activeKeyId;
  const keyIds = Object.freeze(Array.from(keyMap.keys()));

  async function seal(plaintext: Uint8Array, aad: string): Promise<SealedSecret> {
    const aadBuf = assertNonEmptyAad(aad);
    const activeKey = keyMap.get(activeKeyId);
    if (!activeKey) {
      throw new VaultAuthenticationError(`Unknown active vault key '${activeKeyId}'`);
    }

    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(CIPHER_ALGORITHM, activeKey, iv, {
      authTagLength: TAG_BYTES,
    });
    cipher.setAAD(aadBuf);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();

    const ciphertext = [
      CIPHERTEXT_VERSION,
      iv.toString("base64url"),
      tag.toString("base64url"),
      encrypted.toString("base64url"),
    ].join(".");

    return { keyId: activeKeyId, ciphertext };
  }

  async function open(keyId: string, ciphertext: string, aad: string): Promise<Uint8Array> {
    const aadBuf = assertNonEmptyAad(aad);
    const key = keyMap.get(keyId);
    if (!key) {
      throw new VaultAuthenticationError(`Unknown vault keyId '${keyId}'`);
    }

    const { iv, tag, payload } = parseCiphertextEnvelope(ciphertext);
    const decipher = createDecipheriv(CIPHER_ALGORITHM, key, iv, {
      authTagLength: TAG_BYTES,
    });
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);

    try {
      const decrypted = Buffer.concat([decipher.update(payload), decipher.final()]);
      return new Uint8Array(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength);
    } catch (err: unknown) {
      const causeMessage = err instanceof Error ? err.name : "crypto_error";
      throw new VaultAuthenticationError(
        `Vault authentication failed during decryption (${causeMessage})`
      );
    }
  }

  async function sealString(plaintext: string, aad: string): Promise<SealedSecret> {
    const buf = Buffer.from(plaintext, "utf8");
    try {
      return await seal(buf, aad);
    } finally {
      buf.fill(0);
    }
  }

  async function openString(keyId: string, ciphertext: string, aad: string): Promise<string> {
    const bytes = await open(keyId, ciphertext, aad);
    try {
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("utf8");
    } finally {
      bytes.fill(0);
    }
  }

  async function reencrypt(
    keyId: string,
    ciphertext: string,
    aad: string
  ): Promise<SealedSecret> {
    const plaintext = await open(keyId, ciphertext, aad);
    try {
      return await seal(plaintext, aad);
    } finally {
      plaintext.fill(0);
    }
  }

  return {
    get activeKeyId(): string {
      return activeKeyId;
    },
    get keyIds(): readonly string[] {
      return keyIds;
    },
    seal,
    open,
    sealString,
    openString,
    reencrypt,
  };
}

export function createVaultRepository(deps: VaultRepositoryDeps): VaultRepository {
  const { db, clock, vault } = deps;

  async function putSecret(
    tenantId: TenantId,
    id: string,
    plaintext: string | Uint8Array
  ): Promise<VaultSecretMeta> {
    assertTenantSecretIds(tenantId, id);
    const aad = buildSecretAad(tenantId, id);
    const sealed =
      typeof plaintext === "string"
        ? await vault.sealString(plaintext, aad)
        : await vault.seal(plaintext, aad);

    const now = clock.now();
    const meta = db.transaction((): VaultSecretMeta => {
      db.run(
        `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, id) DO UPDATE SET
           key_id = excluded.key_id,
           ciphertext = excluded.ciphertext,
           updated_at = excluded.updated_at`,
        [tenantId, id, sealed.keyId, sealed.ciphertext, now, now]
      );
      const saved = db.get<{ created_at: number; updated_at: number }>(
        `SELECT created_at, updated_at FROM vault_secrets WHERE tenant_id = ? AND id = ?`,
        [tenantId, id]
      );
      return {
        tenantId,
        id,
        keyId: sealed.keyId,
        createdAt: saved ? Number(saved.created_at) : now,
        updatedAt: saved ? Number(saved.updated_at) : now,
      };
    });

    return meta;
  }

  function loadSecretRow(tenantId: TenantId, id: string): VaultSecretRow {
    assertTenantSecretIds(tenantId, id);
    const row = db.get<VaultSecretRow>(
      `SELECT tenant_id, id, key_id, ciphertext, created_at, updated_at
       FROM vault_secrets
       WHERE tenant_id = ? AND id = ?`,
      [tenantId, id]
    );
    if (!row) {
      throw new GatewayError("NOT_FOUND", `Secret '${id}' not found`);
    }
    return {
      tenant_id: String(row.tenant_id),
      id: String(row.id),
      key_id: String(row.key_id),
      ciphertext: String(row.ciphertext),
      created_at: Number(row.created_at),
      updated_at: Number(row.updated_at),
    };
  }

  async function getSecretBytes(tenantId: TenantId, id: string): Promise<Uint8Array> {
    const row = loadSecretRow(tenantId, id);
    return vault.open(row.key_id, row.ciphertext, buildSecretAad(tenantId, id));
  }

  async function getSecret(tenantId: TenantId, id: string): Promise<string> {
    const row = loadSecretRow(tenantId, id);
    return vault.openString(row.key_id, row.ciphertext, buildSecretAad(tenantId, id));
  }

  async function deleteSecret(tenantId: TenantId, id: string): Promise<boolean> {
    assertTenantSecretIds(tenantId, id);
    const res = db.run(`DELETE FROM vault_secrets WHERE tenant_id = ? AND id = ?`, [
      tenantId,
      id,
    ]);
    return res.changes > 0;
  }

  async function rotateTenantSecrets(
    tenantId: TenantId,
    opts?: { force?: boolean }
  ): Promise<VaultRotationReport> {
    if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
      throw new GatewayError("BAD_REQUEST", "Vault tenantId must be non-empty");
    }

    const force = opts?.force === true;
    const rows = db
      .all<VaultSecretRow>(
        `SELECT tenant_id, id, key_id, ciphertext, created_at, updated_at
         FROM vault_secrets
         WHERE tenant_id = ?
         ORDER BY id ASC`,
        [tenantId]
      )
      .map((row) => ({
        tenant_id: String(row.tenant_id),
        id: String(row.id),
        key_id: String(row.key_id),
        ciphertext: String(row.ciphertext),
        created_at: Number(row.created_at),
        updated_at: Number(row.updated_at),
      }));

    const updates: Array<{
      id: string;
      oldKeyId: string;
      oldCiphertext: string;
      newKeyId: string;
      newCiphertext: string;
    }> = [];

    let skipped = 0;
    for (const row of rows) {
      if (!force && row.key_id === vault.activeKeyId) {
        skipped += 1;
        continue;
      }
      const aad = buildSecretAad(tenantId, row.id);
      const plaintext = await vault.open(row.key_id, row.ciphertext, aad);
      let resealed: SealedSecret;
      try {
        resealed = await vault.seal(plaintext, aad);
      } finally {
        plaintext.fill(0);
      }
      updates.push({
        id: row.id,
        oldKeyId: row.key_id,
        oldCiphertext: row.ciphertext,
        newKeyId: resealed.keyId,
        newCiphertext: resealed.ciphertext,
      });
    }

    let rotated = 0;
    if (updates.length > 0) {
      const now = clock.now();
      db.transaction(() => {
        for (const u of updates) {
          const res = db.run(
            `UPDATE vault_secrets
             SET key_id = ?, ciphertext = ?, updated_at = ?
             WHERE tenant_id = ? AND id = ? AND key_id = ? AND ciphertext = ?`,
            [
              u.newKeyId,
              u.newCiphertext,
              now,
              tenantId,
              u.id,
              u.oldKeyId,
              u.oldCiphertext,
            ]
          );
          if (res.changes > 0) {
            rotated += 1;
          }
        }
      });
    }

    return {
      tenantId,
      activeKeyId: vault.activeKeyId,
      total: rows.length,
      rotated,
      skipped,
    };
  }

  return {
    putSecret,
    getSecret,
    getSecretBytes,
    deleteSecret,
    rotateTenantSecrets,
  };
}
