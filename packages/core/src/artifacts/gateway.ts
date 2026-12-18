/**
 * Filesystem Artifact Gateway:
 * - Separates SQLite metadata (`artifacts`, URI `agentsea-mcp://gateway/artifacts/{id}`)
 *   from raw bytes stored under `${artifactsDir}/${tenantId}/${id}`.
 * - Blocks executables (ELF, Mach-O, PE/MZ, shebang `#!`) and active markup
 *   (`text/html`, `image/svg+xml`, `<script`, `javascript:`, `onerror=`) with 400.
 * - Issues & verifies short-lived HMAC-SHA256 `Artifact-Intent` headers bound to
 *   `(tenantId, artifactId, action, exp)` for `PUT`/`GET /api/v1/artifact-transfers/:id`.
 * - Enforces SHA-256 digest verification, byte size ceiling (default 10 MiB), and
 *   strict cross-tenant isolation (`404`).
 */

import { createHmac, timingSafeEqual } from "node:crypto";
import { extname } from "node:path";
import {
  GatewayError,
  canonicalJson,
  sha256Hex,
  type ArtifactRecord,
  type Deps,
  type SqlBinding,
  type TenantId,
} from "../contracts.js";
import { assertSafePathSegment, type FilesystemArtifactStore } from "./filesystem.js";

export const ARTIFACT_URI_PREFIX = "agentsea-mcp://gateway/artifacts/";
export const ARTIFACT_INTENT_HEADER = "Artifact-Intent";
export const DEFAULT_ARTIFACT_MAX_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_ARTIFACT_INTENT_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;

export type ArtifactIntentAction = "upload" | "download";

export interface ArtifactIntentClaims {
  tenantId: TenantId;
  artifactId: string;
  action: ArtifactIntentAction;
  exp: number;
  expectedSha256?: string;
  maxBytes?: number;
  filename?: string;
  mimeType?: string;
}

export interface VerifyArtifactIntentExpected {
  tenantId: TenantId;
  artifactId: string;
  action: ArtifactIntentAction;
  nowMs?: number;
}

export interface ArtifactSafetyInput {
  filename?: string;
  mimeType: string;
  bytes: Uint8Array;
}

export interface ArtifactSafetyResult {
  safe: true;
}

export interface ArtifactGatewayPorts {
  store: FilesystemArtifactStore;
  intentSecret: string | Uint8Array;
  maxBytes?: number;
  intentTtlMs?: number;
}

export interface CreateArtifactIntentInput {
  tenantId: TenantId;
  artifactId?: string;
  action: ArtifactIntentAction;
  ttlMs?: number;
  expectedSha256?: string;
  maxBytes?: number;
  filename?: string;
  mimeType?: string;
}

export interface SignedArtifactIntent {
  token: string;
  headerName: typeof ARTIFACT_INTENT_HEADER;
  claims: ArtifactIntentClaims;
  transferPath: string;
}

export interface PutArtifactInput {
  tenantId: TenantId;
  subject: string;
  filename: string;
  mimeType: string;
  bytes: Uint8Array;
  artifactId?: string;
  expectedSha256?: string;
  intentToken?: string;
}

export interface ListArtifactsOptions {
  limit?: number;
  cursor?: string;
}

export interface ArtifactListResult {
  items: ArtifactRecord[];
  nextCursor?: string;
}

export interface ArtifactDownloadResult {
  record: ArtifactRecord;
  bytes: Uint8Array;
}

export interface ArtifactGateway {
  createIntent(input: CreateArtifactIntentInput): SignedArtifactIntent;
  verifyIntent(
    token: string,
    expected: { tenantId: TenantId; artifactId: string; action: ArtifactIntentAction }
  ): ArtifactIntentClaims;
  put(input: PutArtifactInput): Promise<ArtifactRecord>;
  getMetadata(tenantId: TenantId, artifactId: string): ArtifactRecord;
  get(
    tenantId: TenantId,
    artifactId: string,
    opts?: { intentToken?: string }
  ): Promise<ArtifactDownloadResult>;
  list(tenantId: TenantId, opts?: ListArtifactsOptions): ArtifactListResult;
  delete(tenantId: TenantId, artifactId: string): Promise<{ deleted: true; id: string }>;
  handleTransferRequest(
    request: Request,
    principal: { tenantId: TenantId; subject: string },
    artifactId: string,
    traceId?: string
  ): Promise<Response>;
}

interface ArtifactRow {
  tenant_id: string;
  id: string;
  subject: string;
  filename: string;
  mime_type: string;
  size: number;
  sha256: string;
  storage_key: string;
  created_at: number;
}

interface CursorPayload {
  createdAt: number;
  id: string;
}

const BLOCKED_MIME_TYPES = new Set<string>([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "application/ecmascript",
  "text/ecmascript",
  "application/x-executable",
  "application/x-elf",
  "application/x-mach-binary",
  "application/x-dosexec",
  "application/x-msdos-program",
  "application/x-msdownload",
  "application/vnd.microsoft.portable-executable",
  "application/x-sh",
  "application/x-shellscript",
  "text/x-shellscript",
  "application/x-bat",
]);

const BLOCKED_EXTENSIONS = new Set<string>([
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".svgz",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".msi",
  ".bat",
  ".cmd",
  ".com",
  ".scr",
  ".vbs",
  ".ps1",
]);

const ACTIVE_MARKUP_RULES: ReadonlyArray<{ rule: string; pattern: RegExp }> = [
  { rule: "script_tag", pattern: /<\s*\/?\s*script\b/i },
  { rule: "javascript_uri", pattern: /javascript\s*:/i },
  { rule: "vbscript_uri", pattern: /vbscript\s*:/i },
  { rule: "data_html_uri", pattern: /data\s*:\s*text\/html/i },
  {
    rule: "inline_event_handler",
    pattern: /\bon(?:error|load|click|mouseover|focus|blur|submit|input|change|toggle|animationstart)\s*=/i,
  },
  { rule: "svg_tag", pattern: /<\s*svg\b/i },
  { rule: "html_doctype", pattern: /<\s*!doctype\s+html\b/i },
  { rule: "html_tag", pattern: /<\s*html\b/i },
  { rule: "iframe_tag", pattern: /<\s*iframe\b/i },
  { rule: "object_embed_tag", pattern: /<\s*(?:object|embed)\b/i },
];

export function formatArtifactUri(artifactId: string): string {
  const safeId = assertSafePathSegment(artifactId, "artifactId");
  return `${ARTIFACT_URI_PREFIX}${safeId}`;
}

export function parseArtifactUri(uri: string): string | null {
  if (typeof uri !== "string" || !uri.startsWith(ARTIFACT_URI_PREFIX)) {
    return null;
  }
  const rest = uri.slice(ARTIFACT_URI_PREFIX.length);
  try {
    return assertSafePathSegment(rest, "artifactId");
  } catch {
    return null;
  }
}

function hasMagicPrefix(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.byteLength < prefix.length) {
    return false;
  }
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) {
      return false;
    }
  }
  return true;
}

function normalizeMimeType(mimeType: string): string {
  return mimeType.split(";")[0].trim().toLowerCase();
}

/**
 * Inspect artifact bytes, MIME type, and filename for executable binaries
 * (ELF, Mach-O, PE/MZ, shebang `#!`) and active markup (`text/html`,
 * `image/svg+xml`, `<script`, `javascript:`, `onerror=`).
 * Throws `GatewayError("BAD_REQUEST", ...)` (HTTP 400) if unsafe.
 */
export function inspectArtifactSafety(input: ArtifactSafetyInput): ArtifactSafetyResult {
  const { bytes, filename } = input;
  const normalizedMime = normalizeMimeType(input.mimeType || "");

  if (!normalizedMime) {
    throw new GatewayError("BAD_REQUEST", "Artifact mimeType is required", {
      details: { category: "validation", rule: "missing_mime_type" },
    });
  }

  // 1. MIME type blocklist
  if (BLOCKED_MIME_TYPES.has(normalizedMime)) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Blocked artifact MIME type '${normalizedMime}' (executable or active markup not permitted)`,
      { details: { category: "active_markup_or_executable", rule: "blocked_mime_type", mimeType: normalizedMime } }
    );
  }

  // 2. Filename extension blocklist
  if (filename) {
    const ext = extname(filename).toLowerCase();
    if (ext && BLOCKED_EXTENSIONS.has(ext)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Blocked artifact file extension '${ext}' (executable or active markup not permitted)`,
        { details: { category: "active_markup_or_executable", rule: "blocked_extension", extension: ext } }
      );
    }
  }

  // 3. Binary executable magic-byte signatures
  // ELF: 0x7f 'E' 'L' 'F'
  if (hasMagicPrefix(bytes, [0x7f, 0x45, 0x4c, 0x46])) {
    throw new GatewayError("BAD_REQUEST", "Blocked ELF executable artifact", {
      details: { category: "executable", rule: "elf_magic" },
    });
  }

  // Mach-O (64-bit LE/BE, 32-bit LE/BE, Universal/Fat)
  if (
    hasMagicPrefix(bytes, [0xcf, 0xfa, 0xed, 0xfe]) ||
    hasMagicPrefix(bytes, [0xfe, 0xed, 0xfa, 0xcf]) ||
    hasMagicPrefix(bytes, [0xce, 0xfa, 0xed, 0xfe]) ||
    hasMagicPrefix(bytes, [0xfe, 0xed, 0xfa, 0xce]) ||
    hasMagicPrefix(bytes, [0xca, 0xfe, 0xba, 0xbe]) ||
    hasMagicPrefix(bytes, [0xbe, 0xba, 0xfe, 0xca])
  ) {
    throw new GatewayError("BAD_REQUEST", "Blocked Mach-O executable artifact", {
      details: { category: "executable", rule: "macho_magic" },
    });
  }

  // PE / DOS MZ: 'M' 'Z'
  if (hasMagicPrefix(bytes, [0x4d, 0x5a])) {
    throw new GatewayError("BAD_REQUEST", "Blocked PE/MZ executable artifact", {
      details: { category: "executable", rule: "pe_mz_magic" },
    });
  }

  // Shebang script: '#!' (with or without leading UTF-8 BOM)
  if (
    hasMagicPrefix(bytes, [0x23, 0x21]) ||
    hasMagicPrefix(bytes, [0xef, 0xbb, 0xbf, 0x23, 0x21])
  ) {
    throw new GatewayError("BAD_REQUEST", "Blocked shebang script artifact", {
      details: { category: "executable", rule: "shebang_script" },
    });
  }

  // 4. Active markup content scan (full payload to prevent padding-prefix bypass)
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    .toString("utf8")
    .replace(/\u0000/g, "");

  for (const { rule, pattern } of ACTIVE_MARKUP_RULES) {
    if (pattern.test(text)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Blocked active markup detected in artifact content (${rule})`,
        { details: { category: "active_markup", rule } }
      );
    }
  }

  return { safe: true };
}

function secretToBuffer(secret: string | Uint8Array): Buffer {
  if (secret instanceof Uint8Array) {
    if (secret.byteLength === 0) {
      throw new GatewayError("BAD_REQUEST", "Artifact intent secret must not be empty");
    }
    return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
  }
  if (typeof secret !== "string" || secret.length === 0) {
    throw new GatewayError("BAD_REQUEST", "Artifact intent secret must not be empty");
  }
  return Buffer.from(secret, "utf8");
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Sign a short-lived HMAC-SHA256 `Artifact-Intent` header token bound to
 * `(tenantId, artifactId, action, exp)`.
 */
export function signArtifactIntent(
  claims: ArtifactIntentClaims,
  secret: string | Uint8Array
): string {
  assertSafePathSegment(claims.tenantId, "tenantId");
  assertSafePathSegment(claims.artifactId, "artifactId");
  if (claims.action !== "upload" && claims.action !== "download") {
    throw new GatewayError("BAD_REQUEST", "Artifact intent action must be 'upload' or 'download'");
  }
  if (!Number.isFinite(claims.exp) || claims.exp <= 0) {
    throw new GatewayError("BAD_REQUEST", "Artifact intent exp must be a positive timestamp");
  }

  const normalizedClaims: ArtifactIntentClaims = {
    tenantId: claims.tenantId,
    artifactId: claims.artifactId,
    action: claims.action,
    exp: Math.trunc(claims.exp),
    ...(claims.expectedSha256 ? { expectedSha256: claims.expectedSha256.toLowerCase() } : {}),
    ...(claims.maxBytes !== undefined ? { maxBytes: claims.maxBytes } : {}),
    ...(claims.filename !== undefined ? { filename: claims.filename } : {}),
    ...(claims.mimeType !== undefined ? { mimeType: claims.mimeType } : {}),
  };

  const payloadB64 = Buffer.from(canonicalJson(normalizedClaims), "utf8").toString("base64url");
  const signingInput = `v1.${payloadB64}`;
  const sigB64 = createHmac("sha256", secretToBuffer(secret))
    .update(signingInput, "utf8")
    .digest("base64url");

  return `${signingInput}.${sigB64}`;
}

/**
 * Verify a short-lived HMAC-SHA256 `Artifact-Intent` header token in constant time
 * and validate tenant, artifactId, action, and expiration.
 */
export function verifyArtifactIntent(
  token: string,
  secret: string | Uint8Array,
  expected: VerifyArtifactIntentExpected
): ArtifactIntentClaims {
  if (typeof token !== "string" || token.trim().length === 0) {
    throw new GatewayError("INVALID_TOKEN", "Missing Artifact-Intent token");
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) {
    throw new GatewayError("INVALID_TOKEN", "Malformed Artifact-Intent token");
  }

  const [version, payloadB64, providedSigB64] = parts;
  const signingInput = `${version}.${payloadB64}`;
  const expectedSigB64 = createHmac("sha256", secretToBuffer(secret))
    .update(signingInput, "utf8")
    .digest("base64url");

  const providedBuf = Buffer.from(providedSigB64, "utf8");
  const expectedBuf = Buffer.from(expectedSigB64, "utf8");
  if (providedBuf.byteLength !== expectedBuf.byteLength || !timingSafeEqual(providedBuf, expectedBuf)) {
    throw new GatewayError("INVALID_TOKEN", "Invalid Artifact-Intent signature");
  }

  let claims: ArtifactIntentClaims;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    claims = parsed as ArtifactIntentClaims;
  } catch {
    throw new GatewayError("INVALID_TOKEN", "Malformed Artifact-Intent payload");
  }

  if (
    typeof claims.tenantId !== "string" ||
    typeof claims.artifactId !== "string" ||
    (claims.action !== "upload" && claims.action !== "download") ||
    typeof claims.exp !== "number" ||
    !Number.isFinite(claims.exp)
  ) {
    throw new GatewayError("INVALID_TOKEN", "Incomplete Artifact-Intent claims");
  }

  const nowMs = expected.nowMs ?? Date.now();
  if (nowMs >= claims.exp) {
    throw new GatewayError("INVALID_TOKEN", "Artifact-Intent token has expired");
  }

  if (claims.tenantId !== expected.tenantId) {
    throw new GatewayError("INVALID_TOKEN", "Artifact-Intent tenant mismatch");
  }

  if (claims.artifactId !== expected.artifactId) {
    throw new GatewayError("INVALID_TOKEN", "Artifact-Intent artifactId mismatch");
  }

  if (claims.action !== expected.action) {
    throw new GatewayError(
      "INVALID_TOKEN",
      `Artifact-Intent action mismatch: expected '${expected.action}'`
    );
  }

  return claims;
}

function assertSafeFilename(filename: string): string {
  if (typeof filename !== "string" || filename.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Artifact filename must be a non-empty string");
  }
  const trimmed = filename.trim();
  if (
    trimmed.length > 255 ||
    trimmed.includes("\0") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.includes("..") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    throw new GatewayError("BAD_REQUEST", "Invalid artifact filename");
  }
  return trimmed;
}

function assertValidSha256Hex(digest: string): string {
  const normalized = digest.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new GatewayError("BAD_REQUEST", "expectedSha256 must be a 64-character lowercase hex digest");
  }
  return normalized;
}

function mapArtifactRow(row: ArtifactRow): ArtifactRecord {
  const id = String(row.id);
  return {
    tenantId: String(row.tenant_id),
    id,
    subject: String(row.subject),
    filename: String(row.filename),
    mimeType: String(row.mime_type),
    size: Number(row.size),
    sha256: String(row.sha256),
    storageKey: String(row.storage_key),
    uri: formatArtifactUri(id),
    createdAt: Number(row.created_at),
  };
}

function encodeCursor(cursor: CursorPayload): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

function decodeCursor(raw: string): CursorPayload {
  try {
    const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as unknown;
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      typeof (parsed as CursorPayload).createdAt === "number" &&
      Number.isFinite((parsed as CursorPayload).createdAt) &&
      typeof (parsed as CursorPayload).id === "string" &&
      (parsed as CursorPayload).id.length > 0
    ) {
      return {
        createdAt: (parsed as CursorPayload).createdAt,
        id: (parsed as CursorPayload).id,
      };
    }
  } catch {
    // fall through
  }
  throw new GatewayError("BAD_REQUEST", "Invalid artifacts pagination cursor");
}

function sanitizeHeaderFilename(filename: string): string {
  return filename.replace(/["\\\r\n]/g, "_");
}

export function createArtifactGateway(deps: Deps & ArtifactGatewayPorts): ArtifactGateway {
  const { db, clock, id, store, intentSecret } = deps;
  const maxBytes = deps.maxBytes ?? DEFAULT_ARTIFACT_MAX_BYTES;
  const intentTtlMs = deps.intentTtlMs ?? DEFAULT_ARTIFACT_INTENT_TTL_MS;

  if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
    throw new GatewayError("BAD_REQUEST", "Artifact maxBytes must be a positive integer");
  }
  if (!Number.isFinite(intentTtlMs) || intentTtlMs <= 0) {
    throw new GatewayError("BAD_REQUEST", "Artifact intentTtlMs must be positive");
  }

  // Validate intent secret early
  secretToBuffer(intentSecret);

  function fetchRow(tenantId: TenantId, artifactId: string): ArtifactRow | undefined {
    assertSafePathSegment(tenantId, "tenantId");
    assertSafePathSegment(artifactId, "artifactId");
    return db.get<ArtifactRow>(
      `SELECT * FROM artifacts WHERE tenant_id = ? AND id = ?`,
      [tenantId, artifactId]
    );
  }

  function getMetadata(tenantId: TenantId, artifactId: string): ArtifactRecord {
    const row = fetchRow(tenantId, artifactId);
    if (row === undefined) {
      throw new GatewayError("NOT_FOUND", "Artifact not found");
    }
    return mapArtifactRow(row);
  }

  function verifyIntent(
    token: string,
    expected: { tenantId: TenantId; artifactId: string; action: ArtifactIntentAction }
  ): ArtifactIntentClaims {
    return verifyArtifactIntent(token, intentSecret, {
      ...expected,
      nowMs: clock.now(),
    });
  }

  async function put(input: PutArtifactInput): Promise<ArtifactRecord> {
    const tenantId = assertSafePathSegment(input.tenantId, "tenantId");
    const artifactId = assertSafePathSegment(input.artifactId ?? id(), "artifactId");
    const filename = assertSafeFilename(input.filename);
    if (typeof input.subject !== "string" || input.subject.trim().length === 0) {
      throw new GatewayError("BAD_REQUEST", "Artifact subject must be a non-empty string");
    }

    let effectiveMaxBytes = maxBytes;
    let claimSha256: string | undefined;

    if (input.intentToken !== undefined) {
      const claims = verifyIntent(input.intentToken, {
        tenantId,
        artifactId,
        action: "upload",
      });
      if (claims.maxBytes !== undefined) {
        effectiveMaxBytes = Math.min(effectiveMaxBytes, claims.maxBytes);
      }
      if (claims.expectedSha256 !== undefined) {
        claimSha256 = assertValidSha256Hex(claims.expectedSha256);
      }
    }

    if (input.bytes.byteLength > effectiveMaxBytes) {
      throw new GatewayError(
        "PAYLOAD_TOO_LARGE",
        `Artifact size ${input.bytes.byteLength} exceeds maximum allowed ${effectiveMaxBytes} bytes`,
        { details: { size: input.bytes.byteLength, maxBytes: effectiveMaxBytes } }
      );
    }

    const actualSha256 = sha256Hex(input.bytes);

    if (input.expectedSha256 !== undefined) {
      const expected = assertValidSha256Hex(input.expectedSha256);
      if (!constantTimeHexEqual(expected, actualSha256)) {
        throw new GatewayError("BAD_REQUEST", "Artifact SHA-256 digest mismatch", {
          details: { expected, actual: actualSha256 },
        });
      }
    }

    if (claimSha256 !== undefined && !constantTimeHexEqual(claimSha256, actualSha256)) {
      throw new GatewayError("BAD_REQUEST", "Artifact SHA-256 digest does not match intent", {
        details: { expected: claimSha256, actual: actualSha256 },
      });
    }

    // Reject executable binaries and active markup before writing bytes to disk
    inspectArtifactSafety({
      filename,
      mimeType: input.mimeType,
      bytes: input.bytes,
    });

    const normalizedMime = normalizeMimeType(input.mimeType);

    // Ensure no conflicting existing artifact row before touching disk
    if (fetchRow(tenantId, artifactId) !== undefined) {
      throw new GatewayError("CONFLICT", "Artifact ID already exists for this tenant");
    }

    // Write raw bytes outside SQLite transaction
    const written = await store.write(tenantId, artifactId, input.bytes);
    const now = clock.now();

    try {
      db.transaction(() => {
        db.run(
          `INSERT INTO artifacts (
             tenant_id, id, subject, filename, mime_type, size, sha256, storage_key, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            tenantId,
            artifactId,
            input.subject,
            filename,
            normalizedMime,
            input.bytes.byteLength,
            actualSha256,
            written.storageKey,
            now,
          ]
        );
      });
    } catch (err) {
      // Roll back disk file if SQLite insert failed
      await store.delete(tenantId, artifactId).catch(() => {});
      throw err;
    }

    return getMetadata(tenantId, artifactId);
  }

  async function get(
    tenantId: TenantId,
    artifactId: string,
    opts?: { intentToken?: string }
  ): Promise<ArtifactDownloadResult> {
    if (opts?.intentToken !== undefined) {
      verifyIntent(opts.intentToken, {
        tenantId,
        artifactId,
        action: "download",
      });
    }

    // Strictly tenant-scoped metadata lookup (404 on cross-tenant)
    const record = getMetadata(tenantId, artifactId);
    const bytes = await store.read(tenantId, artifactId);
    if (bytes === null) {
      throw new GatewayError("NOT_FOUND", "Artifact bytes missing from filesystem store");
    }

    const actualSha256 = sha256Hex(bytes);
    if (bytes.byteLength !== record.size || !constantTimeHexEqual(actualSha256, record.sha256)) {
      throw new GatewayError("INTERNAL_ERROR", "Stored artifact failed SHA-256 integrity check");
    }

    return { record, bytes };
  }

  return {
    createIntent(input: CreateArtifactIntentInput): SignedArtifactIntent {
      const tenantId = assertSafePathSegment(input.tenantId, "tenantId");
      const artifactId = assertSafePathSegment(input.artifactId ?? id(), "artifactId");

      if (input.action === "download") {
        // Enforce tenant isolation at intent creation time as well (404 on cross-tenant)
        getMetadata(tenantId, artifactId);
      }

      const ttl = input.ttlMs ?? intentTtlMs;
      if (!Number.isFinite(ttl) || ttl <= 0) {
        throw new GatewayError("BAD_REQUEST", "Intent ttlMs must be a positive number");
      }

      let expectedSha256: string | undefined;
      if (input.expectedSha256 !== undefined) {
        expectedSha256 = assertValidSha256Hex(input.expectedSha256);
      }

      const boundedMaxBytes =
        input.maxBytes !== undefined ? Math.min(maxBytes, input.maxBytes) : maxBytes;
      if (!Number.isInteger(boundedMaxBytes) || boundedMaxBytes <= 0) {
        throw new GatewayError("BAD_REQUEST", "Intent maxBytes must be a positive integer");
      }

      const claims: ArtifactIntentClaims = {
        tenantId,
        artifactId,
        action: input.action,
        exp: clock.now() + Math.trunc(ttl),
        ...(expectedSha256 ? { expectedSha256 } : {}),
        ...(input.action === "upload" ? { maxBytes: boundedMaxBytes } : {}),
        ...(input.filename ? { filename: assertSafeFilename(input.filename) } : {}),
        ...(input.mimeType ? { mimeType: normalizeMimeType(input.mimeType) } : {}),
      };

      const token = signArtifactIntent(claims, intentSecret);
      return {
        token,
        headerName: ARTIFACT_INTENT_HEADER,
        claims,
        transferPath: `/api/v1/artifact-transfers/${artifactId}`,
      };
    },

    verifyIntent,

    put,

    getMetadata,

    get,

    list(tenantId: TenantId, opts: ListArtifactsOptions = {}): ArtifactListResult {
      const safeTenant = assertSafePathSegment(tenantId, "tenantId");
      const limit = opts.limit ?? DEFAULT_LIST_LIMIT;
      if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST_LIMIT) {
        throw new GatewayError(
          "BAD_REQUEST",
          `limit must be an integer between 1 and ${MAX_LIST_LIMIT}`
        );
      }

      const conditions = ["tenant_id = ?"];
      const params: SqlBinding[] = [safeTenant];

      if (opts.cursor !== undefined) {
        const decoded = decodeCursor(opts.cursor);
        conditions.push("(created_at < ? OR (created_at = ? AND id < ?))");
        params.push(decoded.createdAt, decoded.createdAt, decoded.id);
      }
      params.push(limit + 1);

      const rows = db.all<ArtifactRow>(
        `SELECT * FROM artifacts
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
        params
      );

      const hasMore = rows.length > limit;
      const pageRows = hasMore ? rows.slice(0, limit) : rows;
      const items = pageRows.map(mapArtifactRow);
      let nextCursor: string | undefined;
      if (hasMore && items.length > 0) {
        const last = items[items.length - 1];
        nextCursor = encodeCursor({ createdAt: last.createdAt, id: last.id });
      }
      return { items, ...(nextCursor ? { nextCursor } : {}) };
    },

    async delete(tenantId: TenantId, artifactId: string): Promise<{ deleted: true; id: string }> {
      // Strictly tenant-scoped check -> 404 if missing or belongs to another tenant
      getMetadata(tenantId, artifactId);

      db.transaction(() => {
        const res = db.run(`DELETE FROM artifacts WHERE tenant_id = ? AND id = ?`, [
          tenantId,
          artifactId,
        ]);
        if (res.changes === 0) {
          throw new GatewayError("NOT_FOUND", "Artifact not found");
        }
      });

      await store.delete(tenantId, artifactId);
      return { deleted: true, id: artifactId };
    },

    async handleTransferRequest(
      request: Request,
      principal: { tenantId: TenantId; subject: string },
      artifactId: string,
      traceId: string = id()
    ): Promise<Response> {
      try {
        const method = request.method.toUpperCase();
        const intentToken = request.headers.get(ARTIFACT_INTENT_HEADER);
        if (!intentToken) {
          throw new GatewayError("INVALID_TOKEN", `Missing required ${ARTIFACT_INTENT_HEADER} header`);
        }

        if (method === "PUT") {
          const claims = verifyIntent(intentToken, {
            tenantId: principal.tenantId,
            artifactId,
            action: "upload",
          });

          const effectiveMax = Math.min(maxBytes, claims.maxBytes ?? maxBytes);
          const contentLengthHeader = request.headers.get("content-length");
          if (contentLengthHeader !== null) {
            const declared = Number(contentLengthHeader);
            if (Number.isFinite(declared) && declared > effectiveMax) {
              throw new GatewayError(
                "PAYLOAD_TOO_LARGE",
                `Declared content-length ${declared} exceeds maxBytes ${effectiveMax}`
              );
            }
          }

          const arrayBuf = await request.arrayBuffer();
          const bytes = new Uint8Array(arrayBuf);
          const headerSha256 = request.headers.get("x-artifact-sha256") ?? undefined;
          const filename =
            claims.filename ??
            request.headers.get("x-artifact-filename") ??
            `${artifactId}.bin`;
          const mimeType =
            claims.mimeType ??
            request.headers.get("content-type") ??
            "application/octet-stream";

          const record = await put({
            tenantId: principal.tenantId,
            subject: principal.subject,
            artifactId,
            filename,
            mimeType,
            bytes,
            expectedSha256: headerSha256 ?? claims.expectedSha256,
            intentToken,
          });

          return new Response(
            JSON.stringify({
              data: record,
              meta: { requestId: traceId },
            }),
            {
              status: 201,
              headers: {
                "content-type": "application/json; charset=utf-8",
                "x-artifact-sha256": record.sha256,
                "cache-control": "no-store",
              },
            }
          );
        }

        if (method === "GET") {
          const { record, bytes } = await get(principal.tenantId, artifactId, {
            intentToken,
          });
          // Copy into a dedicated ArrayBuffer-backed Uint8Array for strict Fetch Response typing
          const bodyCopy = new Uint8Array(bytes.byteLength);
          bodyCopy.set(bytes);

          return new Response(bodyCopy, {
            status: 200,
            headers: {
              "content-type": record.mimeType,
              "content-length": String(record.size),
              "x-artifact-sha256": record.sha256,
              "x-content-type-options": "nosniff",
              "content-disposition": `attachment; filename="${sanitizeHeaderFilename(record.filename)}"`,
              "cache-control": "private, no-store",
            },
          });
        }

        throw new GatewayError("BAD_REQUEST", `Unsupported transfer method '${method}'`);
      } catch (err) {
        if (err instanceof GatewayError) {
          return new Response(JSON.stringify(err.toEnvelope(traceId)), {
            status: err.httpStatus,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "cache-control": "no-store",
            },
          });
        }
        const wrapped = new GatewayError("INTERNAL_ERROR", "Artifact transfer failed");
        return new Response(JSON.stringify(wrapped.toEnvelope(traceId)), {
          status: 500,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store",
          },
        });
      }
    },
  };
}
