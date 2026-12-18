/**
 * AES-256-GCM sealed Console Session Cookie (`ags_console_session`) with CSRF binding
 * and strict Separation of Duties enforcement (BR-mcp-gateway-002 / BR-mcp-gateway-008).
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { z } from "zod";
import {
  GatewayError,
  SCOPES,
  type PlanTier,
  type Principal,
  type TenantId,
} from "../contracts.js";

export const CONSOLE_SESSION_COOKIE_NAME = "ags_console_session";
export const CONSOLE_CSRF_HEADER_NAME = "x-csrf-token";
export const DEFAULT_CONSOLE_SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 hours

const SESSION_VERSION = "v1";
const SESSION_AAD = Buffer.from("ags_console_session:v1", "utf8");
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export interface ConsoleSessionPayload {
  v: 1;
  tenantId: TenantId;
  subject: string;
  plan: PlanTier;
  scopes: readonly string[];
  roles: readonly string[];
  authMethod: "personal" | "oauth" | "disabled";
  csrfToken: string;
  issuedAt: number;
  expiresAt: number;
}

export interface SealConsoleSessionOptions {
  nowMs?: number;
  ttlSeconds?: number;
  secure?: boolean;
  csrfToken?: string;
}

export interface SealedConsoleSession {
  token: string;
  csrfToken: string;
  expiresAt: number;
  setCookieHeader: string;
}

export interface OpenConsoleSessionOptions {
  nowMs?: number;
  csrfToken?: string | null;
}

const SESSION_PAYLOAD_SCHEMA = z
  .object({
    v: z.literal(1),
    tenantId: z.string().min(1),
    subject: z.string().min(1),
    plan: z.enum(["free", "pro", "team"]),
    scopes: z.array(z.string()),
    roles: z.array(z.string()),
    authMethod: z.enum(["personal", "oauth", "disabled"]),
    csrfToken: z.string().min(16),
    issuedAt: z.number().int().nonnegative(),
    expiresAt: z.number().int().positive(),
  })
  .strict();

function deriveSessionKey(secret: string | Uint8Array): Buffer {
  if (typeof secret === "string") {
    if (secret.length < 16) {
      throw new GatewayError(
        "INTERNAL_ERROR",
        "Console session secret must be at least 16 characters"
      );
    }
    return createHash("sha256")
      .update("ags-console-session-key:v1:")
      .update(secret, "utf8")
      .digest();
  }
  if (secret.byteLength !== 32) {
    throw new GatewayError(
      "INTERNAL_ERROR",
      "Binary console session secret must be exactly 32 bytes"
    );
  }
  return Buffer.from(secret);
}

/**
 * Parse a raw HTTP `Cookie` header into a Map<name, value>.
 * If a cookie name appears more than once, returns only the first occurrence in the map.
 */
export function parseCookieHeader(
  cookieHeader: string | null
): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!cookieHeader) {
    return cookies;
  }
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    const value = part.slice(eqIdx + 1).trim();
    if (name.length > 0 && !cookies.has(name)) {
      cookies.set(name, value);
    }
  }
  return cookies;
}

/**
 * Extract `ags_console_session` cookie value from a Cookie header.
 * Rejects duplicate `ags_console_session` cookie smuggling attempts with `INVALID_TOKEN`.
 */
export function extractConsoleSessionCookie(
  cookieHeader: string | null
): string | undefined {
  if (!cookieHeader) {
    return undefined;
  }
  let found: string | undefined;
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (name !== CONSOLE_SESSION_COOKIE_NAME) {
      continue;
    }
    if (found !== undefined) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "Duplicate console session cookies are not allowed"
      );
    }
    found = part.slice(eqIdx + 1).trim();
  }
  return found;
}

/** Constant-time CSRF token verification against the session-bound CSRF secret. */
export function verifyConsoleCsrfToken(
  expectedCsrf: string,
  providedCsrf: string | null | undefined
): boolean {
  if (!expectedCsrf || !providedCsrf) {
    return false;
  }
  const a = Buffer.from(expectedCsrf, "utf8");
  const b = Buffer.from(providedCsrf, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/** Build a `Set-Cookie` header that expires and clears `ags_console_session`. */
export function buildClearConsoleSessionCookie(secure = false): string {
  const parts = [
    `${CONSOLE_SESSION_COOKIE_NAME}=`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/console",
    "Max-Age=0",
  ];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

/**
 * Seal a Console session into an AES-256-GCM authenticated cookie token with CSRF binding.
 *
 * STRICT SoD INVARIANT (E-mcp-gateway-002):
 * Rejects any principal carrying `mcp:invoke` or authenticated as a `service_principal`.
 */
export function sealConsoleSession(
  principal: Principal,
  secret: string | Uint8Array,
  opts: SealConsoleSessionOptions = {}
): SealedConsoleSession {
  if (
    principal.scopes.includes(SCOPES.MCP_INVOKE) ||
    principal.authMethod === "service_principal"
  ) {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Console session cannot be created for a principal with mcp:invoke scope or service_principal identity"
    );
  }

  const ttlSeconds = opts.ttlSeconds ?? DEFAULT_CONSOLE_SESSION_TTL_SECONDS;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1) {
    throw new GatewayError(
      "BAD_REQUEST",
      "Console session ttlSeconds must be a positive integer"
    );
  }

  const nowMs = opts.nowMs ?? Date.now();
  const expiresAt = nowMs + ttlSeconds * 1000;
  const csrfToken = opts.csrfToken ?? randomBytes(32).toString("base64url");
  if (csrfToken.length < 16) {
    throw new GatewayError(
      "BAD_REQUEST",
      "Console session csrfToken must be at least 16 characters"
    );
  }

  const payload: ConsoleSessionPayload = {
    v: 1,
    tenantId: principal.tenantId,
    subject: principal.subject,
    plan: principal.plan,
    scopes: [...principal.scopes],
    roles: [...principal.roles],
    authMethod: principal.authMethod,
    csrfToken,
    issuedAt: nowMs,
    expiresAt,
  };

  const key = deriveSessionKey(secret);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(SESSION_AAD);

  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const token = [
    SESSION_VERSION,
    iv.toString("base64url"),
    ciphertext.toString("base64url"),
    authTag.toString("base64url"),
  ].join(".");

  const cookieParts = [
    `${CONSOLE_SESSION_COOKIE_NAME}=${token}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/console",
    `Max-Age=${ttlSeconds}`,
  ];
  if (opts.secure) {
    cookieParts.push("Secure");
  }

  return {
    token,
    csrfToken,
    expiresAt,
    setCookieHeader: cookieParts.join("; "),
  };
}

/**
 * Decrypt and verify an AES-256-GCM sealed `ags_console_session` cookie token.
 * Rejects tampered, malformed, expired, CSRF-mismatched, or `mcp:invoke`-carrying sessions.
 */
export function openConsoleSession(
  token: string,
  secret: string | Uint8Array,
  opts: OpenConsoleSessionOptions = {}
): ConsoleSessionPayload {
  const parts = token.split(".");
  if (parts.length !== 4 || parts[0] !== SESSION_VERSION) {
    throw new GatewayError("INVALID_TOKEN", "Malformed console session token");
  }

  const [, ivB64, ctB64, tagB64] = parts;
  if (
    !BASE64URL_RE.test(ivB64) ||
    !BASE64URL_RE.test(ctB64) ||
    !BASE64URL_RE.test(tagB64)
  ) {
    throw new GatewayError("INVALID_TOKEN", "Invalid console session encoding");
  }

  const iv = Buffer.from(ivB64, "base64url");
  const ciphertext = Buffer.from(ctB64, "base64url");
  const authTag = Buffer.from(tagB64, "base64url");
  if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
    throw new GatewayError("INVALID_TOKEN", "Invalid console session framing");
  }

  const key = deriveSessionKey(secret);
  let plaintext: Buffer;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(SESSION_AAD);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new GatewayError(
      "INVALID_TOKEN",
      "Invalid or tampered console session token"
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new GatewayError("INVALID_TOKEN", "Corrupted console session payload");
  }

  const validated = SESSION_PAYLOAD_SCHEMA.safeParse(parsedJson);
  if (!validated.success) {
    throw new GatewayError("INVALID_TOKEN", "Invalid console session claims");
  }

  const payload: ConsoleSessionPayload = validated.data;
  const nowMs = opts.nowMs ?? Date.now();
  if (payload.expiresAt <= nowMs) {
    throw new GatewayError("INVALID_TOKEN", "Console session has expired");
  }

  if (payload.scopes.includes(SCOPES.MCP_INVOKE)) {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Console session must not carry mcp:invoke scope"
    );
  }

  if (opts.csrfToken !== undefined) {
    if (!verifyConsoleCsrfToken(payload.csrfToken, opts.csrfToken)) {
      throw new GatewayError("INVALID_TOKEN", "Invalid console CSRF token");
    }
  }

  return payload;
}
