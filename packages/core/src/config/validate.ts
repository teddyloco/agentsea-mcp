/**
 * Strict Dual-Mode configuration validator for @agentsea/mcp-gateway.
 * Enforces BR-mcp-gateway-001 (@policy auth.dual_mode) and fail-closed startup invariants.
 */

import { randomBytes } from "node:crypto";
import { z } from "zod";
import {
  DEFAULT_PLAN_LIMITS,
  GatewayError,
  sha256Hex,
  type AuthMode,
  type GatewayConfig,
  type PlanLimits,
  type PlanTier,
  type VaultKeyEntry,
} from "../contracts.js";
import type { RawEnvConfig } from "./env.js";

export interface ConfigValidationIssue {
  field: string;
  message: string;
}

export class ConfigValidationError extends GatewayError {
  readonly issues: readonly ConfigValidationIssue[];

  constructor(issues: readonly ConfigValidationIssue[]) {
    const summary = issues.map((i) => `${i.field}: ${i.message}`).join("; ");
    super("BAD_REQUEST", `Invalid gateway configuration: ${summary}`, {
      details: {
        issues: issues.map((i) => ({ field: i.field, message: i.message })),
      },
    });
    this.name = "ConfigValidationError";
    this.issues = issues;
  }
}

export interface ValidateConfigOptions {
  /**
   * Explicit opt-in dev/test fallback keyring for Mode A (`personal` / `disabled`) only.
   * Defaults to `false` (fail-closed: missing VAULT_KEYRING_JSON is rejected).
   */
  allowDevKeyringFallback?: boolean;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const SHA256_LOWER_HEX_RE = /^[0-9a-f]{64}$/;
const BASE64_32_PADDED_RE = /^[A-Za-z0-9+/]{43}=$/;
const BASE64URL_32_RE = /^[A-Za-z0-9_-]{43}=?$/;

const AUTH_MODE_SCHEMA = z.enum(["personal", "disabled", "required", "optional"]);

const NONNEG_INT = z.number().int().min(0);

const PLAN_LIMITS_PARTIAL_SCHEMA = z
  .object({
    connections: NONNEG_INT.optional(),
    callsPerDay: NONNEG_INT.optional(),
    callsPerMinute: NONNEG_INT.optional(),
    auditRetentionDays: NONNEG_INT.optional(),
    concurrentJobs: NONNEG_INT.optional(),
  })
  .strict();

const PLAN_LIMITS_OVERRIDE_SCHEMA = z
  .object({
    free: PLAN_LIMITS_PARTIAL_SCHEMA.optional(),
    pro: PLAN_LIMITS_PARTIAL_SCHEMA.optional(),
    team: PLAN_LIMITS_PARTIAL_SCHEMA.optional(),
  })
  .strict();

const VAULT_KEY_ENTRY_SCHEMA = z
  .object({
    keyId: z.string().trim().min(1, "keyId must be non-empty").max(64),
    keyMaterial: z.string().trim().min(1, "keyMaterial must be non-empty"),
  })
  .strict();

const VAULT_KEYRING_SCHEMA = z.array(VAULT_KEY_ENTRY_SCHEMA).min(1);

/** Return true iff `host` is strictly a loopback bind host (`127.0.0.1`, `::1`, or `localhost`). */
export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase());
}

/**
 * Decode a 32-byte AES-256 vault key from either 64-character hex or canonical base64/base64url.
 * Returns null if the encoding is malformed or does not decode to exactly 32 bytes.
 */
export function decodeVaultKeyMaterial(keyMaterial: string): Uint8Array | null {
  const trimmed = keyMaterial.trim();
  if (HEX_64_RE.test(trimmed)) {
    const buf = Buffer.from(trimmed, "hex");
    return buf.length === 32 ? new Uint8Array(buf) : null;
  }

  if (BASE64_32_PADDED_RE.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.length !== 32 || buf.toString("base64") !== trimmed) {
      return null;
    }
    return new Uint8Array(buf);
  }

  if (BASE64URL_32_RE.test(trimmed)) {
    const standard = trimmed
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .replace(/=+$/, "");
    const padded = `${standard}=`;
    const buf = Buffer.from(padded, "base64");
    if (buf.length !== 32 || buf.toString("base64") !== padded) {
      return null;
    }
    return new Uint8Array(buf);
  }

  return null;
}

/** Helper for local tests/dev harnesses to generate a valid 32-byte vault keyring. */
export function createDevTestVaultKeyring(keyId = "dev-k1"): {
  vaultKeys: readonly VaultKeyEntry[];
  activeVaultKeyId: string;
  vaultKeyringJson: string;
} {
  const entry: VaultKeyEntry = {
    keyId,
    keyMaterial: randomBytes(32).toString("base64"),
  };
  return {
    vaultKeys: [entry],
    activeVaultKeyId: keyId,
    vaultKeyringJson: JSON.stringify([entry]),
  };
}

function parseHttpUrl(
  raw: string,
  requireHttps: boolean
): { ok: true; normalized: string } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: "must be a valid URL" };
  }
  if (requireHttps) {
    if (parsed.protocol !== "https:") {
      return { ok: false, reason: "must use https:// scheme" };
    }
  } else if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "must use http:// or https:// scheme" };
  }
  if (!parsed.hostname) {
    return { ok: false, reason: "must include a valid hostname" };
  }
  return { ok: true, normalized: parsed.toString().replace(/\/+$/, "") };
}

function cloneDefaultPlanLimits(): Record<PlanTier, PlanLimits> {
  return {
    free: { ...DEFAULT_PLAN_LIMITS.free },
    pro: { ...DEFAULT_PLAN_LIMITS.pro },
    team: { ...DEFAULT_PLAN_LIMITS.team },
  };
}

/**
 * Strictly validate parsed environment configuration and return an immutable `GatewayConfig`.
 * Plaintext `PERSONAL_ACCESS_TOKEN` is hashed via SHA-256 and never retained on the returned config.
 */
export function validateConfig(
  raw: RawEnvConfig,
  options: ValidateConfigOptions = {}
): GatewayConfig {
  const issues: ConfigValidationIssue[] = [];

  // 1. Auth mode
  const modeResult = AUTH_MODE_SCHEMA.safeParse(raw.authMode);
  const authMode: AuthMode = modeResult.success ? modeResult.data : "personal";
  if (!modeResult.success) {
    issues.push({
      field: "AUTH_MODE",
      message: "must be one of 'personal', 'disabled', 'required', or 'optional'",
    });
  }

  // 2. Host & Port
  const host = raw.host.trim();
  if (host.length === 0) {
    issues.push({ field: "HOST", message: "must be a non-empty host or IP" });
  }

  if (
    typeof raw.port !== "number" ||
    !Number.isInteger(raw.port) ||
    raw.port < 1 ||
    raw.port > 65535
  ) {
    issues.push({ field: "PORT", message: "must be an integer between 1 and 65535" });
  }
  const port = typeof raw.port === "number" ? raw.port : 8787;

  // 3. Public base URL & filesystem paths
  const publicUrlCheck = parseHttpUrl(raw.publicBaseUrl, false);
  if (!publicUrlCheck.ok) {
    issues.push({ field: "PUBLIC_BASE_URL", message: publicUrlCheck.reason });
  }
  const publicBaseUrl = publicUrlCheck.ok
    ? publicUrlCheck.normalized
    : raw.publicBaseUrl;

  const databasePath = raw.databasePath.trim();
  if (databasePath.length === 0) {
    issues.push({ field: "DATABASE_PATH", message: "must be non-empty" });
  }

  const artifactsDir = raw.artifactsDir.trim();
  if (artifactsDir.length === 0) {
    issues.push({ field: "ARTIFACTS_DIR", message: "must be non-empty" });
  }

  const gatewayOwnerSubject = raw.gatewayOwnerSubject.trim();
  if (gatewayOwnerSubject.length === 0) {
    issues.push({ field: "GATEWAY_OWNER_SUBJECT", message: "must be non-empty" });
  }

  // 4. Booleans & Kit Skills lease
  if (typeof raw.allowLoopbackUpstream !== "boolean") {
    issues.push({
      field: "ALLOW_LOOPBACK_UPSTREAM",
      message: "must be a boolean ('true' or 'false')",
    });
  }
  if (typeof raw.kitSkillsEnabled !== "boolean") {
    issues.push({
      field: "KIT_SKILLS_ENABLED",
      message: "must be a boolean ('true' or 'false')",
    });
  }
  if (
    typeof raw.kitSkillsLeaseSeconds !== "number" ||
    !Number.isInteger(raw.kitSkillsLeaseSeconds) ||
    raw.kitSkillsLeaseSeconds < 1
  ) {
    issues.push({
      field: "KIT_SKILLS_LEASE_SECONDS",
      message: "must be a positive integer",
    });
  }

  // 5. Allowed hosts & origins
  const allowedHosts = Array.from(
    new Set(raw.allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean))
  );
  const allowedOriginsSet = new Set<string>();
  const allowedOrigins: string[] = [];
  for (const rawOrigin of raw.allowedOrigins) {
    try {
      const u = new URL(rawOrigin);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        issues.push({
          field: "ALLOWED_ORIGINS",
          message: `origin '${rawOrigin}' must use http:// or https://`,
        });
      } else if (!allowedOriginsSet.has(u.origin)) {
        allowedOriginsSet.add(u.origin);
        allowedOrigins.push(u.origin);
      }
    } catch {
      issues.push({
        field: "ALLOWED_ORIGINS",
        message: `origin '${rawOrigin}' is not a valid URL`,
      });
    }
  }

  // 6. Auth mode specific security invariants (BR-mcp-gateway-001)
  let personalAccessTokenHash: string | undefined;

  if (modeResult.success && authMode !== "required") {
    if (raw.personalAccessToken !== undefined && raw.personalAccessToken !== "") {
      const trimmedToken = raw.personalAccessToken.trim();
      if (trimmedToken.length < 16) {
        issues.push({
          field: "PERSONAL_ACCESS_TOKEN",
          message: "must be at least 16 characters long",
        });
      } else {
        personalAccessTokenHash = sha256Hex(trimmedToken);
      }
    } else if (raw.personalAccessTokenHash !== undefined) {
      if (!SHA256_LOWER_HEX_RE.test(raw.personalAccessTokenHash)) {
        issues.push({
          field: "PERSONAL_ACCESS_TOKEN_HASH",
          message: "must be a 64-character lowercase SHA-256 hex digest",
        });
      } else {
        personalAccessTokenHash = raw.personalAccessTokenHash;
      }
    }
  }

  if (modeResult.success && authMode === "personal") {
    if (!personalAccessTokenHash) {
      issues.push({
        field: "PERSONAL_ACCESS_TOKEN",
        message:
          "is required when AUTH_MODE=personal and must be at least 16 characters",
      });
    }
  }

  if (modeResult.success && authMode === "disabled") {
    if (!isLoopbackHost(host)) {
      issues.push({
        field: "HOST",
        message:
          "AUTH_MODE=disabled is strictly restricted to loopback hosts (127.0.0.1, ::1, or localhost)",
      });
    }
  }

  // 7. OAuth 2.1 configuration (required in Mode B; validated if partially present in optional mode)
  let oauth: GatewayConfig["oauth"];
  const hasAnyOauthField = Boolean(
    raw.oauthIssuer || raw.oauthAudience || raw.oauthJwksUrl
  );

  if (
    (modeResult.success && authMode === "required") ||
    (modeResult.success && authMode === "optional" && hasAnyOauthField)
  ) {
    if (!raw.oauthIssuer) {
      issues.push({
        field: "OAUTH_ISSUER",
        message: "is required when OAuth authentication is enabled",
      });
    } else {
      const check = parseHttpUrl(raw.oauthIssuer, true);
      if (!check.ok) {
        issues.push({ field: "OAUTH_ISSUER", message: check.reason });
      }
    }

    if (!raw.oauthAudience || raw.oauthAudience.trim().length === 0) {
      issues.push({
        field: "OAUTH_AUDIENCE",
        message: "is required when OAuth authentication is enabled",
      });
    }

    if (!raw.oauthJwksUrl) {
      issues.push({
        field: "OAUTH_JWKS_URL",
        message: "is required when OAuth authentication is enabled",
      });
    } else {
      const check = parseHttpUrl(raw.oauthJwksUrl, true);
      if (!check.ok) {
        issues.push({ field: "OAUTH_JWKS_URL", message: check.reason });
      }
    }

    if (raw.oauthIssuer && raw.oauthAudience && raw.oauthJwksUrl) {
      const issCheck = parseHttpUrl(raw.oauthIssuer, true);
      const jwksCheck = parseHttpUrl(raw.oauthJwksUrl, true);
      if (issCheck.ok && jwksCheck.ok) {
        oauth = {
          issuer: issCheck.normalized,
          audience: raw.oauthAudience.trim(),
          jwksUrl: jwksCheck.normalized,
        };
      }
    }
  }

  // 8. Vault keyring & active key ID
  let vaultKeys: VaultKeyEntry[] = [];
  let activeVaultKeyId = raw.vaultActiveKeyId ?? "";

  if (!raw.vaultKeyringJson) {
    const canFallback =
      options.allowDevKeyringFallback === true &&
      modeResult.success &&
      (authMode === "personal" || authMode === "disabled");

    if (canFallback) {
      const fallback = createDevTestVaultKeyring(
        raw.vaultActiveKeyId ?? "dev-k1"
      );
      vaultKeys = [...fallback.vaultKeys];
      activeVaultKeyId = fallback.activeVaultKeyId;
    } else {
      issues.push({
        field: "VAULT_KEYRING_JSON",
        message: "is required and must be a JSON array of {keyId, keyMaterial}",
      });
    }
  } else {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw.vaultKeyringJson);
    } catch {
      issues.push({
        field: "VAULT_KEYRING_JSON",
        message: "must be valid JSON",
      });
    }

    if (parsedJson !== undefined) {
      const keyringResult = VAULT_KEYRING_SCHEMA.safeParse(parsedJson);
      if (!keyringResult.success) {
        issues.push({
          field: "VAULT_KEYRING_JSON",
          message: "must be a non-empty array of {keyId, keyMaterial} entries",
        });
      } else {
        const seenKeyIds = new Set<string>();
        for (const entry of keyringResult.data) {
          if (seenKeyIds.has(entry.keyId)) {
            issues.push({
              field: "VAULT_KEYRING_JSON",
              message: `duplicate vault keyId '${entry.keyId}'`,
            });
            continue;
          }
          seenKeyIds.add(entry.keyId);

          const decoded = decodeVaultKeyMaterial(entry.keyMaterial);
          if (!decoded) {
            issues.push({
              field: "VAULT_KEYRING_JSON",
              message: `key '${entry.keyId}' material must decode to exactly 32 bytes (base64 or 64-char hex)`,
            });
          } else {
            vaultKeys.push({ keyId: entry.keyId, keyMaterial: entry.keyMaterial });
          }
        }
      }
    }

    if (!activeVaultKeyId) {
      issues.push({
        field: "VAULT_ACTIVE_KEY_ID",
        message: "is required when VAULT_KEYRING_JSON is configured",
      });
    } else if (
      vaultKeys.length > 0 &&
      !vaultKeys.some((entry) => entry.keyId === activeVaultKeyId)
    ) {
      issues.push({
        field: "VAULT_ACTIVE_KEY_ID",
        message: `active keyId '${activeVaultKeyId}' does not exist in VAULT_KEYRING_JSON`,
      });
    }
  }

  // 9. Plan limits (merge with DEFAULT_PLAN_LIMITS)
  const planLimits = cloneDefaultPlanLimits();
  if (raw.planLimitsJson !== undefined) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw.planLimitsJson);
    } catch {
      issues.push({
        field: "PLAN_LIMITS_JSON",
        message: "must be valid JSON",
      });
    }

    if (parsedJson !== undefined) {
      const parsedLimits = PLAN_LIMITS_OVERRIDE_SCHEMA.safeParse(parsedJson);
      if (!parsedLimits.success) {
        issues.push({
          field: "PLAN_LIMITS_JSON",
          message:
            "must map plan tiers ('free', 'pro', 'team') to nonnegative integer limits",
        });
      } else {
        for (const tier of ["free", "pro", "team"] as const) {
          const override = parsedLimits.data[tier];
          if (override) {
            planLimits[tier] = {
              connections: override.connections ?? planLimits[tier].connections,
              callsPerDay: override.callsPerDay ?? planLimits[tier].callsPerDay,
              callsPerMinute:
                override.callsPerMinute ?? planLimits[tier].callsPerMinute,
              auditRetentionDays:
                override.auditRetentionDays ??
                planLimits[tier].auditRetentionDays,
              concurrentJobs:
                override.concurrentJobs ?? planLimits[tier].concurrentJobs,
            };
          }
        }
      }
    }
  }

  // 10. Optional ags-gateway-shield read-only bridge
  let shield: GatewayConfig["shield"];
  if (
    typeof raw.shieldTimeoutMs !== "number" ||
    !Number.isInteger(raw.shieldTimeoutMs) ||
    raw.shieldTimeoutMs < 1
  ) {
    issues.push({
      field: "AGS_SHIELD_TIMEOUT_MS",
      message: "must be a positive integer in milliseconds",
    });
  }
  if (raw.shieldUrl !== undefined) {
    const shieldUrlCheck = parseHttpUrl(raw.shieldUrl, false);
    if (!shieldUrlCheck.ok) {
      issues.push({ field: "AGS_SHIELD_URL", message: shieldUrlCheck.reason });
    } else if (typeof raw.shieldTimeoutMs === "number" && raw.shieldTimeoutMs >= 1) {
      shield = {
        url: shieldUrlCheck.normalized,
        ...(raw.shieldToken ? { token: raw.shieldToken } : {}),
        timeoutMs: raw.shieldTimeoutMs,
      };
    }
  }

  // 11. Optional console session secret
  let consoleSessionSecret: string | undefined;
  if (raw.consoleSessionSecret !== undefined) {
    if (raw.consoleSessionSecret.length < 32) {
      issues.push({
        field: "CONSOLE_SESSION_SECRET",
        message: "must be at least 32 characters when explicitly configured",
      });
    } else {
      consoleSessionSecret = raw.consoleSessionSecret;
    }
  }

  if (issues.length > 0) {
    throw new ConfigValidationError(issues);
  }

  const config: GatewayConfig = {
    authMode,
    host,
    port,
    publicBaseUrl,
    databasePath,
    artifactsDir,
    ...(personalAccessTokenHash ? { personalAccessTokenHash } : {}),
    gatewayOwnerSubject,
    allowedHosts: Object.freeze([...allowedHosts]),
    allowedOrigins: Object.freeze([...allowedOrigins]),
    allowLoopbackUpstream: raw.allowLoopbackUpstream as boolean,
    ...(oauth ? { oauth: Object.freeze({ ...oauth }) } : {}),
    planLimits: Object.freeze({
      free: Object.freeze(planLimits.free),
      pro: Object.freeze(planLimits.pro),
      team: Object.freeze(planLimits.team),
    }),
    kitSkillsEnabled: raw.kitSkillsEnabled as boolean,
    kitSkillsLeaseSeconds: raw.kitSkillsLeaseSeconds as number,
    vaultKeys: Object.freeze(vaultKeys.map((k) => Object.freeze({ ...k }))),
    activeVaultKeyId,
    ...(shield ? { shield: Object.freeze({ ...shield }) } : {}),
    ...(consoleSessionSecret ? { consoleSessionSecret } : {}),
  };

  return Object.freeze(config);
}
