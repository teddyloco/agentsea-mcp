/**
 * Environment variable parser for @agentsea/mcp-gateway.
 * Pure parsing step — strict cross-field and security validation runs in validate.ts.
 */

import { KIT_SKILLS_DEFAULT_LEASE_SECONDS } from "../contracts.js";

export type EnvSource = Readonly<Record<string, string | undefined>>;

export interface RawEnvConfig {
  authMode: string;
  host: string;
  port: number | string;
  publicBaseUrl: string;
  databasePath: string;
  artifactsDir: string;
  personalAccessToken?: string;
  personalAccessTokenHash?: string;
  gatewayOwnerSubject: string;
  allowedHosts: readonly string[];
  allowedOrigins: readonly string[];
  allowLoopbackUpstream: boolean | string;
  oauthIssuer?: string;
  oauthAudience?: string;
  oauthJwksUrl?: string;
  planLimitsJson?: string;
  kitSkillsEnabled: boolean | string;
  kitSkillsLeaseSeconds: number | string;
  vaultKeyringJson?: string;
  vaultActiveKeyId?: string;
  shieldUrl?: string;
  shieldToken?: string;
  shieldTimeoutMs: number | string;
  consoleSessionSecret?: string;
}

export const DEFAULT_CONFIG_VALUES = {
  AUTH_MODE: "personal",
  HOST: "127.0.0.1",
  PORT: 8787,
  PUBLIC_BASE_URL: "http://127.0.0.1:8787",
  DATABASE_PATH: "./data/gateway.db",
  ARTIFACTS_DIR: "./data/artifacts",
  GATEWAY_OWNER_SUBJECT: "owner",
  ALLOW_LOOPBACK_UPSTREAM: false,
  KIT_SKILLS_ENABLED: false,
  KIT_SKILLS_LEASE_SECONDS: KIT_SKILLS_DEFAULT_LEASE_SECONDS,
  AGS_SHIELD_TIMEOUT_MS: 3_000,
} as const;

/** Parse a comma-separated list of values, trimming whitespace and dropping empties/duplicates. */
export function parseCsvList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

/**
 * Parse a strict boolean env var. Returns the raw string if unrecognized so
 * validateConfig can report a clear validation issue.
 */
export function parseBooleanEnv(
  raw: string | undefined,
  fallback: boolean
): boolean | string {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  return raw;
}

/**
 * Parse a strict base-10 integer env var. Returns the raw string if malformed so
 * validateConfig can report a clear validation issue.
 */
export function parseIntEnv(
  raw: string | undefined,
  fallback: number
): number | string {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return raw;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : raw;
}

function optionalTrimmed(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Extract raw environment variables into a structured intermediate object
 * ready for strict validation by `validateConfig()`.
 */
export function parseEnvConfig(env: EnvSource = process.env): RawEnvConfig {
  const authMode = optionalTrimmed(env.AUTH_MODE) ?? DEFAULT_CONFIG_VALUES.AUTH_MODE;
  const host = optionalTrimmed(env.HOST) ?? DEFAULT_CONFIG_VALUES.HOST;
  const port = parseIntEnv(env.PORT, DEFAULT_CONFIG_VALUES.PORT);
  const publicBaseUrl =
    optionalTrimmed(env.PUBLIC_BASE_URL) ?? DEFAULT_CONFIG_VALUES.PUBLIC_BASE_URL;
  const databasePath =
    optionalTrimmed(env.DATABASE_PATH) ?? DEFAULT_CONFIG_VALUES.DATABASE_PATH;
  const artifactsDir =
    optionalTrimmed(env.ARTIFACTS_DIR) ?? DEFAULT_CONFIG_VALUES.ARTIFACTS_DIR;
  const gatewayOwnerSubject =
    optionalTrimmed(env.GATEWAY_OWNER_SUBJECT) ??
    DEFAULT_CONFIG_VALUES.GATEWAY_OWNER_SUBJECT;

  return {
    authMode,
    host,
    port,
    publicBaseUrl,
    databasePath,
    artifactsDir,
    personalAccessToken: env.PERSONAL_ACCESS_TOKEN,
    personalAccessTokenHash: optionalTrimmed(env.PERSONAL_ACCESS_TOKEN_HASH),
    gatewayOwnerSubject,
    allowedHosts: parseCsvList(env.ALLOWED_HOSTS),
    allowedOrigins: parseCsvList(env.ALLOWED_ORIGINS),
    allowLoopbackUpstream: parseBooleanEnv(
      env.ALLOW_LOOPBACK_UPSTREAM,
      DEFAULT_CONFIG_VALUES.ALLOW_LOOPBACK_UPSTREAM
    ),
    oauthIssuer: optionalTrimmed(env.OAUTH_ISSUER),
    oauthAudience: optionalTrimmed(env.OAUTH_AUDIENCE),
    oauthJwksUrl: optionalTrimmed(env.OAUTH_JWKS_URL),
    planLimitsJson: optionalTrimmed(env.PLAN_LIMITS_JSON),
    kitSkillsEnabled: parseBooleanEnv(
      env.KIT_SKILLS_ENABLED,
      DEFAULT_CONFIG_VALUES.KIT_SKILLS_ENABLED
    ),
    kitSkillsLeaseSeconds: parseIntEnv(
      env.KIT_SKILLS_LEASE_SECONDS,
      DEFAULT_CONFIG_VALUES.KIT_SKILLS_LEASE_SECONDS
    ),
    vaultKeyringJson: optionalTrimmed(env.VAULT_KEYRING_JSON),
    vaultActiveKeyId: optionalTrimmed(env.VAULT_ACTIVE_KEY_ID),
    shieldUrl: optionalTrimmed(env.AGS_SHIELD_URL),
    shieldToken: optionalTrimmed(env.AGS_SHIELD_TOKEN),
    shieldTimeoutMs: parseIntEnv(
      env.AGS_SHIELD_TIMEOUT_MS,
      DEFAULT_CONFIG_VALUES.AGS_SHIELD_TIMEOUT_MS
    ),
    consoleSessionSecret: optionalTrimmed(env.CONSOLE_SESSION_SECRET),
  };
}
