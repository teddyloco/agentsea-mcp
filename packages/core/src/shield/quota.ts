/**
 * Pure schema parser & truthfulness normalizer for ags-gateway-shield status responses.
 * Supports BOTH:
 *  1. Normalized quota payload: { limit, remaining, resetAt, healthyAccounts, reservedAccounts }
 *  2. Real AgentSea ags-gateway-shield /api/v1/status payload: { status, providers, connections, pools, accounts, reservations }
 *
 * Strict truthfulness invariant:
 *  - Never fabricates numeric counters when absent or invalid.
 *  - Never throws unhandled errors.
 *  - Never leaks bearer tokens, URL credentials, or raw secrets in reasons.
 */

import type { ShieldQuotaStatus } from "../contracts.js";

export const SHIELD_SOURCE = "ags-gateway-shield" as const;

const MAX_REASON_LENGTH = 200;

const RECOGNIZED_TOP_LEVEL_KEYS = new Set([
  "available",
  "limit",
  "remaining",
  "resetAt",
  "reset_at",
  "healthyAccounts",
  "healthy_accounts",
  "reservedAccounts",
  "reserved_accounts",
  "readyCount",
  "ready_count",
  "status",
  "providers",
  "connections",
  "pools",
  "accounts",
  "reservations",
  "accountReservations",
  "account_reservations",
  "quota",
]);

const UNAVAILABLE_STATUSES = new Set(["down", "unavailable", "error", "offline", "failed"]);
const HEALTHY_STATES = new Set(["ready", "ok", "healthy", "active", "available"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readNonNegativeNumber(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return null;
  }
  return value;
}

function readTimestampMs(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    // Values in [1e9, 1e12) are Unix seconds; >= 1e12 are Unix milliseconds.
    if (value >= 1_000_000_000_000) {
      return Math.floor(value);
    }
    if (value >= 1_000_000_000) {
      return Math.floor(value * 1000);
    }
    return null;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed);
    }
  }
  return null;
}

/**
 * Redact secrets, bearer credentials, and URL userinfo from diagnostic reasons.
 */
export function sanitizeShieldReason(
  rawReason: string,
  secrets: readonly string[] = []
): string {
  let clean = rawReason.replace(/[\r\n\t]+/g, " ").trim();

  for (const secret of secrets) {
    const trimmed = secret.trim();
    if (trimmed.length > 0) {
      clean = clean.split(trimmed).join("[REDACTED]");
    }
  }

  clean = clean
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, "$1[REDACTED]@")
    .replace(
      /\b(token|api[_-]?key|secret|password|authorization)\s*[:=]\s*[^\s,;]+/gi,
      "$1=[REDACTED]"
    )
    .replace(/\b(?:sk|ags|ghp|gho|pat)-[A-Za-z0-9._-]{6,}/gi, "[REDACTED]");

  if (clean.length > MAX_REASON_LENGTH) {
    clean = `${clean.slice(0, MAX_REASON_LENGTH - 3)}...`;
  }
  return clean.length > 0 ? clean : "shield_unavailable";
}

/**
 * Construct a strictly truthful unavailable ShieldQuotaStatus with all counters set to null.
 */
export function makeUnavailableShieldStatus(
  checkedAt: number,
  reason: string,
  secrets?: readonly string[]
): ShieldQuotaStatus {
  return {
    available: false,
    source: SHIELD_SOURCE,
    checkedAt: Number.isFinite(checkedAt) ? Math.floor(checkedAt) : 0,
    limit: null,
    remaining: null,
    resetAt: null,
    healthyAccounts: null,
    reservedAccounts: null,
    reason: sanitizeShieldReason(reason, secrets),
  };
}

function unwrapPayload(raw: unknown): Record<string, unknown> | null {
  if (!isPlainObject(raw)) return null;
  const hasDirectKey = Object.keys(raw).some((k) => RECOGNIZED_TOP_LEVEL_KEYS.has(k));
  if (hasDirectKey) return raw;
  if (isPlainObject(raw.data)) {
    const innerHasKey = Object.keys(raw.data).some((k) => RECOGNIZED_TOP_LEVEL_KEYS.has(k));
    if (innerHasKey) return raw.data;
  }
  return null;
}

function extractHealthyAccounts(obj: Record<string, unknown>): number | null {
  const direct =
    readNonNegativeNumber(obj.healthyAccounts) ??
    readNonNegativeNumber(obj.healthy_accounts) ??
    readNonNegativeNumber(obj.readyCount) ??
    readNonNegativeNumber(obj.ready_count);
  if (direct !== null) return Math.floor(direct);

  if (isPlainObject(obj.accounts)) {
    const fromAccounts =
      readNonNegativeNumber(obj.accounts.healthy) ??
      readNonNegativeNumber(obj.accounts.ready) ??
      readNonNegativeNumber(obj.accounts.active);
    if (fromAccounts !== null) return Math.floor(fromAccounts);
  }

  if (Array.isArray(obj.accounts) && obj.accounts.length > 0) {
    let sawAccountState = false;
    let healthy = 0;
    for (const item of obj.accounts) {
      if (!isPlainObject(item)) continue;
      if (typeof item.healthy === "boolean") {
        sawAccountState = true;
        if (item.healthy) healthy += 1;
        continue;
      }
      const st = typeof item.state === "string"
        ? item.state.toLowerCase()
        : typeof item.status === "string"
          ? item.status.toLowerCase()
          : null;
      if (st !== null) {
        sawAccountState = true;
        if (item.enabled !== false && HEALTHY_STATES.has(st)) {
          healthy += 1;
        }
      }
    }
    if (sawAccountState) return healthy;
  }

  if (Array.isArray(obj.pools)) {
    let sawPoolCount = false;
    let sum = 0;
    for (const pool of obj.pools) {
      if (!isPlainObject(pool)) continue;
      const count =
        readNonNegativeNumber(pool.healthyAccounts) ??
        readNonNegativeNumber(pool.healthy) ??
        readNonNegativeNumber(pool.readyCount) ??
        readNonNegativeNumber(pool.ready) ??
        readNonNegativeNumber(pool.activeCredentials);
      if (count !== null) {
        sawPoolCount = true;
        sum += count;
      }
    }
    if (sawPoolCount) return Math.floor(sum);
  }

  if (Array.isArray(obj.providers)) {
    let sawProviderCount = false;
    let sum = 0;
    for (const provider of obj.providers) {
      if (!isPlainObject(provider)) continue;
      const active =
        readNonNegativeNumber(provider.activeCredentials) ??
        readNonNegativeNumber(provider.healthyAccounts) ??
        readNonNegativeNumber(provider.healthy);
      if (active !== null) {
        sawProviderCount = true;
        sum += active;
      }
    }
    if (sawProviderCount) return Math.floor(sum);
  }

  if (Array.isArray(obj.connections)) {
    if (obj.connections.length === 0) {
      // Explicit empty connections array in real ags-gateway-shield status truthfully reports 0 ready connections.
      return 0;
    }
    let sawConnectionState = false;
    let ready = 0;
    for (const conn of obj.connections) {
      if (!isPlainObject(conn)) continue;
      if (typeof conn.state === "string") {
        sawConnectionState = true;
        if (conn.enabled !== false && HEALTHY_STATES.has(conn.state.toLowerCase())) {
          ready += 1;
        }
      }
    }
    if (sawConnectionState) return ready;
  }

  return null;
}

function sumReservationArray(rules: readonly unknown[]): number | null {
  if (rules.length === 0) return 0;
  let sawEntry = false;
  let total = 0;
  for (const item of rules) {
    if (typeof item === "string" && item.trim().length > 0) {
      sawEntry = true;
      total += 1;
      continue;
    }
    if (!isPlainObject(item)) continue;
    if (item.enabled === false || item.active === false) {
      sawEntry = true;
      continue;
    }
    const minReserved =
      readNonNegativeNumber(item.minReserved) ??
      readNonNegativeNumber(item.min_reserved) ??
      readNonNegativeNumber(item.reservedAccounts) ??
      readNonNegativeNumber(item.reservedCount) ??
      readNonNegativeNumber(item.count);
    if (minReserved !== null) {
      sawEntry = true;
      total += minReserved;
      continue;
    }
    if (Array.isArray(item.accounts)) {
      const explicitIds = item.accounts.filter(
        (acc): acc is string => typeof acc === "string" && acc !== "*" && acc.trim().length > 0
      );
      if (explicitIds.length > 0) {
        sawEntry = true;
        total += explicitIds.length;
      }
    }
  }
  return sawEntry ? Math.floor(total) : null;
}

function extractReservedAccounts(obj: Record<string, unknown>): number | null {
  const direct =
    readNonNegativeNumber(obj.reservedAccounts) ??
    readNonNegativeNumber(obj.reserved_accounts) ??
    readNonNegativeNumber(obj.reservedCount) ??
    readNonNegativeNumber(obj.reserved_count);
  if (direct !== null) return Math.floor(direct);

  if (isPlainObject(obj.accounts)) {
    const fromAccounts = readNonNegativeNumber(obj.accounts.reserved);
    if (fromAccounts !== null) return Math.floor(fromAccounts);
  }

  const rawReservations =
    obj.reservations ?? obj.accountReservations ?? obj.account_reservations;

  if (rawReservations !== undefined) {
    const asNum = readNonNegativeNumber(rawReservations);
    if (asNum !== null) return Math.floor(asNum);

    if (Array.isArray(rawReservations)) {
      const summed = sumReservationArray(rawReservations);
      if (summed !== null) return summed;
    } else if (isPlainObject(rawReservations)) {
      const objCount =
        readNonNegativeNumber(rawReservations.reservedAccounts) ??
        readNonNegativeNumber(rawReservations.reservedCount) ??
        readNonNegativeNumber(rawReservations.count) ??
        readNonNegativeNumber(rawReservations.total);
      if (objCount !== null) return Math.floor(objCount);

      if (Array.isArray(rawReservations.rules)) {
        const summed = sumReservationArray(rawReservations.rules);
        if (summed !== null) return summed;
      }
    }
  }

  if (Array.isArray(obj.pools)) {
    let sawReserved = false;
    let sum = 0;
    for (const pool of obj.pools) {
      if (!isPlainObject(pool)) continue;
      const count =
        readNonNegativeNumber(pool.reservedAccounts) ??
        readNonNegativeNumber(pool.reserved);
      if (count !== null) {
        sawReserved = true;
        sum += count;
      }
    }
    if (sawReserved) return Math.floor(sum);
  }

  if (Array.isArray(obj.accounts) && obj.accounts.length > 0) {
    let sawFlag = false;
    let reserved = 0;
    for (const item of obj.accounts) {
      if (!isPlainObject(item)) continue;
      if (typeof item.reserved === "boolean") {
        sawFlag = true;
        if (item.reserved) reserved += 1;
      }
    }
    if (sawFlag) return reserved;
  }

  return null;
}

function extractQuotaCounters(obj: Record<string, unknown>): {
  limit: number | null;
  remaining: number | null;
  resetAt: number | null;
} {
  const quotaObj = isPlainObject(obj.quota) ? obj.quota : null;

  let limit =
    readNonNegativeNumber(obj.limit) ??
    (quotaObj ? readNonNegativeNumber(quotaObj.limit) : null);
  let remaining =
    readNonNegativeNumber(obj.remaining) ??
    (quotaObj ? readNonNegativeNumber(quotaObj.remaining) : null);
  let resetAt =
    readTimestampMs(obj.resetAt) ??
    readTimestampMs(obj.reset_at) ??
    (quotaObj ? readTimestampMs(quotaObj.resetAt) ?? readTimestampMs(quotaObj.reset_at) : null);

  if (limit === null && remaining === null && resetAt === null && Array.isArray(obj.pools)) {
    let sawLimit = false;
    let sawRemaining = false;
    let limitSum = 0;
    let remainingSum = 0;
    let earliestReset: number | null = null;

    for (const pool of obj.pools) {
      if (!isPlainObject(pool)) continue;
      const pLimit = readNonNegativeNumber(pool.limit);
      if (pLimit !== null) {
        sawLimit = true;
        limitSum += pLimit;
      }
      const pRemaining = readNonNegativeNumber(pool.remaining);
      if (pRemaining !== null) {
        sawRemaining = true;
        remainingSum += pRemaining;
      }
      const pReset = readTimestampMs(pool.resetAt) ?? readTimestampMs(pool.reset_at);
      if (pReset !== null && (earliestReset === null || pReset < earliestReset)) {
        earliestReset = pReset;
      }
    }

    if (sawLimit) limit = Math.floor(limitSum);
    if (sawRemaining) remaining = Math.floor(remainingSum);
    if (earliestReset !== null) resetAt = earliestReset;
  }

  return { limit, remaining, resetAt };
}

/**
 * Parse and normalize an `ags-gateway-shield` JSON payload into `ShieldQuotaStatus`.
 * Never throws and never fabricates counters.
 */
export function parseShieldStatusResponse(
  payload: unknown,
  checkedAt: number,
  secrets: readonly string[] = []
): ShieldQuotaStatus {
  const safeCheckedAt = Number.isFinite(checkedAt) ? Math.floor(checkedAt) : 0;
  const obj = unwrapPayload(payload);
  if (!obj) {
    return makeUnavailableShieldStatus(safeCheckedAt, "invalid_or_unrecognized_payload", secrets);
  }

  if (obj.available === false) {
    const rawReason =
      typeof obj.reason === "string" && obj.reason.trim().length > 0
        ? obj.reason
        : "shield_reported_unavailable";
    return makeUnavailableShieldStatus(safeCheckedAt, rawReason, secrets);
  }

  const rawStatus = typeof obj.status === "string" ? obj.status.trim().toLowerCase() : null;
  if (rawStatus !== null && UNAVAILABLE_STATUSES.has(rawStatus)) {
    const rawReason =
      typeof obj.reason === "string" && obj.reason.trim().length > 0
        ? obj.reason
        : `shield_status_${rawStatus}`;
    return makeUnavailableShieldStatus(safeCheckedAt, rawReason, secrets);
  }

  const { limit, remaining, resetAt } = extractQuotaCounters(obj);
  const healthyAccounts = extractHealthyAccounts(obj);
  const reservedAccounts = extractReservedAccounts(obj);

  const hasAnySignal =
    obj.available === true ||
    rawStatus !== null ||
    limit !== null ||
    remaining !== null ||
    resetAt !== null ||
    healthyAccounts !== null ||
    reservedAccounts !== null;

  if (!hasAnySignal) {
    return makeUnavailableShieldStatus(safeCheckedAt, "unrecognized_payload", secrets);
  }

  const reason =
    rawStatus === "degraded"
      ? "shield_degraded"
      : typeof obj.reason === "string" && obj.reason.trim().length > 0
        ? sanitizeShieldReason(obj.reason, secrets)
        : undefined;

  return {
    available: true,
    source: SHIELD_SOURCE,
    checkedAt: safeCheckedAt,
    limit,
    remaining,
    resetAt,
    healthyAccounts,
    reservedAccounts,
    ...(reason !== undefined ? { reason } : {}),
  };
}
