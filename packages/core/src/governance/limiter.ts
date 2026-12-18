/**
 * SQLite-backed atomic per-tenant tiered rate & quota limiter for @agentsea/mcp-gateway.
 * Enforces BR-mcp-gateway-007 (free / pro / team limits) and E-mcp-gateway-007 (429 + Retry-After).
 * Mode A (personal / disabled) bypasses commercial quotas while optionally enforcing hard safety ceilings.
 */

import {
  DEFAULT_PLAN_LIMITS,
  defaultClock,
  GatewayError,
  type AuthMode,
  type Clock,
  type Db,
  type PlanLimits,
  type PlanTier,
  type RateLimitResult,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";

const VALID_PLANS: ReadonlySet<string> = new Set<PlanTier>([
  "free",
  "pro",
  "team",
]);

const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;

export interface SafetyCeilings {
  callsPerMinute?: number;
  callsPerDay?: number;
  connections?: number;
  concurrentJobs?: number;
}

export interface RateLimiterOptions {
  db: Db;
  clock?: Clock;
  /** Gateway auth mode. Mode A ("personal" | "disabled") bypasses commercial quotas. Defaults to "required". */
  authMode?: AuthMode;
  /** Per-tier limits. Defaults to DEFAULT_PLAN_LIMITS. */
  planLimits?: Record<PlanTier, PlanLimits>;
  /** Optional hard safety ceilings still enforced in Mode A (personal / disabled). */
  safetyCeilings?: SafetyCeilings;
}

export interface TenantQuotaSnapshot {
  tenantId: TenantId;
  dayBucket: string;
  dayCalls: number;
  minuteBucket: string;
  minuteCalls: number;
}

export interface RateLimiter {
  consumeCallQuota(
    tenantId: TenantId,
    plan: PlanTier,
    cost?: number
  ): RateLimitResult;
  checkConnectionLimit(tenantId: TenantId, plan: PlanTier): RateLimitResult;
  checkConcurrentJobsLimit(tenantId: TenantId, plan: PlanTier): RateLimitResult;
  getQuotaUsage(tenantId: TenantId): TenantQuotaSnapshot;
  getPlanLimits(plan: PlanTier): PlanLimits;
}

interface BucketCountRow {
  bucket: string;
  calls: number;
}

interface CountRow {
  count: number;
}

/** Format UTC daily quota bucket: `day:YYYY-MM-DD`. */
export function formatUtcDayBucket(nowMs: number): string {
  const date = new Date(nowMs);
  const yyyy = String(date.getUTCFullYear()).padStart(4, "0");
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  return `day:${yyyy}-${mm}-${dd}`;
}

/** Format UTC minute quota bucket: `min:YYYY-MM-DDTHH:MM`. */
export function formatUtcMinuteBucket(nowMs: number): string {
  const date = new Date(nowMs);
  const yyyy = String(date.getUTCFullYear()).padStart(4, "0");
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mi = String(date.getUTCMinutes()).padStart(2, "0");
  return `min:${yyyy}-${mm}-${dd}T${hh}:${mi}`;
}

/** Exact positive integer seconds remaining until the start of the next UTC minute. */
export function secondsUntilNextUtcMinute(nowMs: number): number {
  const nextMinuteMs = (Math.floor(nowMs / MINUTE_MS) + 1) * MINUTE_MS;
  return Math.max(1, Math.ceil((nextMinuteMs - nowMs) / 1_000));
}

/** Exact positive integer seconds remaining until 00:00:00 UTC of the next day. */
export function secondsUntilNextUtcDay(nowMs: number): number {
  const nextDayMs = (Math.floor(nowMs / DAY_MS) + 1) * DAY_MS;
  return Math.max(1, Math.ceil((nextDayMs - nowMs) / 1_000));
}

function assertNonNegativeInteger(value: unknown, label: string): void {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new GatewayError(
      "BAD_REQUEST",
      `${label} must be a non-negative integer`
    );
  }
}

function assertValidPlan(plan: unknown): asserts plan is PlanTier {
  if (typeof plan !== "string" || !VALID_PLANS.has(plan)) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Unknown plan tier: expected 'free', 'pro', or 'team'`
    );
  }
}

function validatePlanLimits(planLimits: Record<PlanTier, PlanLimits>): void {
  for (const tier of ["free", "pro", "team"] as const) {
    const entry = planLimits[tier];
    if (!entry) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Missing planLimits configuration for tier '${tier}'`
      );
    }
    assertNonNegativeInteger(entry.connections, `${tier}.connections`);
    assertNonNegativeInteger(entry.callsPerDay, `${tier}.callsPerDay`);
    assertNonNegativeInteger(entry.callsPerMinute, `${tier}.callsPerMinute`);
    assertNonNegativeInteger(
      entry.auditRetentionDays,
      `${tier}.auditRetentionDays`
    );
    assertNonNegativeInteger(entry.concurrentJobs, `${tier}.concurrentJobs`);
  }
}

function validateSafetyCeilings(ceilings?: SafetyCeilings): void {
  if (!ceilings) {
    return;
  }
  if (ceilings.callsPerMinute !== undefined) {
    assertNonNegativeInteger(
      ceilings.callsPerMinute,
      "safetyCeilings.callsPerMinute"
    );
  }
  if (ceilings.callsPerDay !== undefined) {
    assertNonNegativeInteger(
      ceilings.callsPerDay,
      "safetyCeilings.callsPerDay"
    );
  }
  if (ceilings.connections !== undefined) {
    assertNonNegativeInteger(
      ceilings.connections,
      "safetyCeilings.connections"
    );
  }
  if (ceilings.concurrentJobs !== undefined) {
    assertNonNegativeInteger(
      ceilings.concurrentJobs,
      "safetyCeilings.concurrentJobs"
    );
  }
}

export function createRateLimiter(options: RateLimiterOptions): RateLimiter {
  const { db } = options;
  const clock = options.clock ?? defaultClock;
  const authMode: AuthMode = options.authMode ?? "required";
  const planLimits: Record<PlanTier, PlanLimits> =
    options.planLimits ?? DEFAULT_PLAN_LIMITS;
  const safetyCeilings = options.safetyCeilings;

  validatePlanLimits(planLimits);
  validateSafetyCeilings(safetyCeilings);

  const isModeA = authMode === "personal" || authMode === "disabled";

  return {
    getPlanLimits(plan: PlanTier): PlanLimits {
      assertValidPlan(plan);
      const entry = planLimits[plan];
      return {
        connections: entry.connections,
        callsPerDay: entry.callsPerDay,
        callsPerMinute: entry.callsPerMinute,
        auditRetentionDays: entry.auditRetentionDays,
        concurrentJobs: entry.concurrentJobs,
      };
    },

    getQuotaUsage(tenantId: TenantId): TenantQuotaSnapshot {
      const now = clock.now();
      const dayBucket = formatUtcDayBucket(now);
      const minuteBucket = formatUtcMinuteBucket(now);
      const rows = db.all<BucketCountRow>(
        `SELECT bucket, calls FROM quota_usage WHERE tenant_id = ? AND bucket IN (?, ?)`,
        [tenantId, dayBucket, minuteBucket]
      );
      let dayCalls = 0;
      let minuteCalls = 0;
      for (const row of rows) {
        if (row.bucket === dayBucket) {
          dayCalls = row.calls;
        } else if (row.bucket === minuteBucket) {
          minuteCalls = row.calls;
        }
      }
      return {
        tenantId,
        dayBucket,
        dayCalls,
        minuteBucket,
        minuteCalls,
      };
    },

    consumeCallQuota(
      tenantId: TenantId,
      plan: PlanTier,
      cost: number = 1
    ): RateLimitResult {
      if (!tenantId) {
        throw new GatewayError("BAD_REQUEST", "tenantId is required");
      }
      assertValidPlan(plan);
      if (!Number.isInteger(cost) || cost <= 0) {
        throw new GatewayError("BAD_REQUEST", "cost must be a positive integer");
      }

      const tierLimits = planLimits[plan];
      const dayLimit: number | null = isModeA
        ? (safetyCeilings?.callsPerDay ?? null)
        : tierLimits.callsPerDay;
      const minuteLimit: number | null = isModeA
        ? (safetyCeilings?.callsPerMinute ?? null)
        : tierLimits.callsPerMinute;

      const now = clock.now();
      const dayBucket = formatUtcDayBucket(now);
      const minuteBucket = formatUtcMinuteBucket(now);

      return db.transaction(() => {
        ensureTenant(db, tenantId, plan, now);

        const rows = db.all<BucketCountRow>(
          `SELECT bucket, calls FROM quota_usage WHERE tenant_id = ? AND bucket IN (?, ?)`,
          [tenantId, dayBucket, minuteBucket]
        );

        let dayCalls = 0;
        let minuteCalls = 0;
        for (const row of rows) {
          if (row.bucket === dayBucket) {
            dayCalls = row.calls;
          } else if (row.bucket === minuteBucket) {
            minuteCalls = row.calls;
          }
        }

        // Check daily limit first: when daily quota is exhausted, callers must wait until 00:00 UTC.
        if (dayLimit !== null && dayCalls + cost > dayLimit) {
          const retryAfterSeconds = secondsUntilNextUtcDay(now);
          throw new GatewayError(
            "RATE_LIMITED",
            `Daily call quota (${dayLimit}/day) exceeded for plan '${plan}'`,
            {
              retryAfterSeconds,
              details: {
                scope: "day",
                bucket: dayBucket,
                limit: dayLimit,
                used: dayCalls,
                plan,
                retryAfterSeconds,
              },
            }
          );
        }

        if (minuteLimit !== null && minuteCalls + cost > minuteLimit) {
          const retryAfterSeconds = secondsUntilNextUtcMinute(now);
          throw new GatewayError(
            "RATE_LIMITED",
            `Per-minute rate limit (${minuteLimit}/min) exceeded for plan '${plan}'`,
            {
              retryAfterSeconds,
              details: {
                scope: "minute",
                bucket: minuteBucket,
                limit: minuteLimit,
                used: minuteCalls,
                plan,
                retryAfterSeconds,
              },
            }
          );
        }

        db.run(
          `INSERT INTO quota_usage (tenant_id, bucket, calls, errors, total_latency_ms, updated_at)
           VALUES (?, ?, ?, 0, 0, ?)
           ON CONFLICT (tenant_id, bucket) DO UPDATE SET
             calls = calls + excluded.calls,
             updated_at = excluded.updated_at`,
          [tenantId, dayBucket, cost, now]
        );

        db.run(
          `INSERT INTO quota_usage (tenant_id, bucket, calls, errors, total_latency_ms, updated_at)
           VALUES (?, ?, ?, 0, 0, ?)
           ON CONFLICT (tenant_id, bucket) DO UPDATE SET
             calls = calls + excluded.calls,
             updated_at = excluded.updated_at`,
          [tenantId, minuteBucket, cost, now]
        );

        const nextDayCalls = dayCalls + cost;
        const nextMinuteCalls = minuteCalls + cost;

        if (minuteLimit !== null && dayLimit !== null) {
          const minRemaining = Math.max(0, minuteLimit - nextMinuteCalls);
          const dayRemaining = Math.max(0, dayLimit - nextDayCalls);
          if (dayRemaining < minRemaining) {
            return {
              allowed: true,
              limit: dayLimit,
              remaining: dayRemaining,
              retryAfterSeconds: 0,
            };
          }
          return {
            allowed: true,
            limit: minuteLimit,
            remaining: minRemaining,
            retryAfterSeconds: 0,
          };
        }

        if (minuteLimit !== null) {
          return {
            allowed: true,
            limit: minuteLimit,
            remaining: Math.max(0, minuteLimit - nextMinuteCalls),
            retryAfterSeconds: 0,
          };
        }

        if (dayLimit !== null) {
          return {
            allowed: true,
            limit: dayLimit,
            remaining: Math.max(0, dayLimit - nextDayCalls),
            retryAfterSeconds: 0,
          };
        }

        return {
          allowed: true,
          limit: Number.MAX_SAFE_INTEGER,
          remaining: Number.MAX_SAFE_INTEGER,
          retryAfterSeconds: 0,
        };
      });
    },

    checkConnectionLimit(tenantId: TenantId, plan: PlanTier): RateLimitResult {
      if (!tenantId) {
        throw new GatewayError("BAD_REQUEST", "tenantId is required");
      }
      assertValidPlan(plan);

      const limit: number | null = isModeA
        ? (safetyCeilings?.connections ?? null)
        : planLimits[plan].connections;

      if (limit === null) {
        return {
          allowed: true,
          limit: Number.MAX_SAFE_INTEGER,
          remaining: Number.MAX_SAFE_INTEGER,
          retryAfterSeconds: 0,
        };
      }

      const row = db.get<CountRow>(
        `SELECT COUNT(*) AS count FROM upstream_connections WHERE tenant_id = ?`,
        [tenantId]
      );
      const current = row ? Number(row.count) : 0;

      if (current >= limit) {
        const retryAfterSeconds = 60;
        throw new GatewayError(
          "RATE_LIMITED",
          `Upstream connection limit (${limit}) reached for plan '${plan}'`,
          {
            retryAfterSeconds,
            details: {
              scope: "connections",
              limit,
              used: current,
              plan,
              retryAfterSeconds,
            },
          }
        );
      }

      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - current),
        retryAfterSeconds: 0,
      };
    },

    checkConcurrentJobsLimit(
      tenantId: TenantId,
      plan: PlanTier
    ): RateLimitResult {
      if (!tenantId) {
        throw new GatewayError("BAD_REQUEST", "tenantId is required");
      }
      assertValidPlan(plan);

      const limit: number | null = isModeA
        ? (safetyCeilings?.concurrentJobs ?? null)
        : planLimits[plan].concurrentJobs;

      if (limit === null) {
        return {
          allowed: true,
          limit: Number.MAX_SAFE_INTEGER,
          remaining: Number.MAX_SAFE_INTEGER,
          retryAfterSeconds: 0,
        };
      }

      const row = db.get<CountRow>(
        `SELECT COUNT(*) AS count FROM jobs WHERE tenant_id = ? AND status IN ('queued', 'running')`,
        [tenantId]
      );
      const current = row ? Number(row.count) : 0;

      if (current >= limit) {
        const retryAfterSeconds = 15;
        throw new GatewayError(
          "RATE_LIMITED",
          `Concurrent jobs limit (${limit}) reached for plan '${plan}'`,
          {
            retryAfterSeconds,
            details: {
              scope: "concurrent_jobs",
              limit,
              used: current,
              plan,
              retryAfterSeconds,
            },
          }
        );
      }

      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - current),
        retryAfterSeconds: 0,
      };
    },
  };
}
