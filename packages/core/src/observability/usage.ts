/**
 * Usage Analytics meter backed by SQLite `quota_usage` per UTC day (`day:YYYY-MM-DD`).
 * Preserves strict `null` vs `0` fidelity: days without recorded activity have
 * `calls: null, errors: null, avgLatencyMs: null`, whereas days with activity report
 * exact numeric totals (`errors: 0` when zero errors occurred).
 *
 * Canonical specs: FR-mcp-gateway-008, TECH-SPEC.md §5.
 */

import {
  GatewayError,
  type Deps,
  type TenantId,
  type UsageBucket,
} from "../contracts.js";

export const DEFAULT_USAGE_DAYS = 31;
export const MAX_USAGE_DAYS = 366;

const MS_PER_DAY = 86_400_000;
const DAY_BUCKET_PREFIX = "day:";

export interface RecordCallOptions {
  at?: number;
}

export interface UsageSummary {
  tenantId: TenantId;
  days: number;
  activeDays: number;
  totalCalls: number;
  totalErrors: number;
  avgLatencyMs: number | null;
  buckets: UsageBucket[];
}

export interface UsageMeter {
  recordCall(
    tenantId: TenantId,
    latencyMs: number,
    isError?: boolean,
    opts?: RecordCallOptions
  ): UsageBucket;
  getUsageSeries(tenantId: TenantId, days?: number): UsageBucket[];
  getUsageSummary(tenantId: TenantId, days?: number): UsageSummary;
  purgeOlderThan(retentionDays?: number, tenantId?: TenantId): number;
}

interface QuotaUsageRow {
  tenant_id: string;
  bucket: string;
  calls: number;
  errors: number;
  total_latency_ms: number;
  updated_at: number;
}

/** Formats a UTC Unix millisecond timestamp into `YYYY-MM-DD`. */
export function formatUtcDay(timestampMs: number): string {
  const date = new Date(timestampMs);
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  const day = String(date.getUTCDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function toDayBucketKey(utcDay: string): string {
  return `${DAY_BUCKET_PREFIX}${utcDay}`;
}

function normalizeDays(days?: number): number {
  if (days === undefined) {
    return DEFAULT_USAGE_DAYS;
  }
  if (typeof days !== "number" || !Number.isFinite(days) || !Number.isInteger(days) || days < 1) {
    throw new GatewayError("BAD_REQUEST", "days must be a positive integer");
  }
  if (days > MAX_USAGE_DAYS) {
    throw new GatewayError("BAD_REQUEST", `days must not exceed ${MAX_USAGE_DAYS}`);
  }
  return days;
}

function roundLatency(totalLatencyMs: number, calls: number): number {
  return Math.round((totalLatencyMs / calls) * 100) / 100;
}

function buildUtcDayRange(nowMs: number, days: number): string[] {
  const todayMidnightUtc = Math.floor(nowMs / MS_PER_DAY) * MS_PER_DAY;
  const result: string[] = [];
  for (let offset = days - 1; offset >= 0; offset -= 1) {
    result.push(formatUtcDay(todayMidnightUtc - offset * MS_PER_DAY));
  }
  return result;
}

/**
 * Creates a tenant-scoped UsageMeter backed by SQLite `quota_usage`.
 */
export function createUsageMeter(deps: Deps): UsageMeter {
  const { db, clock } = deps;

  const getUsageSeries = (tenantId: TenantId, days: number = DEFAULT_USAGE_DAYS): UsageBucket[] => {
    const validDays = normalizeDays(days);
    const dayKeys = buildUtcDayRange(clock.now(), validDays);
    const firstBucket = toDayBucketKey(dayKeys[0]);
    const lastBucket = toDayBucketKey(dayKeys[dayKeys.length - 1]);

    const rows = db.all<QuotaUsageRow>(
      `SELECT tenant_id, bucket, calls, errors, total_latency_ms, updated_at
       FROM quota_usage
       WHERE tenant_id = ? AND bucket >= ? AND bucket <= ?`,
      [tenantId, firstBucket, lastBucket]
    );

    const byBucket = new Map<string, QuotaUsageRow>();
    for (const row of rows) {
      byBucket.set(row.bucket, row);
    }

    return dayKeys.map((day): UsageBucket => {
      const row = byBucket.get(toDayBucketKey(day));
      if (!row || row.calls <= 0) {
        return {
          day,
          calls: null,
          errors: null,
          avgLatencyMs: null,
        };
      }
      return {
        day,
        calls: row.calls,
        errors: row.errors,
        avgLatencyMs: roundLatency(row.total_latency_ms, row.calls),
      };
    });
  };

  return {
    recordCall(
      tenantId: TenantId,
      latencyMs: number,
      isError: boolean = false,
      opts?: RecordCallOptions
    ): UsageBucket {
      if (!tenantId) {
        throw new GatewayError("BAD_REQUEST", "tenantId is required");
      }
      if (typeof latencyMs !== "number" || !Number.isFinite(latencyMs) || latencyMs < 0) {
        throw new GatewayError("BAD_REQUEST", "latencyMs must be a non-negative finite number");
      }

      const now = opts?.at !== undefined ? Math.trunc(opts.at) : Math.trunc(clock.now());
      const utcDay = formatUtcDay(now);
      const bucket = toDayBucketKey(utcDay);
      const errorIncrement = isError ? 1 : 0;
      const latencyInt = Math.round(latencyMs);

      const row = db.transaction(() => {
        db.run(
          `INSERT INTO quota_usage (tenant_id, bucket, calls, errors, total_latency_ms, updated_at)
           VALUES (?, ?, 1, ?, ?, ?)
           ON CONFLICT (tenant_id, bucket) DO UPDATE SET
             calls = quota_usage.calls + 1,
             errors = quota_usage.errors + excluded.errors,
             total_latency_ms = quota_usage.total_latency_ms + excluded.total_latency_ms,
             updated_at = excluded.updated_at`,
          [tenantId, bucket, errorIncrement, latencyInt, now]
        );

        return db.get<QuotaUsageRow>(
          `SELECT tenant_id, bucket, calls, errors, total_latency_ms, updated_at
           FROM quota_usage
           WHERE tenant_id = ? AND bucket = ?`,
          [tenantId, bucket]
        );
      });

      if (!row) {
        throw new GatewayError("INTERNAL_ERROR", "Failed to read recorded usage bucket");
      }

      return {
        day: utcDay,
        calls: row.calls,
        errors: row.errors,
        avgLatencyMs: roundLatency(row.total_latency_ms, row.calls),
      };
    },

    getUsageSeries,

    getUsageSummary(tenantId: TenantId, days: number = DEFAULT_USAGE_DAYS): UsageSummary {
      const validDays = normalizeDays(days);
      const dayKeys = buildUtcDayRange(clock.now(), validDays);
      const firstBucket = toDayBucketKey(dayKeys[0]);
      const lastBucket = toDayBucketKey(dayKeys[dayKeys.length - 1]);

      const rows = db.all<QuotaUsageRow>(
        `SELECT tenant_id, bucket, calls, errors, total_latency_ms, updated_at
         FROM quota_usage
         WHERE tenant_id = ? AND bucket >= ? AND bucket <= ?`,
        [tenantId, firstBucket, lastBucket]
      );

      const byBucket = new Map<string, QuotaUsageRow>();
      let totalCalls = 0;
      let totalErrors = 0;
      let totalLatencyMs = 0;
      let activeDays = 0;

      for (const row of rows) {
        byBucket.set(row.bucket, row);
        if (row.calls > 0) {
          activeDays += 1;
          totalCalls += row.calls;
          totalErrors += row.errors;
          totalLatencyMs += row.total_latency_ms;
        }
      }

      const buckets = dayKeys.map((day): UsageBucket => {
        const row = byBucket.get(toDayBucketKey(day));
        if (!row || row.calls <= 0) {
          return { day, calls: null, errors: null, avgLatencyMs: null };
        }
        return {
          day,
          calls: row.calls,
          errors: row.errors,
          avgLatencyMs: roundLatency(row.total_latency_ms, row.calls),
        };
      });

      return {
        tenantId,
        days: validDays,
        activeDays,
        totalCalls,
        totalErrors,
        avgLatencyMs: totalCalls > 0 ? roundLatency(totalLatencyMs, totalCalls) : null,
        buckets,
      };
    },

    purgeOlderThan(retentionDays: number = DEFAULT_USAGE_DAYS, tenantId?: TenantId): number {
      if (typeof retentionDays !== "number" || !Number.isFinite(retentionDays) || retentionDays < 0) {
        throw new GatewayError("BAD_REQUEST", "retentionDays must be a non-negative number");
      }
      const cutoffDay = formatUtcDay(clock.now() - retentionDays * MS_PER_DAY);
      const cutoffBucket = toDayBucketKey(cutoffDay);
      if (tenantId !== undefined) {
        const res = db.run(
          `DELETE FROM quota_usage WHERE tenant_id = ? AND bucket LIKE 'day:%' AND bucket < ?`,
          [tenantId, cutoffBucket]
        );
        return res.changes;
      }
      const res = db.run(
        `DELETE FROM quota_usage WHERE bucket LIKE 'day:%' AND bucket < ?`,
        [cutoffBucket]
      );
      return res.changes;
    },
  };
}
