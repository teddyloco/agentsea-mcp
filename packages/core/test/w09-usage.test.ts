import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GatewayError, type Db } from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import { createUsageMeter, formatUtcDay } from "../src/observability/index.js";

const DAY_MS = 86_400_000;

describe("W09 Observability — Usage Analytics (31-day null vs 0 fidelity)", () => {
  let db: Db;
  let nowMs: number;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "free");
    nowMs = Date.UTC(2026, 11, 18, 15, 30, 0);
  });

  afterEach(() => {
    db.close();
  });

  it("returns 31 UTC day buckets preserving null for empty days and 0 for zero-error active days", () => {
    const meter = createUsageMeter({
      db,
      clock: { now: () => nowMs },
      id: () => "unused",
    });

    // Record 2 successful calls today (0 errors — MUST be numeric 0, NOT null)
    meter.recordCall("tenant-a", 12.4, false);
    meter.recordCall("tenant-a", 27.6, false);

    // Record 3 calls 5 days ago with 1 error
    const fiveDaysAgo = nowMs - 5 * DAY_MS;
    meter.recordCall("tenant-a", 100, false, { at: fiveDaysAgo });
    meter.recordCall("tenant-a", 200, true, { at: fiveDaysAgo });
    meter.recordCall("tenant-a", 300, false, { at: fiveDaysAgo });

    const series = meter.getUsageSeries("tenant-a", 31);
    expect(series).toHaveLength(31);
    expect(series[0].day).toBe(formatUtcDay(nowMs - 30 * DAY_MS));
    expect(series[30].day).toBe("2026-12-18");

    // Today: calls = 2, errors = 0 (strictly 0), avgLatencyMs = (12 + 28) / 2 = 20
    const today = series[30];
    expect(today.calls).toBe(2);
    expect(today.errors).toBe(0);
    expect(today.avgLatencyMs).toBe(20);

    // 5 days ago: calls = 3, errors = 1, avgLatencyMs = 200
    const bucketFiveDaysAgo = series[30 - 5];
    expect(bucketFiveDaysAgo.day).toBe("2026-12-13");
    expect(bucketFiveDaysAgo.calls).toBe(3);
    expect(bucketFiveDaysAgo.errors).toBe(1);
    expect(bucketFiveDaysAgo.avgLatencyMs).toBe(200);

    // Every inactive day MUST have strictly null counters (NOT 0!)
    const inactiveBuckets = series.filter(
      (b) => b.day !== "2026-12-18" && b.day !== "2026-12-13"
    );
    expect(inactiveBuckets).toHaveLength(29);
    for (const bucket of inactiveBuckets) {
      expect(bucket.calls).toBeNull();
      expect(bucket.errors).toBeNull();
      expect(bucket.avgLatencyMs).toBeNull();
    }

    // Tenant isolation: tenant-b has zero recorded activity -> all 31 buckets null
    const seriesB = meter.getUsageSeries("tenant-b");
    expect(seriesB).toHaveLength(31);
    expect(seriesB.every((b) => b.calls === null && b.errors === null && b.avgLatencyMs === null)).toBe(
      true
    );

    // Summary aggregates active days accurately
    const summary = meter.getUsageSummary("tenant-a", 31);
    expect(summary.activeDays).toBe(2);
    expect(summary.totalCalls).toBe(5);
    expect(summary.totalErrors).toBe(1);
    expect(summary.avgLatencyMs).toBe(128);
  });

  it("purges old day buckets while preserving non-day quota buckets and validates inputs", () => {
    const meter = createUsageMeter({
      db,
      clock: { now: () => nowMs },
      id: () => "unused",
    });

    meter.recordCall("tenant-a", 50, false, { at: nowMs - 40 * DAY_MS });
    meter.recordCall("tenant-a", 25, false, { at: nowMs });

    // Seed a non-day bucket (e.g. minute rate-limit bucket) to verify purge does not touch it
    db.run(
      `INSERT INTO quota_usage (tenant_id, bucket, calls, errors, total_latency_ms, updated_at)
       VALUES (?, ?, 10, 0, 100, ?)`,
      ["tenant-a", "min:2026-12-18T15:30", nowMs]
    );

    const purged = meter.purgeOlderThan(31, "tenant-a");
    expect(purged).toBe(1);

    const minuteRow = db.get<{ calls: number }>(
      "SELECT calls FROM quota_usage WHERE tenant_id = ? AND bucket = ?",
      ["tenant-a", "min:2026-12-18T15:30"]
    );
    expect(minuteRow?.calls).toBe(10);

    expect(() => meter.recordCall("tenant-a", -5, false)).toThrowError(GatewayError);
    expect(() => meter.getUsageSeries("tenant-a", 0)).toThrowError(GatewayError);
  });
});
