import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_PLAN_LIMITS,
  GatewayError,
  type Db,
} from "../src/contracts.js";
import {
  createRateLimiter,
  formatUtcDayBucket,
  formatUtcMinuteBucket,
  secondsUntilNextUtcDay,
  secondsUntilNextUtcMinute,
} from "../src/governance/index.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";

function createTestClock(initialMs: number) {
  let current = initialMs;
  return {
    now: () => current,
    set(ms: number) {
      current = ms;
    },
    advance(ms: number) {
      current += ms;
    },
  };
}

describe("W06 — Tiered SQLite Rate & Quota Limiter (limiter.ts)", () => {
  const openDbs: Db[] = [];

  function setupDb(): Db {
    const db = createSqliteDb(":memory:");
    openDbs.push(db);
    ensureTenant(db, "tenant-free", "free");
    ensureTenant(db, "tenant-pro", "pro");
    ensureTenant(db, "tenant-team", "team");
    ensureTenant(db, "personal", "free");
    return db;
  }

  afterEach(() => {
    while (openDbs.length > 0) {
      openDbs.pop()?.close();
    }
  });

  it("formats UTC day/minute buckets and computes exact positive retryAfterSeconds", () => {
    const ts = Date.UTC(2026, 11, 18, 23, 58, 45, 0);
    expect(formatUtcDayBucket(ts)).toBe("day:2026-12-18");
    expect(formatUtcMinuteBucket(ts)).toBe("min:2026-12-18T23:58");
    expect(secondsUntilNextUtcMinute(ts)).toBe(15);
    expect(secondsUntilNextUtcDay(ts)).toBe(75);

    // 1 ms before midnight UTC must still yield positive 1 second
    const almostMidnight = Date.UTC(2026, 11, 18, 23, 59, 59, 999);
    expect(secondsUntilNextUtcMinute(almostMidnight)).toBe(1);
    expect(secondsUntilNextUtcDay(almostMidnight)).toBe(1);
  });

  it("enforces Mode B per-minute quota with 429 E-mcp-gateway-007 and exact retryAfterSeconds, resetting on next minute", () => {
    const db = setupDb();
    // 2026-12-18 14:30:40 UTC -> 20s until next UTC minute
    const clock = createTestClock(Date.UTC(2026, 11, 18, 14, 30, 40, 0));
    const limiter = createRateLimiter({ db, clock, authMode: "required" });

    // Free plan default: 60 calls/minute
    let lastResult = limiter.consumeCallQuota("tenant-free", "free");
    expect(lastResult).toEqual({
      allowed: true,
      limit: DEFAULT_PLAN_LIMITS.free.callsPerMinute,
      remaining: 59,
      retryAfterSeconds: 0,
    });

    for (let i = 1; i < 60; i++) {
      lastResult = limiter.consumeCallQuota("tenant-free", "free");
    }
    expect(lastResult.remaining).toBe(0);

    // 61st call within the same minute MUST fail with 429 E-mcp-gateway-007 and retryAfterSeconds === 20
    try {
      limiter.consumeCallQuota("tenant-free", "free");
      expect.unreachable("expected 429 rate limit");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("rate_limited");
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBe(20);
    }

    // Rejected call must NOT have incremented usage beyond 60
    const snap = limiter.getQuotaUsage("tenant-free");
    expect(snap.minuteCalls).toBe(60);
    expect(snap.dayCalls).toBe(60);

    // Tenant isolation: another tenant is unaffected
    const proRes = limiter.consumeCallQuota("tenant-pro", "pro");
    expect(proRes.allowed).toBe(true);
    expect(proRes.limit).toBe(DEFAULT_PLAN_LIMITS.pro.callsPerMinute);
    expect(proRes.remaining).toBe(299);

    // Advance 20 seconds into next minute -> minute bucket resets, daily bucket continues
    clock.advance(20_000);
    const nextMinRes = limiter.consumeCallQuota("tenant-free", "free");
    expect(nextMinRes.allowed).toBe(true);
    expect(nextMinRes.remaining).toBe(59);
    expect(limiter.getQuotaUsage("tenant-free").dayCalls).toBe(61);
  });

  it("enforces Mode B daily quota (free 1000/day, pro 10000/day, team 50000/day) and resets at 00:00 UTC", () => {
    const db = setupDb();
    // 2026-12-18 23:55:00 UTC -> 300s until 00:00 UTC
    const clock = createTestClock(Date.UTC(2026, 11, 18, 23, 55, 0, 0));
    const limiter = createRateLimiter({ db, clock, authMode: "required" });

    // Consume 1000 calls across 17 distinct minutes so minute limit (60/min) is not triggered
    // Use custom planLimits with realistic ratio OR step across minutes cleanly
    const customClock = createTestClock(Date.UTC(2026, 11, 18, 20, 0, 0, 0));
    const dayLimiter = createRateLimiter({
      db,
      clock: customClock,
      authMode: "required",
    });

    let total = 0;
    while (total < 1_000) {
      const batch = Math.min(60, 1_000 - total);
      dayLimiter.consumeCallQuota("tenant-free", "free", batch);
      total += batch;
      if (total < 1_000) {
        customClock.advance(60_000);
      }
    }

    // Move to 23:55:00 UTC (fresh minute bucket, same UTC day, 300s until midnight)
    customClock.set(Date.UTC(2026, 11, 18, 23, 55, 0, 0));

    try {
      dayLimiter.consumeCallQuota("tenant-free", "free");
      expect.unreachable("expected daily quota 429");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("rate_limited");
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBe(300);
      expect(ge.details?.scope).toBe("day");
    }

    // Advance 300 seconds to 00:00:00 UTC next day -> daily quota resets!
    customClock.advance(300_000);
    const afterMidnight = dayLimiter.consumeCallQuota("tenant-free", "free");
    expect(afterMidnight.allowed).toBe(true);
    expect(dayLimiter.getQuotaUsage("tenant-free").dayBucket).toBe(
      "day:2026-12-19"
    );
    expect(dayLimiter.getQuotaUsage("tenant-free").dayCalls).toBe(1);

    // Verify pro and team tier limits are exposed accurately
    expect(limiter.getPlanLimits("pro").callsPerDay).toBe(10_000);
    expect(limiter.getPlanLimits("pro").callsPerMinute).toBe(300);
    expect(limiter.getPlanLimits("pro").connections).toBe(50);
    expect(limiter.getPlanLimits("team").callsPerDay).toBe(50_000);
    expect(limiter.getPlanLimits("team").callsPerMinute).toBe(1_000);
    expect(limiter.getPlanLimits("team").connections).toBe(200);
  });

  it("checks upstream_connections and active jobs limits against SQLite tables", () => {
    const db = setupDb();
    const clock = createTestClock(Date.UTC(2026, 11, 18, 12, 0, 0, 0));
    const limiter = createRateLimiter({ db, clock, authMode: "required" });

    // Seed 10 connections for tenant-free (equals free limit = 10)
    for (let i = 0; i < 10; i++) {
      db.run(
        `INSERT INTO upstream_connections
         (tenant_id, id, name, url, secret_id, exposure_profile, enabled, last_sync_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, NULL, 'on_demand', 1, NULL, ?, ?)`,
        [
          "tenant-free",
          `conn-${i}`,
          `Conn ${i}`,
          `https://mcp-${i}.example.com`,
          clock.now(),
          clock.now(),
        ]
      );
    }

    // tenant-free is at 10/10 -> 429
    try {
      limiter.checkConnectionLimit("tenant-free", "free");
      expect.unreachable("expected connection limit 429");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBeGreaterThan(0);
    }

    // tenant-pro has 0/50 -> allowed
    expect(limiter.checkConnectionLimit("tenant-pro", "pro")).toEqual({
      allowed: true,
      limit: 50,
      remaining: 50,
      retryAfterSeconds: 0,
    });

    // Seed jobs for tenant-free: 1 queued, 1 running (2 active = free limit), plus 2 terminal (succeeded/failed)
    const statuses = ["queued", "running", "succeeded", "failed", "cancelled"] as const;
    for (let i = 0; i < statuses.length; i++) {
      db.run(
        `INSERT INTO jobs
         (tenant_id, id, subject, kind, payload, result, status, attempts, max_attempts, idempotency_key, available_at, lease_until, lease_token, created_at, updated_at)
         VALUES (?, ?, 'agent-1', 'skill_run', '{}', NULL, ?, 0, 3, NULL, ?, NULL, NULL, ?, ?)`,
        [
          "tenant-free",
          `job-${i}`,
          statuses[i],
          clock.now(),
          clock.now(),
          clock.now(),
        ]
      );
    }

    // 2 active jobs reaches free limit (2) -> 429
    try {
      limiter.checkConcurrentJobsLimit("tenant-free", "free");
      expect.unreachable("expected concurrent jobs limit 429");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBeGreaterThan(0);
    }

    // Complete one running job -> active drops to 1/2 -> allowed!
    db.run(
      `UPDATE jobs SET status = 'succeeded' WHERE tenant_id = ? AND id = 'job-1'`,
      ["tenant-free"]
    );
    expect(limiter.checkConcurrentJobsLimit("tenant-free", "free")).toEqual({
      allowed: true,
      limit: 2,
      remaining: 1,
      retryAfterSeconds: 0,
    });
  });

  it("bypasses commercial quotas in Mode A (personal and disabled) while still enforcing explicit safety ceilings", () => {
    const db = setupDb();
    const clock = createTestClock(Date.UTC(2026, 11, 18, 12, 0, 10, 0));

    // Mode A personal without safety ceilings: exceeds free daily (1000) and minute (60) limits cleanly
    const personalLimiter = createRateLimiter({
      db,
      clock,
      authMode: "personal",
    });

    const bulk = personalLimiter.consumeCallQuota("personal", "free", 1_500);
    expect(bulk.allowed).toBe(true);
    expect(bulk.retryAfterSeconds).toBe(0);

    // Seed 15 connections (above free tier 10) -> still allowed in Mode A
    for (let i = 0; i < 15; i++) {
      db.run(
        `INSERT INTO upstream_connections
         (tenant_id, id, name, url, secret_id, exposure_profile, enabled, last_sync_at, created_at, updated_at)
         VALUES ('personal', ?, ?, 'https://local.example.com', NULL, 'on_demand', 1, NULL, ?, ?)`,
        [`p-conn-${i}`, `P ${i}`, clock.now(), clock.now()]
      );
    }
    expect(personalLimiter.checkConnectionLimit("personal", "free").allowed).toBe(
      true
    );

    // Mode A disabled also bypasses commercial quotas
    const disabledLimiter = createRateLimiter({
      db,
      clock,
      authMode: "disabled",
    });
    expect(
      disabledLimiter.consumeCallQuota("personal", "free", 500).allowed
    ).toBe(true);

    // Mode A WITH explicit hard safetyCeilings STILL enforces those ceilings
    const guardedPersonal = createRateLimiter({
      db,
      clock,
      authMode: "personal",
      safetyCeilings: {
        callsPerMinute: 2_000,
        connections: 15,
      },
    });
    // Already used 2000 calls this minute above -> next call hits hard safety ceiling
    try {
      guardedPersonal.consumeCallQuota("personal", "free", 1);
      expect.unreachable("expected safety ceiling 429");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBe(50);
    }

    // Connection safety ceiling (15) reached -> 429
    expect(() =>
      guardedPersonal.checkConnectionLimit("personal", "free")
    ).toThrowError(GatewayError);
  });

  it("treats zero plan limit as disabling the resource and rejects negative limits", () => {
    const db = setupDb();
    const clock = createTestClock(Date.UTC(2026, 11, 18, 12, 0, 0, 0));

    const zeroLimiter = createRateLimiter({
      db,
      clock,
      authMode: "required",
      planLimits: {
        ...DEFAULT_PLAN_LIMITS,
        free: {
          ...DEFAULT_PLAN_LIMITS.free,
          callsPerDay: 0,
        },
      },
    });

    expect(() =>
      zeroLimiter.consumeCallQuota("tenant-free", "free")
    ).toThrowError(GatewayError);

    expect(() =>
      createRateLimiter({
        db,
        clock,
        planLimits: {
          ...DEFAULT_PLAN_LIMITS,
          free: {
            ...DEFAULT_PLAN_LIMITS.free,
            callsPerMinute: -1,
          },
        },
      })
    ).toThrowError(GatewayError);
  });

  it("enforces pro (300/min) and team (1000/min) tiers and auto-provisions unseen tenants safely", () => {
    const db = setupDb();
    const clock = createTestClock(Date.UTC(2026, 11, 18, 15, 0, 15, 0));
    const limiter = createRateLimiter({ db, clock, authMode: "required" });

    // Unseen tenant auto-provisioned inside transaction without FK failure
    expect(limiter.consumeCallQuota("tenant-brand-new", "pro", 300)).toEqual({
      allowed: true,
      limit: 300,
      remaining: 0,
      retryAfterSeconds: 0,
    });
    expect(() =>
      limiter.consumeCallQuota("tenant-brand-new", "pro", 1)
    ).toThrowError(GatewayError);

    // Team tier allows up to 1000/min and blocks 1001st with retryAfterSeconds === 45
    expect(limiter.consumeCallQuota("tenant-team", "team", 1_000)).toEqual({
      allowed: true,
      limit: 1_000,
      remaining: 0,
      retryAfterSeconds: 0,
    });
    try {
      limiter.consumeCallQuota("tenant-team", "team", 1);
      expect.unreachable("expected team minute limit 429");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.httpStatus).toBe(429);
      expect(ge.specId).toBe("E-mcp-gateway-007");
      expect(ge.retryAfterSeconds).toBe(45);
    }
  });
});
