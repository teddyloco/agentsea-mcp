import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  DEFAULT_JOB_LEASE_MS,
  GatewayError,
  type Clock,
  type Db,
  type JsonObject,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  MCP_REFRESH_CATALOG_KIND,
  NonRetryableJobError,
  createJobQueue,
  createJobRunner,
  type JobQueue,
} from "../src/jobs/index.js";

function createTestClock(startMs = 1_760_000_000_000): Clock & { advance(ms: number): void } {
  let current = startMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

function createCounterId(prefix = "job"): () => string {
  let seq = 0;
  return () => {
    seq += 1;
    return `${prefix}-${String(seq).padStart(4, "0")}`;
  };
}

describe("W08 — Durable Jobs Queue & Runner", () => {
  let db: Db;
  let clock: Clock & { advance(ms: number): void };
  let queue: JobQueue;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    clock = createTestClock();
    ensureTenant(db, "tenant-a", "pro", clock.now());
    ensureTenant(db, "tenant-b", "free", clock.now());
    queue = createJobQueue({
      db,
      clock,
      id: createCounterId("job"),
      baseBackoffMs: 1_000,
      maxBackoffMs: 10_000,
    });
  });

  afterEach(() => {
    db.close();
  });

  it("enqueues idempotently for identical request_hash (canonical key order) and returns 409 CONFLICT for different request_hash", () => {
    const first = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: MCP_REFRESH_CATALOG_KIND,
      payload: { connectionId: "conn-1", force: true },
      idempotencyKey: "idem-sync-1",
    });

    // Re-enqueuing with same logical payload (different key order) returns same job
    const duplicate = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: MCP_REFRESH_CATALOG_KIND,
      payload: { force: true, connectionId: "conn-1" },
      idempotencyKey: "idem-sync-1",
    });

    expect(duplicate.id).toBe(first.id);
    expect(duplicate.status).toBe("queued");
    expect(queue.list("tenant-a").items).toHaveLength(1);

    // Different payload with the same idempotency key must throw 409 CONFLICT
    try {
      queue.enqueue({
        tenantId: "tenant-a",
        subject: "user-1",
        kind: MCP_REFRESH_CATALOG_KIND,
        payload: { connectionId: "conn-2", force: true },
        idempotencyKey: "idem-sync-1",
      });
      expect.unreachable("Expected 409 CONFLICT on idempotency mismatch");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(409);
      expect((err as GatewayError).code).toBe("conflict");
    }

    // Same idempotencyKey for a different tenant or subject is isolated
    const otherTenantJob = queue.enqueue({
      tenantId: "tenant-b",
      subject: "user-1",
      kind: MCP_REFRESH_CATALOG_KIND,
      payload: { connectionId: "conn-99" },
      idempotencyKey: "idem-sync-1",
    });
    expect(otherTenantJob.id).not.toBe(first.id);
    expect(otherTenantJob.tenantId).toBe("tenant-b");
  });

  it("claims leases atomically with 2-minute lease, recovers expired leases, and rejects stale fencing tokens", () => {
    const enqueued = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: "skill_exec",
      payload: { skillId: "s-1" },
      maxAttempts: 3,
    });

    const t0 = clock.now();
    const claim1 = queue.claimNext("worker-1");
    expect(claim1).not.toBeNull();
    expect(claim1!.id).toBe(enqueued.id);
    expect(claim1!.status).toBe("running");
    expect(claim1!.attempts).toBe(1);
    expect(claim1!.leaseUntil).toBe(t0 + DEFAULT_JOB_LEASE_MS);
    expect(claim1!.leaseToken).toBeTruthy();

    // Active lease prevents second worker from claiming the same job
    expect(queue.claimNext("worker-2")).toBeNull();

    // Advance just before lease expiry -> still locked
    clock.advance(DEFAULT_JOB_LEASE_MS - 1);
    expect(queue.claimNext("worker-2")).toBeNull();

    // Advance past lease expiry -> worker-2 recovers the job with fresh fencing token
    clock.advance(1);
    const claim2 = queue.claimNext("worker-2");
    expect(claim2).not.toBeNull();
    expect(claim2!.id).toBe(enqueued.id);
    expect(claim2!.attempts).toBe(2);
    expect(claim2!.leaseToken).not.toBe(claim1!.leaseToken);

    // Slow worker-1 attempts to complete with stale fencing token -> rejected cleanly (changes === 0)
    const staleComplete = queue.complete("tenant-a", enqueued.id, claim1!.leaseToken, {
      stale: true,
    });
    expect(staleComplete.ok).toBe(false);
    expect(staleComplete.applied).toBe(false);
    expect(staleComplete.changes).toBe(0);

    // Slow worker-1 attempts to fail with stale fencing token -> rejected cleanly (changes === 0)
    const staleFail = queue.fail("tenant-a", enqueued.id, claim1!.leaseToken, "stale timeout");
    expect(staleFail.ok).toBe(false);
    expect(staleFail.changes).toBe(0);

    // Job is still owned by worker-2 in running state
    const current = queue.get("tenant-a", enqueued.id)!;
    expect(current.status).toBe("running");
    expect(current.leaseToken).toBe(claim2!.leaseToken);

    // Worker-2 completes with valid fencing token
    const validComplete = queue.complete("tenant-a", enqueued.id, claim2!.leaseToken, {
      ok: true,
      synced: 4,
    });
    expect(validComplete.ok).toBe(true);
    expect(validComplete.applied).toBe(true);
    expect(validComplete.changes).toBe(1);
    expect(validComplete.job?.status).toBe("succeeded");
    expect(validComplete.job?.result).toEqual({ ok: true, synced: 4 });
    expect(validComplete.job?.leaseToken).toBeNull();
    expect(validComplete.job?.leaseUntil).toBeNull();
  });

  it("extends active lease via fenced heartbeat and rejects stale heartbeat tokens", () => {
    const job = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: "long_task",
      payload: {},
    });

    const claim = queue.claimNext("worker-1", 60_000)!;
    clock.advance(50_000);
    const hb = queue.heartbeat("tenant-a", job.id, claim.leaseToken, 60_000);
    expect(hb.renewed).toBe(true);
    expect(hb.changes).toBe(1);
    expect(hb.leaseUntil).toBe(clock.now() + 60_000);

    // Advance 20s (past original 60s lease, within renewed lease) -> still not reclaimable
    clock.advance(20_000);
    expect(queue.claimNext("worker-2")).toBeNull();

    // Wrong lease token cannot renew
    const badHb = queue.heartbeat("tenant-a", job.id, "wrong-token", 60_000);
    expect(badHb.renewed).toBe(false);
    expect(badHb.changes).toBe(0);
  });

  it("applies bounded exponential backoff retries and transitions to failed once maxAttempts is exhausted", () => {
    const job = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: "flaky_sync",
      payload: { target: "upstream-1" },
      maxAttempts: 3,
    });

    // Attempt 1 fails -> backoff 1000ms (baseBackoffMs * 2^0)
    const c1 = queue.claimNext("worker-1")!;
    expect(c1.attempts).toBe(1);
    const f1 = queue.fail("tenant-a", job.id, c1.leaseToken, new Error("upstream 503"));
    expect(f1.applied).toBe(true);
    expect(f1.retryScheduled).toBe(true);
    expect(f1.job?.status).toBe("queued");
    expect(f1.nextAvailableAt).toBe(clock.now() + 1_000);

    // Not claimable before backoff elapses
    clock.advance(999);
    expect(queue.claimNext("worker-1")).toBeNull();

    // Attempt 2 fails -> backoff 2000ms (baseBackoffMs * 2^1)
    clock.advance(1);
    const c2 = queue.claimNext("worker-1")!;
    expect(c2.attempts).toBe(2);
    const f2 = queue.fail("tenant-a", job.id, c2.leaseToken, "upstream 502");
    expect(f2.applied).toBe(true);
    expect(f2.retryScheduled).toBe(true);
    expect(f2.job?.status).toBe("queued");
    expect(f2.nextAvailableAt).toBe(clock.now() + 2_000);

    clock.advance(1_999);
    expect(queue.claimNext("worker-1")).toBeNull();

    // Attempt 3 fails -> attempts === maxAttempts -> transitions to terminal failed
    clock.advance(1);
    const c3 = queue.claimNext("worker-1")!;
    expect(c3.attempts).toBe(3);
    const f3 = queue.fail("tenant-a", job.id, c3.leaseToken, "upstream 500 permanent");
    expect(f3.applied).toBe(true);
    expect(f3.retryScheduled).toBe(false);
    expect(f3.job?.status).toBe("failed");
    expect(f3.job?.attempts).toBe(3);
    expect(f3.job?.leaseToken).toBeNull();

    // No longer claimable even far in the future
    clock.advance(600_000);
    expect(queue.claimNext("worker-1")).toBeNull();
  });

  it("enforces strict state transitions on cancel and retry plus cross-tenant isolation", () => {
    const job = queue.enqueue({
      tenantId: "tenant-a",
      subject: "user-1",
      kind: "task",
      payload: {},
      maxAttempts: 2,
    });

    // Cross-tenant access must fail cleanly
    expect(queue.get("tenant-b", job.id)).toBeNull();
    expect(() => queue.cancel("tenant-b", job.id)).toThrowError(GatewayError);
    try {
      queue.cancel("tenant-b", job.id);
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    // Cannot retry while queued
    expect(() => queue.retry("tenant-a", job.id)).toThrowError(GatewayError);

    // Claim and cancel while running -> fences out active worker
    const claimed = queue.claimNext("worker-1")!;
    const cancelled = queue.cancel("tenant-a", job.id);
    expect(cancelled.status).toBe("cancelled");
    expect(cancelled.leaseToken).toBeNull();

    // Worker attempting to complete after cancel is rejected (changes === 0)
    const afterCancel = queue.complete("tenant-a", job.id, claimed.leaseToken, { late: true });
    expect(afterCancel.applied).toBe(false);
    expect(afterCancel.changes).toBe(0);

    // Cannot cancel already cancelled job
    try {
      queue.cancel("tenant-a", job.id);
      expect.unreachable("Expected 409 CONFLICT cancelling cancelled job");
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(409);
    }

    // Retry cancelled job -> back to queued with attempts reset
    const retried = queue.retry("tenant-a", job.id);
    expect(retried.status).toBe("queued");
    expect(retried.attempts).toBe(0);

    // Complete job -> cannot cancel or retry succeeded job
    const claimed2 = queue.claimNext("worker-1")!;
    queue.complete("tenant-a", job.id, claimed2.leaseToken, { done: true });

    for (const action of [
      () => queue.cancel("tenant-a", job.id),
      () => queue.retry("tenant-a", job.id),
    ]) {
      try {
        action();
        expect.unreachable("Expected 409 CONFLICT on terminal succeeded job");
      } catch (err) {
        expect((err as GatewayError).httpStatus).toBe(409);
      }
    }
  });

  it("runs registered handlers including built-in mcp_refresh_catalog cleanly via tick()", async () => {
    const refreshed: Array<{ tenantId: string; connectionId: string; subject: string }> = [];
    const runner = createJobRunner({
      queue,
      workerId: "runner-1",
      refreshCatalog: async ({ tenantId, connectionId, subject }) => {
        refreshed.push({ tenantId, connectionId, subject });
        return { connectionId, discovered: 7, quarantined: 1 };
      },
    });

    expect(runner.hasHandler(MCP_REFRESH_CATALOG_KIND)).toBe(true);

    // Idle tick when queue is empty
    const idle = await runner.tick();
    expect(idle).toEqual({ processed: false, outcome: "idle" });

    // Enqueue mcp_refresh_catalog job
    const syncJob = queue.enqueue({
      tenantId: "tenant-a",
      subject: "owner",
      kind: MCP_REFRESH_CATALOG_KIND,
      payload: { connectionId: "conn-alpha" },
    });

    const tick1 = await runner.tick();
    expect(tick1.processed).toBe(true);
    expect(tick1.outcome).toBe("succeeded");
    expect(tick1.jobId).toBe(syncJob.id);
    expect(tick1.result).toEqual({ connectionId: "conn-alpha", discovered: 7, quarantined: 1 });
    expect(refreshed).toEqual([
      { tenantId: "tenant-a", connectionId: "conn-alpha", subject: "owner" },
    ]);

    // Register custom handler that fails once then succeeds
    let calls = 0;
    runner.register("custom_pipeline", async (payload: JsonObject) => {
      calls += 1;
      if (calls === 1) {
        throw new Error("transient network glitch");
      }
      return { echoed: payload.step ?? null, attempt: calls };
    });

    const customJob = queue.enqueue({
      tenantId: "tenant-a",
      subject: "owner",
      kind: "custom_pipeline",
      payload: { step: "enrich" },
      maxAttempts: 2,
    });

    const tFail = await runner.tick();
    expect(tFail.outcome).toBe("requeued");
    expect(queue.get("tenant-a", customJob.id)?.status).toBe("queued");

    clock.advance(1_000);
    const tPass = await runner.tick();
    expect(tPass.outcome).toBe("succeeded");
    expect(tPass.result).toEqual({ echoed: "enrich", attempt: 2 });

    // NonRetryableJobError skips backoff and fails immediately
    runner.register("strict_task", () => {
      throw new NonRetryableJobError("invalid schema");
    });
    const strictJob = queue.enqueue({
      tenantId: "tenant-a",
      subject: "owner",
      kind: "strict_task",
      payload: {},
      maxAttempts: 5,
    });
    const tStrict = await runner.tick();
    expect(tStrict.outcome).toBe("failed");
    expect(queue.get("tenant-a", strictJob.id)?.status).toBe("failed");
    expect(queue.get("tenant-a", strictJob.id)?.attempts).toBe(1);

    // Unknown job kind fails immediately without infinite retry
    const unknownJob = queue.enqueue({
      tenantId: "tenant-a",
      subject: "owner",
      kind: "unregistered_kind",
      payload: {},
      maxAttempts: 3,
    });
    const tUnknown = await runner.tick();
    expect(tUnknown.outcome).toBe("failed");
    expect(queue.get("tenant-a", unknownJob.id)?.status).toBe("failed");
  });

  it("reaps expired leases once maxAttempts is reached and paginates tenant jobs deterministically", () => {
    const job = queue.enqueue({
      tenantId: "tenant-a",
      subject: "owner",
      kind: "single_shot",
      payload: { idx: 1 },
      maxAttempts: 1,
    });

    const claimed = queue.claimNext("worker-crash", 10_000)!;
    expect(claimed.attempts).toBe(1);

    // Worker crashes and lease expires; because attempts === maxAttempts, claimNext reaps it to failed
    clock.advance(10_000);
    expect(queue.claimNext("worker-2")).toBeNull();
    const reaped = queue.get("tenant-a", job.id)!;
    expect(reaped.status).toBe("failed");
    expect(reaped.leaseToken).toBeNull();

    // Seed two more jobs with advancing timestamps and paginate limit=2
    clock.advance(10);
    const j2 = queue.enqueue({ tenantId: "tenant-a", subject: "owner", kind: "k", payload: {} });
    clock.advance(10);
    const j3 = queue.enqueue({ tenantId: "tenant-a", subject: "owner", kind: "k", payload: {} });

    const page1 = queue.list("tenant-a", { limit: 2 });
    expect(page1.items.map((j) => j.id)).toEqual([j3.id, j2.id]);
    expect(page1.nextCursor).toBeTruthy();

    const page2 = queue.list("tenant-a", { limit: 2, cursor: page1.nextCursor });
    expect(page2.items.map((j) => j.id)).toEqual([job.id]);
    expect(page2.nextCursor).toBeUndefined();
  });
});
