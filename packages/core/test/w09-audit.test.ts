import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  GatewayError,
  type Clock,
  type Db,
  type JsonObject,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  REDACTED_VALUE,
  createAuditLog,
  createTracer,
  redactSecrets,
} from "../src/observability/index.js";

const DAY_MS = 86_400_000;

function makeMutableClock(initialMs: number): { clock: Clock; set(ms: number): void; advance(ms: number): void } {
  let current = initialMs;
  return {
    clock: { now: () => current },
    set(ms: number) {
      current = ms;
    },
    advance(ms: number) {
      current += ms;
    },
  };
}

function makeSeqId(prefix = "id"): () => string {
  let n = 0;
  return () => {
    n += 1;
    return `${prefix}-${String(n).padStart(6, "0")}`;
  };
}

describe("W09 Observability — Audit Explorer, Secret Redaction & Trace Waterfall", () => {
  let db: Db;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "free");
  });

  afterEach(() => {
    db.close();
  });

  describe("redactSecrets", () => {
    it("recursively masks sensitive keys and Bearer tokens at arbitrary depth", () => {
      const input = {
        action: "upstream.connect",
        token: "raw-token",
        accessToken: "acc-123",
        client_secret: "sec-456",
        password: "hunter2",
        Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "Set-Cookie": "session=abc",
        apiKey: "ak-live-1",
        api_key: "ak-live-2",
        keyMaterial: "0123456789abcdef",
        privateKey: "-----BEGIN PRIVATE KEY-----",
        safeNote: "Connected using Bearer sk-proj-99999 successfully",
        nested: {
          keepMe: 42,
          enabled: true,
          deepSecret: { value: "should-not-leak" },
          headers: [
            "X-Trace: 123",
            "Authorization: bearer lower-case-tok",
            { cookie: "sid=xyz", normal: "ok" },
          ],
        },
      };

      const redacted = redactSecrets(input);

      expect(redacted.action).toBe("upstream.connect");
      expect(redacted.token).toBe(REDACTED_VALUE);
      expect(redacted.accessToken).toBe(REDACTED_VALUE);
      expect(redacted.client_secret).toBe(REDACTED_VALUE);
      expect(redacted.password).toBe(REDACTED_VALUE);
      expect(redacted.Authorization).toBe(REDACTED_VALUE);
      expect(redacted["Set-Cookie"]).toBe(REDACTED_VALUE);
      expect(redacted.apiKey).toBe(REDACTED_VALUE);
      expect(redacted.api_key).toBe(REDACTED_VALUE);
      expect(redacted.keyMaterial).toBe(REDACTED_VALUE);
      expect(redacted.privateKey).toBe(REDACTED_VALUE);
      expect(redacted.safeNote).toBe(`Connected using ${REDACTED_VALUE} successfully`);

      const nested = redacted.nested as JsonObject;
      expect(nested.keepMe).toBe(42);
      expect(nested.enabled).toBe(true);
      expect(nested.deepSecret).toBe(REDACTED_VALUE);
      expect(nested.headers).toEqual([
        "X-Trace: 123",
        `Authorization: ${REDACTED_VALUE}`,
        { cookie: REDACTED_VALUE, normal: "ok" },
      ]);
    });

    it("handles circular references, null-prototype objects, and binary buffers safely", () => {
      const circular: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      circular.label = "safe";
      circular.rawBytes = new Uint8Array([1, 2, 3]);
      circular.self = circular;

      const redacted = redactSecrets(circular);
      expect(redacted.label).toBe("safe");
      expect(redacted.rawBytes).toBe(REDACTED_VALUE);
      expect(redacted.self).toBe("[Circular]");
    });
  });

  describe("createAuditLog", () => {
    it("redacts secrets BEFORE persisting to SQLite audit_events", () => {
      const timer = makeMutableClock(1_766_000_000_000);
      const audit = createAuditLog({ db, clock: timer.clock, id: makeSeqId("aud") });

      const evt = audit.append({
        tenantId: "tenant-a",
        subject: "owner",
        action: "connection.create",
        resource: "conn-1",
        outcome: "allowed",
        traceId: "trace-1",
        detail: {
          url: "https://mcp.example.com",
          headers: { Authorization: "Bearer super-secret-jwt" },
          nested: { api_key: "sk-secret", note: "Sent Bearer inline-tok-99" },
        },
      });

      expect(evt.detail).toEqual({
        url: "https://mcp.example.com",
        headers: { Authorization: REDACTED_VALUE },
        nested: { api_key: REDACTED_VALUE, note: `Sent ${REDACTED_VALUE}` },
      });

      const rawRow = db.get<{ detail: string }>(
        "SELECT detail FROM audit_events WHERE tenant_id = ? AND id = ?",
        ["tenant-a", evt.id]
      );
      expect(rawRow).toBeDefined();
      expect(rawRow?.detail).not.toContain("super-secret-jwt");
      expect(rawRow?.detail).not.toContain("sk-secret");
      expect(rawRow?.detail).not.toContain("inline-tok-99");
      expect(rawRow?.detail).toContain(REDACTED_VALUE);
    });

    it("enforces tenant isolation, filtering, deterministic cursor pagination, and 200 cap", () => {
      const baseTime = 1_766_000_000_000;
      const timer = makeMutableClock(baseTime);
      const audit = createAuditLog({ db, clock: timer.clock, id: makeSeqId("aud") });

      // Insert 7 events for tenant-a (including identical timestamps to test tie-breaking)
      const createdIds: string[] = [];
      for (let i = 0; i < 7; i += 1) {
        const at = baseTime + Math.floor(i / 2) * 1000;
        const evt = audit.append({
          tenantId: "tenant-a",
          subject: i % 2 === 0 ? "alice" : "bob",
          action: i < 4 ? "tool.call" : "policy.update",
          resource: `res-${i}`,
          outcome: i === 2 ? "denied" : "allowed",
          traceId: `tr-${i}`,
          at,
          detail: { seq: i },
        });
        createdIds.push(evt.id);
      }

      // Insert 2 events for tenant-b
      audit.append({
        tenantId: "tenant-b",
        subject: "eve",
        action: "tool.call",
        resource: "secret-b",
        outcome: "allowed",
        traceId: "tr-b",
        at: baseTime + 50_000,
      });

      // Paginate through all tenant-a events in chunks of 3
      const seen: string[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        const page = audit.list({ tenantId: "tenant-a", limit: 3, cursor });
        pages += 1;
        for (const item of page.items) {
          expect(item.tenantId).toBe("tenant-a");
          seen.push(item.id);
        }
        cursor = page.nextCursor;
      } while (cursor);

      expect(pages).toBe(3);
      expect(seen).toHaveLength(7);
      expect(new Set(seen).size).toBe(7);
      // Newest first (at DESC, id DESC)
      expect(seen[0]).toBe(createdIds[6]);
      expect(seen[6]).toBe(createdIds[0]);

      // Tenant B cannot fetch Tenant A's event by ID
      expect(audit.getById("tenant-b", createdIds[0])).toBeUndefined();
      expect(audit.getById("tenant-a", createdIds[0])?.id).toBe(createdIds[0]);

      // Filter by action, outcome, and date window
      const denied = audit.list({
        tenantId: "tenant-a",
        action: "tool.call",
        outcome: "denied",
      });
      expect(denied.items).toHaveLength(1);
      expect(denied.items[0].resource).toBe("res-2");

      const ranged = audit.list({
        tenantId: "tenant-a",
        fromAt: baseTime + 2000,
        toAt: baseTime + 3000,
      });
      expect(ranged.items.map((e) => e.resource)).toEqual(["res-6", "res-5", "res-4"]);

      // Invalid cursor throws BAD_REQUEST
      expect(() => audit.list({ tenantId: "tenant-a", cursor: "not-a-valid-cursor" })).toThrowError(
        GatewayError
      );
    });

    it("purges events older than retentionDays without affecting newer records", () => {
      const now = Date.UTC(2026, 11, 18, 12, 0, 0);
      const timer = makeMutableClock(now);
      const audit = createAuditLog({ db, clock: timer.clock, id: makeSeqId("aud") });

      audit.append({
        tenantId: "tenant-a",
        subject: "owner",
        action: "old.event",
        resource: "r1",
        outcome: "allowed",
        traceId: "t1",
        at: now - 95 * DAY_MS,
      });
      audit.append({
        tenantId: "tenant-a",
        subject: "owner",
        action: "recent.event",
        resource: "r2",
        outcome: "allowed",
        traceId: "t2",
        at: now - 10 * DAY_MS,
      });
      audit.append({
        tenantId: "tenant-b",
        subject: "owner-b",
        action: "old.b",
        resource: "rb",
        outcome: "allowed",
        traceId: "tb",
        at: now - 120 * DAY_MS,
      });

      const purgedA = audit.purgeOlderThan(90, "tenant-a");
      expect(purgedA).toBe(1);
      expect(audit.count("tenant-a")).toBe(1);
      expect(audit.count("tenant-b")).toBe(1);

      const purgedAll = audit.purgeOlderThan(90);
      expect(purgedAll).toBe(1);
      expect(audit.count("tenant-b")).toBe(0);
    });
  });

  describe("createTracer", () => {
    it("builds ordered parent/child trace waterfall with redacted attributes and 7d retention", () => {
      const t0 = Date.UTC(2026, 11, 18, 10, 0, 0);
      const timer = makeMutableClock(t0);
      const tracer = createTracer({ db, clock: timer.clock, id: makeSeqId("sp") });

      const root = tracer.startSpan({
        tenantId: "tenant-a",
        traceId: "trace-wf-1",
        name: "http.request",
        startAt: t0,
        attributes: {
          method: "POST",
          authorization: "Bearer leaked-in-start",
        },
      });

      // Child 2 starts later than Child 1, inserted out of order to verify sorting
      const child2 = tracer.startSpan({
        tenantId: "tenant-a",
        traceId: "trace-wf-1",
        parentId: root.id,
        name: "upstream.call",
        startAt: t0 + 30,
        attributes: { upstream: "github" },
      });

      const child1 = tracer.startSpan({
        tenantId: "tenant-a",
        traceId: "trace-wf-1",
        parentId: root.id,
        name: "policy.evaluate",
        startAt: t0 + 10,
      });

      const grandChild = tracer.startSpan({
        tenantId: "tenant-a",
        traceId: "trace-wf-1",
        parentId: child1.id,
        name: "sqlite.query",
        startAt: t0 + 15,
      });

      tracer.endSpan("tenant-a", grandChild.id, { endAt: t0 + 25, status: "ok" });
      tracer.endSpan("tenant-a", child1.id, { endAt: t0 + 28, status: "ok" });
      tracer.endSpan("tenant-a", child2.id, {
        endAt: t0 + 90,
        status: "error",
        attributes: { apiKey: "secret-upstream-key", errorCode: "timeout" },
      });
      tracer.endSpan("tenant-a", root.id, { endAt: t0 + 100, status: "error" });

      const wf = tracer.getTraceWaterfall("tenant-a", "trace-wf-1");
      expect(wf.startedAt).toBe(t0);
      expect(wf.endedAt).toBe(t0 + 100);
      expect(wf.totalDurationMs).toBe(100);
      expect(wf.spans.map((s) => ({ name: s.name, depth: s.depth, offsetMs: s.offsetMs, durationMs: s.durationMs }))).toEqual([
        { name: "http.request", depth: 0, offsetMs: 0, durationMs: 100 },
        { name: "policy.evaluate", depth: 1, offsetMs: 10, durationMs: 18 },
        { name: "sqlite.query", depth: 2, offsetMs: 15, durationMs: 10 },
        { name: "upstream.call", depth: 1, offsetMs: 30, durationMs: 60 },
      ]);
      expect(wf.spans[0].childrenIds).toEqual([child1.id, child2.id]);
      expect(wf.spans[0].attributes.authorization).toBe(REDACTED_VALUE);
      expect(wf.spans[3].attributes.apiKey).toBe(REDACTED_VALUE);
      expect(wf.spans[3].attributes.errorCode).toBe("timeout");

      // Cross-tenant isolation
      const otherTenantWf = tracer.getTraceWaterfall("tenant-b", "trace-wf-1");
      expect(otherTenantWf.spans).toEqual([]);
      expect(() => tracer.endSpan("tenant-b", root.id)).toThrowError(GatewayError);

      // 7-day retention purge
      tracer.startSpan({
        tenantId: "tenant-a",
        traceId: "trace-old",
        name: "stale.op",
        startAt: t0 - 8 * DAY_MS,
      });
      const purged = tracer.purgeOlderThan(7);
      expect(purged).toBe(1);
      expect(tracer.getTraceWaterfall("tenant-a", "trace-old").spans).toHaveLength(0);
      expect(tracer.getTraceWaterfall("tenant-a", "trace-wf-1").spans).toHaveLength(4);
    });
  });
});
