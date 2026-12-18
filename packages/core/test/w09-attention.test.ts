import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GatewayError, type Db } from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import { REDACTED_VALUE, createAttentionInbox } from "../src/observability/index.js";

describe("W09 Observability — Attention Inbox & Optimistic Concurrency", () => {
  let db: Db;
  let nowMs: number;
  let seq: number;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "free");
    nowMs = 1_766_000_000_000;
    seq = 0;
  });

  afterEach(() => {
    db.close();
  });

  function makeInbox() {
    return createAttentionInbox({
      db,
      clock: { now: () => nowMs },
      id: () => {
        seq += 1;
        return `attn-${String(seq).padStart(4, "0")}`;
      },
    });
  }

  it("raises items with redacted detail and transitions open -> acknowledged -> resolved with revision bumping", () => {
    const inbox = makeInbox();

    const raised = inbox.raise({
      tenantId: "tenant-a",
      category: "quarantine",
      severity: "critical",
      title: "Tool schema drift detected",
      detail: {
        tool: "github.create_issue",
        upstreamToken: "ghp_secret_value",
        note: "Header Bearer tok_12345",
      },
    });

    expect(raised.status).toBe("open");
    expect(raised.revision).toBe(1);
    expect(raised.detail).toEqual({
      tool: "github.create_issue",
      upstreamToken: REDACTED_VALUE,
      note: `Header ${REDACTED_VALUE}`,
    });

    nowMs += 5_000;
    const acked = inbox.acknowledge("tenant-a", raised.id, 1);
    expect(acked.status).toBe("acknowledged");
    expect(acked.revision).toBe(2);
    expect(acked.updatedAt).toBe(nowMs);

    nowMs += 5_000;
    const resolved = inbox.resolve("tenant-a", raised.id, 2);
    expect(resolved.status).toBe("resolved");
    expect(resolved.revision).toBe(3);
  });

  it("rejects stale revision with 409 CONFLICT and blocks transitions on resolved items", () => {
    const inbox = makeInbox();
    const item = inbox.raise({
      tenantId: "tenant-a",
      category: "webhook",
      severity: "warning",
      title: "Webhook endpoint failing",
    });

    inbox.acknowledge("tenant-a", item.id, 1);

    // Stale revision 1 on acknowledge -> 409 CONFLICT
    let caughtAck: unknown;
    try {
      inbox.acknowledge("tenant-a", item.id, 1);
    } catch (err) {
      caughtAck = err;
    }
    expect(caughtAck).toBeInstanceOf(GatewayError);
    expect((caughtAck as GatewayError).httpStatus).toBe(409);
    expect((caughtAck as GatewayError).code).toBe("conflict");
    expect((caughtAck as GatewayError).details).toMatchObject({
      expectedRevision: 1,
      currentRevision: 2,
    });

    // Stale revision 1 on resolve -> 409 CONFLICT
    let caughtResolve: unknown;
    try {
      inbox.resolve("tenant-a", item.id, 1);
    } catch (err) {
      caughtResolve = err;
    }
    expect(caughtResolve).toBeInstanceOf(GatewayError);
    expect((caughtResolve as GatewayError).httpStatus).toBe(409);

    // Valid resolve at revision 2 succeeds, then subsequent ack at revision 3 throws 409
    inbox.resolve("tenant-a", item.id, 2);
    expect(() => inbox.acknowledge("tenant-a", item.id, 3)).toThrowError(GatewayError);
  });

  it("enforces strict tenant isolation (404 on cross-tenant access) and supports filtering & pagination", () => {
    const inbox = makeInbox();
    const itemA1 = inbox.raise({
      tenantId: "tenant-a",
      category: "quarantine",
      severity: "critical",
      title: "A1",
    });
    nowMs += 1000;
    const itemA2 = inbox.raise({
      tenantId: "tenant-a",
      category: "quota",
      severity: "info",
      title: "A2",
    });
    nowMs += 1000;
    inbox.raise({
      tenantId: "tenant-b",
      category: "quarantine",
      severity: "critical",
      title: "B1",
    });

    // Cross-tenant lookup/mutation returns undefined / 404 NOT_FOUND (never 409)
    expect(inbox.get("tenant-b", itemA1.id)).toBeUndefined();
    let crossTenantErr: unknown;
    try {
      inbox.acknowledge("tenant-b", itemA1.id, 1);
    } catch (err) {
      crossTenantErr = err;
    }
    expect(crossTenantErr).toBeInstanceOf(GatewayError);
    expect((crossTenantErr as GatewayError).httpStatus).toBe(404);

    // Cursor pagination for tenant-a
    const page1 = inbox.list({ tenantId: "tenant-a", limit: 1 });
    expect(page1.items.map((i) => i.id)).toEqual([itemA2.id]);
    expect(page1.nextCursor).toBeDefined();

    const page2 = inbox.list({ tenantId: "tenant-a", limit: 1, cursor: page1.nextCursor });
    expect(page2.items.map((i) => i.id)).toEqual([itemA1.id]);
    expect(page2.nextCursor).toBeUndefined();

    // Counts reflect only tenant-a
    expect(inbox.counts("tenant-a")).toEqual({
      open: 2,
      acknowledged: 0,
      resolved: 0,
      criticalOpen: 1,
    });
  });
});
