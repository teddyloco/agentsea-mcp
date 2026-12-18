import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { GatewayError, SCOPES, type Db } from "../src/contracts.js";
import {
  computeApprovalRequestHash,
  createApprovalStore,
  DEFAULT_APPROVAL_TTL_MS,
} from "../src/governance/index.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";

function createTestClock(initialMs: number = Date.UTC(2026, 11, 18, 12, 0, 0)) {
  let current = initialMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

describe("W06 — Single-Use Approvals (approval.ts)", () => {
  const openDbs: Db[] = [];

  function setupDb(): Db {
    const db = createSqliteDb(":memory:");
    openDbs.push(db);
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "pro");
    return db;
  }

  afterEach(() => {
    while (openDbs.length > 0) {
      openDbs.pop()?.close();
    }
  });

  it("computes canonical SHA-256 request hashes insensitive to key ordering yet bound to every field", () => {
    const base = {
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-deploy",
      toolDigest: "a".repeat(64),
      arguments: { b: 2, a: { z: true, y: [1, 2] } },
    };

    const reordered = {
      ...base,
      arguments: { a: { y: [1, 2], z: true }, b: 2 },
    };

    const hashBase = computeApprovalRequestHash(base);
    expect(hashBase).toMatch(/^[0-9a-f]{64}$/);
    expect(computeApprovalRequestHash(reordered)).toBe(hashBase);

    // Changing any bound field MUST change the hash
    expect(
      computeApprovalRequestHash({ ...base, toolDigest: "b".repeat(64) })
    ).not.toBe(hashBase);
    expect(
      computeApprovalRequestHash({
        ...base,
        arguments: { b: 3, a: { z: true, y: [1, 2] } },
      })
    ).not.toBe(hashBase);
    expect(
      computeApprovalRequestHash({ ...base, subject: "agent-2" })
    ).not.toBe(hashBase);
    expect(
      computeApprovalRequestHash({ ...base, tenantId: "tenant-b" })
    ).not.toBe(hashBase);
    expect(
      computeApprovalRequestHash({ ...base, toolId: "tool-other" })
    ).not.toBe(hashBase);
  });

  it("enforces atomic single-use consumption — second identical call MUST fail", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock });

    const pending = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-drop",
      toolDigest: "digest-v1",
      arguments: { table: "temp_logs", dryRun: false },
    });

    expect(pending.status).toBe("pending");
    expect(pending.expiresAt).toBe(clock.now() + DEFAULT_APPROVAL_TTL_MS);
    expect(pending.decidedBy).toBeNull();
    expect(pending.consumedAt).toBeNull();

    // Distinct human approver with mcp:manage approves
    const approved = store.decideApproval(
      "tenant-a",
      pending.id,
      "human-admin",
      "approved",
      [SCOPES.MCP_MANAGE]
    );
    expect(approved.status).toBe("approved");
    expect(approved.decidedBy).toBe("human-admin");

    clock.advance(2_000);

    // First consumption succeeds (key-reordered arguments still match canonical hash)
    const consumed = store.consumeApproval({
      tenantId: "tenant-a",
      approvalId: pending.id,
      subject: "agent-1",
      toolId: "tool-drop",
      toolDigest: "digest-v1",
      arguments: { dryRun: false, table: "temp_logs" },
    });
    expect(consumed.status).toBe("consumed");
    expect(consumed.consumedAt).toBe(clock.now());

    // Second identical replay call MUST fail with 409 CONFLICT
    try {
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: pending.id,
        subject: "agent-1",
        toolId: "tool-drop",
        toolDigest: "digest-v1",
        arguments: { table: "temp_logs", dryRun: false },
      });
      expect.unreachable("replay consumption must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe("conflict");
      expect((err as GatewayError).httpStatus).toBe(409);
    }
  });

  it("rejects mismatched toolDigest or mutated arguments without consuming the approval", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock });

    const pending = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-transfer",
      toolDigest: "digest-v1",
      arguments: { amount: 100, recipient: "alice" },
    });

    store.decideApproval(
      "tenant-a",
      pending.id,
      "human-approver",
      "approved",
      [SCOPES.MCP_MANAGE]
    );

    // Mutated arguments MUST fail
    expect(() =>
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: pending.id,
        subject: "agent-1",
        toolId: "tool-transfer",
        toolDigest: "digest-v1",
        arguments: { amount: 999999, recipient: "attacker" },
      })
    ).toThrowError(GatewayError);

    // Rug-pull mutated toolDigest MUST fail
    expect(() =>
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: pending.id,
        subject: "agent-1",
        toolId: "tool-transfer",
        toolDigest: "digest-v2-tampered",
        arguments: { amount: 100, recipient: "alice" },
      })
    ).toThrowError(GatewayError);

    // Different subject MUST fail
    expect(() =>
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: pending.id,
        subject: "agent-other",
        toolId: "tool-transfer",
        toolDigest: "digest-v1",
        arguments: { amount: 100, recipient: "alice" },
      })
    ).toThrowError(GatewayError);

    // Original approval must remain unconsumed after rejected attempts and still work for exact original binding
    const validConsume = store.consumeApproval({
      tenantId: "tenant-a",
      approvalId: pending.id,
      subject: "agent-1",
      toolId: "tool-transfer",
      toolDigest: "digest-v1",
      arguments: { amount: 100, recipient: "alice" },
    });
    expect(validConsume.status).toBe("consumed");
  });

  it("rejects expired approvals at both decision time and consumption time", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock, defaultTtlMs: 60_000 });

    // Case 1: Expires before decision
    const p1 = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-a",
      toolDigest: "d1",
      arguments: { x: 1 },
    });
    clock.advance(60_000); // exact expiry boundary (expires_at <= now)
    expect(() =>
      store.decideApproval("tenant-a", p1.id, "admin-1", "approved", [
        SCOPES.MCP_MANAGE,
      ])
    ).toThrowError(GatewayError);

    // Case 2: Approved in time, then expires before consumption
    const p2 = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-a",
      toolDigest: "d1",
      arguments: { x: 2 },
      ttlMs: 30_000,
    });
    store.decideApproval("tenant-a", p2.id, "admin-1", "approved", [
      SCOPES.MCP_MANAGE,
    ]);
    clock.advance(30_001);

    try {
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: p2.id,
        subject: "agent-1",
        toolId: "tool-a",
        toolDigest: "d1",
        arguments: { x: 2 },
      });
      expect.unreachable("expired approval must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe("approval_required");
      expect((err as GatewayError).httpStatus).toBe(409);
    }
  });

  it("enforces cross-tenant isolation on read, decision, and consumption", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock });

    const pA = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-secret",
      toolDigest: "d1",
      arguments: { k: "v" },
    });

    expect(store.getApproval("tenant-b", pA.id)).toBeNull();
    expect(store.listApprovals("tenant-b")).toHaveLength(0);

    // Tenant B cannot decide Tenant A's approval -> 404 NOT_FOUND
    try {
      store.decideApproval("tenant-b", pA.id, "admin-b", "approved", [
        SCOPES.MCP_MANAGE,
      ]);
      expect.unreachable("cross-tenant decide must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    // Tenant A approves properly
    store.decideApproval("tenant-a", pA.id, "admin-a", "approved", [
      SCOPES.MCP_MANAGE,
    ]);

    // Tenant B cannot consume Tenant A's approved token
    try {
      store.consumeApproval({
        tenantId: "tenant-b",
        approvalId: pA.id,
        subject: "agent-1",
        toolId: "tool-secret",
        toolDigest: "d1",
        arguments: { k: "v" },
      });
      expect.unreachable("cross-tenant consume must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).code).toBe("approval_required");
      expect((err as GatewayError).httpStatus).toBe(409);
    }

    // Tenant A's approval is still untouched and consumable by Tenant A
    expect(store.getApproval("tenant-a", pA.id)?.status).toBe("approved");
  });

  it("blocks self-approval and dual mcp:manage + mcp:invoke tokens with 403 E-mcp-gateway-002", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock });

    const pending = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "user-alice",
      toolId: "tool-write",
      toolDigest: "d1",
      arguments: { op: "delete" },
    });

    // Self-approval blocked by default
    try {
      store.decideApproval("tenant-a", pending.id, "user-alice", "approved", [
        SCOPES.MCP_MANAGE,
      ]);
      expect.unreachable("self-approval must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("separation_of_duties");
      expect(ge.httpStatus).toBe(403);
      expect(ge.specId).toBe("E-mcp-gateway-002");
    }

    // Dual-scope token (mcp:manage + mcp:invoke) blocked even for distinct approver
    try {
      store.decideApproval("tenant-a", pending.id, "user-bob", "approved", [
        SCOPES.MCP_MANAGE,
        SCOPES.MCP_INVOKE,
      ]);
      expect.unreachable("dual-scope approval must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("separation_of_duties");
      expect(ge.httpStatus).toBe(403);
      expect(ge.specId).toBe("E-mcp-gateway-002");
    }

    // Missing mcp:manage scope blocked with 403 E-mcp-gateway-003
    try {
      store.decideApproval("tenant-a", pending.id, "user-bob", "approved", [
        SCOPES.SKILLS_READ,
      ]);
      expect.unreachable("missing mcp:manage scope must fail");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("insufficient_scope");
      expect(ge.httpStatus).toBe(403);
      expect(ge.specId).toBe("E-mcp-gateway-003");
    }
  });

  it("allows self-approval ONLY when explicitly waived in Mode A personal mode (still blocking dual-scope tokens)", () => {
    const db = setupDb();
    const clock = createTestClock();
    const personalStore = createApprovalStore({
      db,
      clock,
      allowSelfApproveInPersonalMode: true,
    });

    const pending = personalStore.createPendingApproval({
      tenantId: "personal",
      subject: "owner",
      toolId: "tool-local",
      toolDigest: "d1",
      arguments: { path: "/tmp/a" },
    });

    // Dual-scope token STILL blocked even in Mode A personal mode!
    expect(() =>
      personalStore.decideApproval("personal", pending.id, "owner", "approved", [
        SCOPES.MCP_MANAGE,
        SCOPES.MCP_INVOKE,
      ])
    ).toThrowError(GatewayError);

    // Owner with manage-only token succeeds under explicit personal waiver
    const approved = personalStore.decideApproval(
      "personal",
      pending.id,
      "owner",
      "approved",
      [SCOPES.MCP_MANAGE]
    );
    expect(approved.status).toBe("approved");
    expect(approved.decidedBy).toBe("owner");
  });

  it("blocks consuming pending or denied approvals and prevents double decision", () => {
    const db = setupDb();
    const clock = createTestClock();
    const store = createApprovalStore({ db, clock });

    const p1 = store.createPendingApproval({
      tenantId: "tenant-a",
      subject: "agent-1",
      toolId: "tool-x",
      toolDigest: "d1",
      arguments: {},
    });

    // Pending cannot be consumed
    expect(() =>
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: p1.id,
        subject: "agent-1",
        toolId: "tool-x",
        toolDigest: "d1",
        arguments: {},
      })
    ).toThrowError(GatewayError);

    // Deny it
    const denied = store.decideApproval("tenant-a", p1.id, "admin-1", "denied", [
      SCOPES.MCP_MANAGE,
    ]);
    expect(denied.status).toBe("denied");

    // Denied cannot be re-decided to approved
    expect(() =>
      store.decideApproval("tenant-a", p1.id, "admin-2", "approved", [
        SCOPES.MCP_MANAGE,
      ])
    ).toThrowError(GatewayError);

    // Denied cannot be consumed
    expect(() =>
      store.consumeApproval({
        tenantId: "tenant-a",
        approvalId: p1.id,
        subject: "agent-1",
        toolId: "tool-x",
        toolDigest: "d1",
        arguments: {},
      })
    ).toThrowError(GatewayError);
  });

  it("guarantees single-use consumption across independent WAL SQLite connections under concurrent attempts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agentsea-w06-approval-"));
    const dbPath = join(dir, "gateway.db");
    const db1 = createSqliteDb(dbPath);
    const db2 = createSqliteDb(dbPath);
    openDbs.push(db1, db2);

    try {
      const clock = createTestClock();
      ensureTenant(db1, "tenant-a", "pro");
      const store1 = createApprovalStore({ db: db1, clock });
      const store2 = createApprovalStore({ db: db2, clock });

      const pending = store1.createPendingApproval({
        tenantId: "tenant-a",
        subject: "agent-race",
        toolId: "tool-deploy",
        toolDigest: "digest-race",
        arguments: { env: "prod" },
      });
      store1.decideApproval("tenant-a", pending.id, "admin-race", "approved", [
        SCOPES.MCP_MANAGE,
      ]);

      const attempt = (s: typeof store1) =>
        Promise.resolve().then(() =>
          s.consumeApproval({
            tenantId: "tenant-a",
            approvalId: pending.id,
            subject: "agent-race",
            toolId: "tool-deploy",
            toolDigest: "digest-race",
            arguments: { env: "prod" },
          })
        );

      const outcomes = await Promise.allSettled([
        attempt(store1),
        attempt(store2),
        attempt(store1),
      ]);

      const fulfilled = outcomes.filter((o) => o.status === "fulfilled");
      const rejected = outcomes.filter((o) => o.status === "rejected");
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(2);
    } finally {
      db1.close();
      db2.close();
      openDbs.length = 0;
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
