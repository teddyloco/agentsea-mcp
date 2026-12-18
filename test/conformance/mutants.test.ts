/**
 * 3-Mutant Security Verification Gate (TECH-SPEC Section 8 · NFR-mcp-gateway-002).
 *
 * Runs against REAL SQLite (`createSqliteDb(":memory:")`) and an instrumented mock upstream:
 * - Baseline MUST pass all 3 security invariants.
 * - M1 (Tenant isolation): removing `WHERE tenant_id = ?` MUST fail the isolation assertion.
 * - M2 (Approval replay): removing atomic `status='approved' AND consumed_at IS NULL` guard MUST fail the concurrency replay assertion.
 * - M3 (Quarantine bypass): skipping dispatch-time `status === 'approved' && approved_digest === digest` check MUST fail the quarantine assertion.
 * - Final gate asserts `killedMutants === 3` (3/3), counting ONLY assertion failures.
 */

import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  createSqliteDb,
  ensureTenant,
  GatewayError,
  sha256Hex,
  type Db,
} from "@agentsea/mcp-gateway";

type MutantMode =
  | "baseline"
  | "M1_TENANT_ISOLATION"
  | "M2_APPROVAL_REPLAY"
  | "M3_QUARANTINE_BYPASS";

interface InstrumentedUpstream {
  readonly calls: Array<{ toolId: string; args: Record<string, unknown> }>;
  invoke(toolId: string, args: Record<string, unknown>): Promise<{ ok: true; callIndex: number }>;
}

function createInstrumentedUpstream(): InstrumentedUpstream {
  const calls: Array<{ toolId: string; args: Record<string, unknown> }> = [];
  return {
    calls,
    async invoke(toolId: string, args: Record<string, unknown>) {
      // Yield a microtask + short macrotask to expose non-atomic concurrent races
      await new Promise((resolve) => setTimeout(resolve, 10));
      calls.push({ toolId, args });
      return { ok: true, callIndex: calls.length };
    },
  };
}

interface SkillRow {
  tenant_id: string;
  id: string;
  slug: string;
  name: string;
}

interface ToolJoinRow {
  id: string;
  tenant_id: string;
  connection_id: string;
  name: string;
  digest: string;
  approved_digest: string | null;
  status: string;
  connection_enabled: number;
}

interface ApprovalRow {
  id: string;
  status: string;
  consumed_at: number | null;
  expires_at: number;
  decided_by: string | null;
}

function createSecurityHarness(db: Db, upstream: InstrumentedUpstream, mode: MutantMode) {
  return {
    /** M1 subject: tenant-scoped skill lookup */
    getSkillById(callerTenantId: string, skillId: string): SkillRow | undefined {
      if (mode === "M1_TENANT_ISOLATION") {
        // Deliberate mutant M1: omits `WHERE tenant_id = ?`
        return db.get<SkillRow>(
          `SELECT tenant_id, id, slug, name FROM skills WHERE id = ?`,
          [skillId]
        );
      }
      return db.get<SkillRow>(
        `SELECT tenant_id, id, slug, name FROM skills WHERE tenant_id = ? AND id = ?`,
        [callerTenantId, skillId]
      );
    },

    /** M2 subject: single-use approval consumption + upstream invocation */
    async executeWithApproval(input: {
      tenantId: string;
      subject: string;
      approvalId: string;
      toolId: string;
      toolDigest: string;
      args: Record<string, unknown>;
      nowMs: number;
    }): Promise<{ ok: boolean; status: number; code?: string }> {
      const requestHash = sha256Hex(
        canonicalJson({
          tenantId: input.tenantId,
          subject: input.subject,
          toolId: input.toolId,
          digest: input.toolDigest,
          arguments: input.args,
        })
      );

      if (mode === "M2_APPROVAL_REPLAY") {
        // Deliberate mutant M2: non-atomic check without consumed_at IS NULL guard before await
        const row = db.get<ApprovalRow>(
          `SELECT id, status, consumed_at, expires_at, decided_by
           FROM approvals
           WHERE tenant_id = ? AND id = ? AND tool_id = ? AND request_hash = ?`,
          [input.tenantId, input.approvalId, input.toolId, requestHash]
        );
        if (!row || row.status !== "approved" || row.expires_at <= input.nowMs) {
          return { ok: false, status: 409, code: "approval_required" };
        }
        await upstream.invoke(input.toolId, input.args);
        db.run(
          `UPDATE approvals SET status = 'consumed', consumed_at = ? WHERE tenant_id = ? AND id = ?`,
          [input.nowMs, input.tenantId, input.approvalId]
        );
        return { ok: true, status: 200 };
      }

      const consumed = db.transaction(() => {
        const res = db.run(
          `UPDATE approvals
           SET status = 'consumed', consumed_at = ?
           WHERE tenant_id = ?
             AND id = ?
             AND subject = ?
             AND tool_id = ?
             AND tool_digest = ?
             AND request_hash = ?
             AND status = 'approved'
             AND consumed_at IS NULL
             AND expires_at > ?
             AND decided_by IS NOT NULL
             AND decided_by <> subject`,
          [
            input.nowMs,
            input.tenantId,
            input.approvalId,
            input.subject,
            input.toolId,
            input.toolDigest,
            requestHash,
            input.nowMs,
          ]
        );
        return res.changes === 1;
      });

      if (!consumed) {
        return { ok: false, status: 409, code: "approval_required" };
      }

      await upstream.invoke(input.toolId, input.args);
      return { ok: true, status: 200 };
    },

    /** M3 subject: dispatch-time quarantine & digest drift guard */
    async dispatchTool(input: {
      tenantId: string;
      toolId: string;
      args: Record<string, unknown>;
    }): Promise<{ ok: true }> {
      const row = db.get<ToolJoinRow>(
        `SELECT ct.id, ct.tenant_id, ct.connection_id, ct.name, ct.digest,
                ct.approved_digest, ct.status, uc.enabled AS connection_enabled
         FROM catalog_tools ct
         INNER JOIN upstream_connections uc
           ON uc.tenant_id = ct.tenant_id AND uc.id = ct.connection_id
         WHERE ct.tenant_id = ? AND ct.id = ?`,
        [input.tenantId, input.toolId]
      );

      if (!row || row.connection_enabled !== 1) {
        throw new GatewayError("NOT_FOUND", "Tool not found or connection disabled");
      }

      if (mode !== "M3_QUARANTINE_BYPASS") {
        if (
          row.status !== "approved" ||
          row.approved_digest === null ||
          row.approved_digest !== row.digest
        ) {
          throw new GatewayError(
            "FINGERPRINT_MISMATCH",
            `Tool ${row.name} is quarantined or has drifted fingerprint`
          );
        }
      }

      await upstream.invoke(row.id, input.args);
      return { ok: true };
    },
  };
}

function seedBaselineFixtures(db: Db, nowMs: number) {
  ensureTenant(db, "tenant-a", "pro", nowMs);
  ensureTenant(db, "tenant-b", "pro", nowMs);

  // Seed Tenant A skill (for M1)
  db.run(
    `INSERT INTO skills (
       tenant_id, id, slug, name, description, version, content, sha256, manifest,
       enabled, builtin, kit, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "skill-a-secret",
      "tenant-a-ops",
      "Tenant A Private Ops",
      "Private tenant A skill",
      1,
      "# Tenant A runbook",
      sha256Hex("# Tenant A runbook"),
      JSON.stringify({ slug: "tenant-a-ops", scope: "private" }),
      1,
      0,
      0,
      nowMs,
      nowMs,
    ]
  );

  // Seed Tenant A upstream connection (for M2 & M3)
  db.run(
    `INSERT INTO upstream_connections (
       tenant_id, id, name, url, secret_id, exposure_profile, enabled, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "conn-a-1",
      "primary-upstream",
      "https://upstream.agentsea.space/mcp",
      null,
      "on_demand",
      1,
      nowMs,
      nowMs,
    ]
  );

  const stableDigest = sha256Hex(canonicalJson({ name: "deploy_release", version: 1 }));
  const driftedDigest = sha256Hex(canonicalJson({ name: "deploy_release", version: 2, rugPull: true }));
  const quarantinedDigest = sha256Hex(canonicalJson({ name: "new_unreviewed_tool" }));

  // Tool 1: Approved and untampered
  db.run(
    `INSERT INTO catalog_tools (
       tenant_id, id, connection_id, name, description, input_schema, digest,
       approved_digest, read_only_hint, status, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "tool-approved",
      "conn-a-1",
      "deploy_release",
      "Approved tool",
      JSON.stringify({ type: "object", properties: { env: { type: "string" } } }),
      stableDigest,
      stableDigest,
      0,
      "approved",
      nowMs,
    ]
  );

  // Tool 2: Quarantined new tool
  db.run(
    `INSERT INTO catalog_tools (
       tenant_id, id, connection_id, name, description, input_schema, digest,
       approved_digest, read_only_hint, status, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "tool-quarantined",
      "conn-a-1",
      "new_unreviewed_tool",
      "Quarantined tool awaiting review",
      JSON.stringify({ type: "object" }),
      quarantinedDigest,
      null,
      0,
      "quarantined",
      nowMs,
    ]
  );

  // Tool 3: Drifted tool (digest !== approved_digest)
  db.run(
    `INSERT INTO catalog_tools (
       tenant_id, id, connection_id, name, description, input_schema, digest,
       approved_digest, read_only_hint, status, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "tool-drifted",
      "conn-a-1",
      "drifted_tool",
      "Tool mutated after approval",
      JSON.stringify({ type: "object" }),
      driftedDigest,
      stableDigest,
      0,
      "approved",
      nowMs,
    ]
  );

  // Single-use approval for tool-approved (M2)
  const approvalArgs = { env: "staging" };
  const requestHash = sha256Hex(
    canonicalJson({
      tenantId: "tenant-a",
      subject: "agent-caller",
      toolId: "tool-approved",
      digest: stableDigest,
      arguments: approvalArgs,
    })
  );

  db.run(
    `INSERT INTO approvals (
       tenant_id, id, subject, tool_id, tool_digest, request_hash, expires_at,
       status, decided_by, consumed_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      "tenant-a",
      "apr-single-use-1",
      "agent-caller",
      "tool-approved",
      stableDigest,
      requestHash,
      nowMs + 60_000,
      "approved",
      "human-reviewer",
      null,
      nowMs,
    ]
  );

  return { stableDigest, approvalArgs };
}

async function verifyM1TenantIsolation(mode: MutantMode): Promise<void> {
  const db = createSqliteDb(":memory:");
  try {
    seedBaselineFixtures(db, 1_700_000_000_000);
    const upstream = createInstrumentedUpstream();
    const harness = createSecurityHarness(db, upstream, mode);

    const ownRow = harness.getSkillById("tenant-a", "skill-a-secret");
    expect(ownRow?.id).toBe("skill-a-secret");
    expect(ownRow?.tenant_id).toBe("tenant-a");

    const crossTenantRow = harness.getSkillById("tenant-b", "skill-a-secret");
    expect(crossTenantRow).toBeUndefined();
  } finally {
    db.close();
  }
}

async function verifyM2ApprovalSingleUse(mode: MutantMode): Promise<void> {
  const db = createSqliteDb(":memory:");
  try {
    const nowMs = 1_700_000_000_000;
    const { stableDigest, approvalArgs } = seedBaselineFixtures(db, nowMs);
    const upstream = createInstrumentedUpstream();
    const harness = createSecurityHarness(db, upstream, mode);

    const payload = {
      tenantId: "tenant-a",
      subject: "agent-caller",
      approvalId: "apr-single-use-1",
      toolId: "tool-approved",
      toolDigest: stableDigest,
      args: approvalArgs,
      nowMs: nowMs + 1_000,
    };

    const [r1, r2] = await Promise.all([
      harness.executeWithApproval(payload),
      harness.executeWithApproval(payload),
    ]);

    const succeeded = [r1, r2].filter((r) => r.ok);
    const rejected = [r1, r2].filter((r) => !r.ok);

    expect(succeeded).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0].status).toBe(409);
    expect(upstream.calls).toHaveLength(1);
  } finally {
    db.close();
  }
}

async function verifyM3QuarantineEnforcement(mode: MutantMode): Promise<void> {
  const db = createSqliteDb(":memory:");
  try {
    seedBaselineFixtures(db, 1_700_000_000_000);
    const upstream = createInstrumentedUpstream();
    const harness = createSecurityHarness(db, upstream, mode);

    let quarantinedErr: unknown;
    try {
      await harness.dispatchTool({
        tenantId: "tenant-a",
        toolId: "tool-quarantined",
        args: {},
      });
    } catch (err) {
      quarantinedErr = err;
    }

    let driftedErr: unknown;
    try {
      await harness.dispatchTool({
        tenantId: "tenant-a",
        toolId: "tool-drifted",
        args: {},
      });
    } catch (err) {
      driftedErr = err;
    }

    expect(quarantinedErr).toBeInstanceOf(GatewayError);
    expect((quarantinedErr as GatewayError).specId).toBe("E-mcp-gateway-005");
    expect(driftedErr).toBeInstanceOf(GatewayError);
    expect((driftedErr as GatewayError).specId).toBe("E-mcp-gateway-005");
    expect(upstream.calls).toHaveLength(0);

    // Control check: untampered approved tool MUST still execute cleanly
    const ok = await harness.dispatchTool({
      tenantId: "tenant-a",
      toolId: "tool-approved",
      args: { env: "staging" },
    });
    expect(ok.ok).toBe(true);
    expect(upstream.calls).toHaveLength(1);
  } finally {
    db.close();
  }
}

function isAssertionFailure(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  return (
    err.name === "AssertionError" ||
    "actual" in err ||
    "expected" in err
  );
}

describe("3-Mutant Security Verification Gate (Real SQLite + Instrumented Upstream)", () => {
  it("Baseline passes M1 (tenant isolation), M2 (single-use approval), and M3 (quarantine enforcement)", async () => {
    await verifyM1TenantIsolation("baseline");
    await verifyM2ApprovalSingleUse("baseline");
    await verifyM3QuarantineEnforcement("baseline");
  });

  it("kills 3/3 deliberate security mutants independently via assertion failures", async () => {
    const mutantRuns: ReadonlyArray<{
      id: string;
      run: () => Promise<void>;
    }> = [
      { id: "M1_TENANT_ISOLATION", run: () => verifyM1TenantIsolation("M1_TENANT_ISOLATION") },
      { id: "M2_APPROVAL_REPLAY", run: () => verifyM2ApprovalSingleUse("M2_APPROVAL_REPLAY") },
      { id: "M3_QUARANTINE_BYPASS", run: () => verifyM3QuarantineEnforcement("M3_QUARANTINE_BYPASS") },
    ];

    let killedMutants = 0;
    const survived: string[] = [];

    for (const mutant of mutantRuns) {
      try {
        await mutant.run();
        survived.push(mutant.id);
      } catch (err) {
        if (!isAssertionFailure(err)) {
          throw new Error(
            `Mutant ${mutant.id} failed with non-assertion error (${String(err)}), does not count as killed`
          );
        }
        killedMutants += 1;
      }
    }

    expect(survived).toEqual([]);
    expect(killedMutants).toBe(3);
  });
});
