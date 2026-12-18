import { afterEach, describe, expect, it } from "vitest";
import { GatewayError, type Db } from "../src/contracts.js";
import { createPolicyEngine, matchGlob } from "../src/governance/index.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";

function createTestClock(initialMs: number = Date.UTC(2026, 11, 18, 10, 0, 0)) {
  let current = initialMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

describe("W06 — Policy Engine (policy.ts)", () => {
  const openDbs: Db[] = [];

  function setupDb(): Db {
    const db = createSqliteDb(":memory:");
    openDbs.push(db);
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "free");
    return db;
  }

  afterEach(() => {
    while (openDbs.length > 0) {
      openDbs.pop()?.close();
    }
  });

  it("matches exact strings and linear-time globs safely", () => {
    expect(matchGlob("*", "anything")).toBe(true);
    expect(matchGlob("github:*", "github:create_issue")).toBe(true);
    expect(matchGlob("github:*", "slack:post")).toBe(false);
    expect(matchGlob("*_delete_*", "db_delete_row")).toBe(true);
    expect(matchGlob("read_file", "read_file")).toBe(true);
    expect(matchGlob("read_file", "read_files")).toBe(false);
    // Pathological wildcard input must finish immediately without ReDoS backtracking.
    const longValue = "a".repeat(200) + "b";
    expect(matchGlob("*a*a*a*a*a*a*a*c", longValue)).toBe(false);
  });

  it("performs tenant-scoped CRUD for policy_rules and isolates tenants", () => {
    const db = setupDb();
    const clock = createTestClock();
    const engine = createPolicyEngine({ db, clock });

    const r1 = engine.addRule("tenant-a", {
      priority: 20,
      match: { toolName: "github:*" },
      effect: "allow",
    });
    const r2 = engine.addRule("tenant-a", {
      priority: 10,
      match: { toolName: "github:delete_*" },
      effect: "deny",
    });
    const rOther = engine.addRule("tenant-b", {
      priority: 1,
      match: { toolName: "*" },
      effect: "allow",
    });

    const listA = engine.listRules("tenant-a");
    expect(listA.map((r) => r.id)).toEqual([r2.id, r1.id]);
    expect(listA[0].priority).toBe(10);
    expect(listA[1].priority).toBe(20);

    // Cross-tenant read returns null
    expect(engine.getRule("tenant-b", r1.id)).toBeNull();
    expect(engine.getRule("tenant-a", rOther.id)).toBeNull();

    // Cross-tenant update & delete fail with 404 NOT_FOUND and leave tenant-a intact
    expect(() =>
      engine.updateRule("tenant-b", r1.id, { effect: "deny" })
    ).toThrowError(GatewayError);
    try {
      engine.deleteRule("tenant-b", r1.id);
      expect.unreachable("expected NOT_FOUND");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    clock.advance(5_000);
    const updated = engine.updateRule("tenant-a", r1.id, {
      priority: 5,
      enabled: false,
      match: { toolName: "github:list_*" },
    });
    expect(updated.priority).toBe(5);
    expect(updated.enabled).toBe(false);
    expect(updated.updatedAt).toBe(r1.createdAt + 5_000);
    expect(updated.match).toEqual({ toolName: "github:list_*" });

    expect(engine.listRules("tenant-a", { enabledOnly: true })).toHaveLength(1);

    engine.deleteRule("tenant-a", r1.id);
    expect(engine.getRule("tenant-a", r1.id)).toBeNull();
    expect(engine.listRules("tenant-b")).toHaveLength(1);
  });

  it("enforces precedence invariant: deny > approval > allow regardless of priority order", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    // Lower priority numbers are higher priority in ordering,
    // yet deny (priority 100) MUST override approval (priority 50) and allow (priority 1).
    const allowRule = engine.addRule("tenant-a", {
      priority: 1,
      match: { toolName: "billing:*" },
      effect: "allow",
    });
    const approvalRule = engine.addRule("tenant-a", {
      priority: 50,
      match: { toolName: "billing:refund*" },
      effect: "approval",
    });
    const denyRule = engine.addRule("tenant-a", {
      priority: 100,
      match: { toolName: "billing:refund_all" },
      effect: "deny",
    });

    // Only allow matches
    const resAllow = engine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "billing:get_invoice",
      readOnlyHint: true,
    });
    expect(resAllow.effect).toBe("allow");
    expect(resAllow.matchedRuleId).toBe(allowRule.id);

    // Allow + approval match -> approval wins
    const resApproval = engine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "billing:refund_item",
      readOnlyHint: false,
    });
    expect(resApproval.effect).toBe("approval");
    expect(resApproval.matchedRuleId).toBe(approvalRule.id);

    // Allow + approval + deny match -> deny wins
    const resDeny = engine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "billing:refund_all",
      readOnlyHint: false,
    });
    expect(resDeny.effect).toBe("deny");
    expect(resDeny.matchedRuleId).toBe(denyRule.id);
  });

  it("uses priority ASC deterministically when multiple rules share the same winning effect", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    engine.addRule("tenant-a", {
      id: "deny-low",
      priority: 30,
      match: { toolName: "ops:*" },
      effect: "deny",
    });
    engine.addRule("tenant-a", {
      id: "deny-high",
      priority: 5,
      match: { toolName: "ops:drop_*" },
      effect: "deny",
    });

    const result = engine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "ops:drop_table",
    });
    expect(result.effect).toBe("deny");
    expect(result.matchedRuleId).toBe("deny-high");
  });

  it("defaults to deny when no rules match and ignores disabled or other-tenant rules", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    // Disabled allow rule in tenant-a
    engine.addRule("tenant-a", {
      priority: 1,
      match: { toolName: "*" },
      effect: "allow",
      enabled: false,
    });
    // Enabled allow rule in tenant-b
    engine.addRule("tenant-b", {
      priority: 1,
      match: { toolName: "*" },
      effect: "allow",
      enabled: true,
    });

    const evalA = engine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "db:query",
      readOnlyHint: true,
    });
    expect(evalA.effect).toBe("deny");
    expect(evalA.matchedRuleId).toBeNull();
  });

  it("enforces BR-mcp-gateway-006: unmatched non-read-only tools require approval or deny even if defaultEffect is allow", () => {
    const db = setupDb();
    const permissiveEngine = createPolicyEngine({
      db,
      defaultEffect: "allow",
    });

    // Unmatched read-only tool is allowed under defaultEffect: "allow"
    const readOnlyEval = permissiveEngine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "catalog:list",
      readOnlyHint: true,
    });
    expect(readOnlyEval.effect).toBe("allow");
    expect(readOnlyEval.matchedRuleId).toBeNull();

    // Unmatched non-read-only tool MUST require approval (cannot auto-allow!)
    const writeEval = permissiveEngine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "catalog:delete",
      readOnlyHint: false,
    });
    expect(writeEval.effect).toBe("approval");
    expect(writeEval.matchedRuleId).toBeNull();

    // Unmatched tool with omitted readOnlyHint (defaults non-read-only in MCP) MUST require approval
    const unknownHintEval = permissiveEngine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "catalog:mutate",
    });
    expect(unknownHintEval.effect).toBe("approval");

    // Explicit allow override rule DOES allow a non-read-only tool
    const explicitRule = permissiveEngine.addRule("tenant-a", {
      priority: 10,
      match: { toolName: "catalog:mutate", readOnlyHint: false },
      effect: "allow",
    });
    const explicitEval = permissiveEngine.evaluate({
      tenantId: "tenant-a",
      subject: "agent-1",
      scopes: ["mcp:invoke"],
      toolName: "catalog:mutate",
      readOnlyHint: false,
    });
    expect(explicitEval.effect).toBe("allow");
    expect(explicitEval.matchedRuleId).toBe(explicitRule.id);

    // Explicit defaultEffect: "approval" returns approval for unmatched calls
    const approvalDefaultEngine = createPolicyEngine({
      db,
      defaultEffect: "approval",
    });
    expect(
      approvalDefaultEngine.evaluate({
        tenantId: "tenant-b",
        subject: "agent-2",
        scopes: ["mcp:invoke"],
        toolName: "deploy:prod",
        readOnlyHint: false,
      }).effect
    ).toBe("approval");
  });

  it("matches connectionId, subject, readOnlyHint, action, and scopes fields accurately", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    const scopedRule = engine.addRule("tenant-a", {
      priority: 10,
      match: {
        toolName: "github:*",
        connectionId: "conn-gh-1",
        subject: "bot:*",
        readOnlyHint: true,
        action: "invoke",
        scopes: ["mcp:invoke"],
      },
      effect: "allow",
    });

    const fullMatch = engine.evaluate({
      tenantId: "tenant-a",
      subject: "bot:ci",
      scopes: ["mcp:invoke", "skills:read"],
      toolName: "github:list_prs",
      connectionId: "conn-gh-1",
      readOnlyHint: true,
      action: "invoke",
    });
    expect(fullMatch.effect).toBe("allow");
    expect(fullMatch.matchedRuleId).toBe(scopedRule.id);

    // Wrong connectionId -> no match -> default deny
    expect(
      engine.evaluate({
        tenantId: "tenant-a",
        subject: "bot:ci",
        scopes: ["mcp:invoke"],
        toolName: "github:list_prs",
        connectionId: "conn-gh-2",
        readOnlyHint: true,
        action: "invoke",
      }).effect
    ).toBe("deny");

    // Wrong readOnlyHint -> no match -> default deny
    expect(
      engine.evaluate({
        tenantId: "tenant-a",
        subject: "bot:ci",
        scopes: ["mcp:invoke"],
        toolName: "github:list_prs",
        connectionId: "conn-gh-1",
        readOnlyHint: false,
        action: "invoke",
      }).effect
    ).toBe("deny");

    // Missing action -> no match -> default deny
    expect(
      engine.evaluate({
        tenantId: "tenant-a",
        subject: "bot:ci",
        scopes: ["mcp:invoke"],
        toolName: "github:list_prs",
        connectionId: "conn-gh-1",
        readOnlyHint: true,
      }).effect
    ).toBe("deny");
  });

  it("rejects invalid policy rule match fields and effects with BAD_REQUEST", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    expect(() =>
      engine.addRule("tenant-a", {
        priority: 1,
        match: { unknownField: "x" } as never,
        effect: "allow",
      })
    ).toThrowError(GatewayError);

    expect(() =>
      engine.addRule("tenant-a", {
        priority: 1.5,
        match: { toolName: "*" },
        effect: "allow",
      })
    ).toThrowError(GatewayError);
  });

  it("supports array match criteria and empty catch-all match rules", () => {
    const db = setupDb();
    const engine = createPolicyEngine({ db });

    const catchAll = engine.addRule("tenant-a", {
      priority: 100,
      match: {},
      effect: "approval",
    });
    const arrayDeny = engine.addRule("tenant-a", {
      priority: 10,
      match: { toolName: ["db:drop_*", "db:truncate_*"] },
      effect: "deny",
    });

    expect(
      engine.evaluate({
        tenantId: "tenant-a",
        subject: "agent-1",
        scopes: ["mcp:invoke"],
        toolName: "db:truncate_users",
      })
    ).toMatchObject({ effect: "deny", matchedRuleId: arrayDeny.id });

    expect(
      engine.evaluate({
        tenantId: "tenant-a",
        subject: "agent-1",
        scopes: ["mcp:invoke"],
        toolName: "db:insert_row",
      })
    ).toMatchObject({ effect: "approval", matchedRuleId: catchAll.id });
  });
});
