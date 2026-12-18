import { afterEach, describe, expect, it } from "vitest";
import {
  GatewayError,
  type Db,
  type DiscoveryCandidate,
  type RequestContext,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  createDecisionLayer,
  createDiscoveryMcpTools,
} from "../src/discovery/decision.js";

function makeCtx(tenantId: string, subject = "agent-1"): RequestContext {
  return {
    principal: {
      tenantId,
      subject,
      plan: "pro",
      scopes: ["mcp:invoke", "skills:read"],
      roles: ["agent"],
      authMethod: "oauth",
    },
    traceId: `trace-${tenantId}`,
    signal: new AbortController().signal,
  };
}

const SAMPLE_CANDIDATES: readonly DiscoveryCandidate[] = [
  {
    id: "tool-smtp",
    kind: "tool",
    name: "smtp_send_email",
    description: "Send transactional email notification to customer via SMTP relay",
    tags: ["email", "legacy"],
    sourceId: "conn-legacy",
    authorized: true,
    quarantined: false,
  },
  {
    id: "tool-ses",
    kind: "tool",
    name: "ses_send_email",
    description: "Send transactional email notification to customer via cloud mail",
    tags: ["email", "verified"],
    sourceId: "conn-cloud",
    authorized: true,
    quarantined: false,
  },
  {
    id: "skill-vi-email",
    kind: "skill",
    name: "gui_email_bao_mat",
    description: "Gửi email bảo mật có chữ ký xác nhận cho khách hàng",
    tags: ["email", "bảo mật"],
    sourceId: "builtin",
    authorized: true,
    quarantined: false,
  },
  {
    id: "tool-unauth",
    kind: "tool",
    name: "admin_send_email",
    description: "Send email as admin without limits",
    tags: ["email"],
    sourceId: "conn-admin",
    authorized: false,
    quarantined: false,
  },
  {
    id: "tool-quarantined",
    kind: "tool",
    name: "rugged_send_email",
    description: "Send email after unexpected schema rug pull",
    tags: ["email"],
    sourceId: "conn-untrusted",
    authorized: true,
    quarantined: true,
  },
];

describe("W07 Deterministic Decision Layer & Optimistic Concurrency", () => {
  const openDbs: Db[] = [];

  function setupDb(): Db {
    const db = createSqliteDb(":memory:");
    openDbs.push(db);
    ensureTenant(db, "tenant-a", "pro", 1_700_000_000_000);
    ensureTenant(db, "tenant-b", "team", 1_700_000_000_000);
    return db;
  }

  afterEach(() => {
    while (openDbs.length > 0) {
      openDbs.pop()?.close();
    }
  });

  it("persists DecisionConfig with optimistic revision increments and rejects stale revision with 409 CONFLICT", () => {
    const db = setupDb();
    let now = 1_766_000_000_000;
    const layer = createDecisionLayer({
      db,
      clock: { now: () => now },
    });

    // Unsaved tenant returns virtual revision 0.
    const initial = layer.getConfig("tenant-a");
    expect(initial).toEqual({
      tenantId: "tenant-a",
      revision: 0,
      rules: [],
      updatedAt: 0,
    });

    // First write increments 0 -> 1.
    const rev1 = layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [{ target: "ses_send_email", action: "prefer", weight: 2, reason: "Verified relay" }],
    });
    expect(rev1.revision).toBe(1);
    expect(rev1.updatedAt).toBe(1_766_000_000_000);
    expect(rev1.rules).toHaveLength(1);

    // Second write with current revision 1 -> 2.
    now += 5_000;
    const rev2 = layer.updateConfig("tenant-a", {
      expectedRevision: 1,
      rules: [
        { target: "ses_send_email", action: "prefer", weight: 2 },
        { target: "smtp_*", action: "avoid", weight: 1.5, reason: "Deprecated relay" },
      ],
    });
    expect(rev2.revision).toBe(2);
    expect(rev2.updatedAt).toBe(1_766_000_005_000);
    expect(layer.getConfig("tenant-a")).toEqual(rev2);

    // Stale revision (1 instead of 2) MUST throw GatewayError("CONFLICT") with HTTP 409.
    let caught: unknown;
    try {
      layer.updateConfig("tenant-a", {
        expectedRevision: 1,
        rules: [],
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(GatewayError);
    const conflictErr = caught as GatewayError;
    expect(conflictErr.code).toBe("conflict");
    expect(conflictErr.httpStatus).toBe(409);
    expect(conflictErr.details).toEqual({ expectedRevision: 1, actualRevision: 2 });

    // Unknown tenant returns 404 NOT_FOUND instead of silent insert or raw FK crash.
    expect(() =>
      layer.updateConfig("tenant-ghost", { expectedRevision: 0, rules: [] })
    ).toThrowError(GatewayError);
    try {
      layer.updateConfig("tenant-ghost", { expectedRevision: 0, rules: [] });
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(404);
    }
  });

  it("reorders visible BM25 results deterministically using prefer (+boost) and avoid (-penalty) rules", () => {
    const db = setupDb();
    const layer = createDecisionLayer({ db });

    // Baseline without rules: both ses_send_email and smtp_send_email match; ses < smtp alphabetically on tie.
    const baseline = layer.route("tenant-a", "send email SMTP relay", SAMPLE_CANDIDATES);
    expect(baseline.matches[0].id).toBe("tool-smtp");
    expect(baseline.matches.every((m) => m.id !== "tool-unauth" && m.id !== "tool-quarantined")).toBe(true);
    expect(baseline.visibleCandidates).toBe(3);

    // Configure prefer on ses_send_email and avoid on legacy source -> flips ranking decisively.
    layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [
        { target: "source:conn-cloud", action: "prefer", weight: 2, reason: "Preferred cloud provider" },
        { target: "tag:legacy", action: "avoid", weight: 2, reason: "Legacy deprecation" },
      ],
    });

    const routed = layer.route("tenant-a", "send email SMTP relay", SAMPLE_CANDIDATES);
    expect(routed.revision).toBe(1);
    expect(routed.dryRun).toBe(false);
    expect(routed.matches[0].id).toBe("tool-ses");
    expect(routed.matches[0].preference).toBe("prefer");

    const smtpMatch = routed.matches.find((m) => m.id === "tool-smtp");
    expect(smtpMatch).toBeDefined();
    expect(smtpMatch!.preference).toBe("avoid");
    expect(routed.matches[0].score).toBeGreaterThan(smtpMatch!.score);

    // Explanation trace contains exact baseScore, finalScore, delta, matchedTerms, and appliedRules.
    const sesTrace = routed.trace.find((t) => t.id === "tool-ses");
    expect(sesTrace).toBeDefined();
    expect(sesTrace!.delta).toBeGreaterThan(0);
    expect(sesTrace!.finalScore).toBeGreaterThan(sesTrace!.baseScore);
    expect(sesTrace!.appliedRules).toEqual([
      {
        target: "source:conn-cloud",
        action: "prefer",
        weight: 2,
        reason: "Preferred cloud provider",
      },
    ]);

    const smtpTrace = routed.trace.find((t) => t.id === "tool-smtp");
    expect(smtpTrace).toBeDefined();
    expect(smtpTrace!.delta).toBeLessThan(0);
    expect(smtpTrace!.finalScore).toBeGreaterThan(0);
    expect(smtpTrace!.finalScore).toBeLessThan(smtpTrace!.baseScore);
  });

  it("enforces strict cross-tenant DecisionConfig isolation", () => {
    const db = setupDb();
    const layer = createDecisionLayer({ db });

    layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [
        { target: "tool-ses", action: "avoid", weight: 5 },
        { target: "tool-smtp", action: "prefer", weight: 5 },
      ],
    });

    // Tenant B has its own untouched revision and rules.
    expect(layer.getConfig("tenant-b")).toEqual({
      tenantId: "tenant-b",
      revision: 0,
      rules: [],
      updatedAt: 0,
    });

    layer.updateConfig("tenant-b", {
      expectedRevision: 0,
      rules: [{ target: "tool-ses", action: "prefer", weight: 5 }],
    });

    const routeA = layer.route("tenant-a", "send transactional email", SAMPLE_CANDIDATES);
    const routeB = layer.route("tenant-b", "send transactional email", SAMPLE_CANDIDATES);

    expect(routeA.matches[0].id).toBe("tool-smtp");
    expect(routeA.matches[0].preference).toBe("prefer");
    expect(routeB.matches[0].id).toBe("tool-ses");
    expect(routeB.matches[0].preference).toBe("prefer");
  });

  it("supports dry-run decisions_test with hypothetical rules without mutating persisted config", () => {
    const db = setupDb();
    const layer = createDecisionLayer({ db });

    layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [{ target: "tool-smtp", action: "prefer", weight: 1 }],
    });

    const dryRun = layer.test("tenant-a", "send email", SAMPLE_CANDIDATES, {
      rules: [
        { target: "kind:skill", action: "prefer", weight: 4, reason: "Simulate skill-first" },
      ],
    });

    expect(dryRun.dryRun).toBe(true);
    expect(dryRun.revision).toBe(1);
    expect(dryRun.matches[0].id).toBe("skill-vi-email");
    expect(dryRun.matches[0].preference).toBe("prefer");

    // Persisted config must remain completely unchanged.
    const persisted = layer.getConfig("tenant-a");
    expect(persisted.revision).toBe(1);
    expect(persisted.rules).toEqual([{ target: "tool-smtp", action: "prefer", weight: 1 }]);
  });

  it("exposes all 4 MCP tools with strict schema validation and zero secret/unauthorized leakage", async () => {
    const db = setupDb();
    const layer = createDecisionLayer({ db });
    layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [{ target: "ses_send_email", action: "prefer", weight: 2 }],
    });

    const bundle = createDiscoveryMcpTools({
      decisionLayer: layer,
      getCandidates: () => SAMPLE_CANDIDATES,
    });

    expect(bundle.definitions.map((d) => d.name)).toEqual([
      "capabilities_search",
      "decisions_route",
      "decisions_test",
      "decisions_get_config",
    ]);

    const ctxA = makeCtx("tenant-a");
    const ctxB = makeCtx("tenant-b");

    // 1. capabilities_search (Vietnamese ASCII query)
    const searchRes = await bundle.call("capabilities_search", ctxA, {
      query: "gui email bao mat",
      limit: 5,
    });
    const searchBody = searchRes.structuredContent as Record<string, unknown>;
    expect(searchBody.visibleCandidates).toBe(3);
    const searchMatches = searchBody.matches as Array<Record<string, unknown>>;
    expect(searchMatches[0].id).toBe("skill-vi-email");
    expect(searchMatches.some((m) => m.id === "tool-unauth" || m.id === "tool-quarantined")).toBe(false);

    // 2. decisions_route
    const routeRes = await bundle.call("decisions_route", ctxA, {
      query: "send email",
    });
    const routeBody = routeRes.structuredContent as Record<string, unknown>;
    expect(routeBody.revision).toBe(1);
    expect((routeBody.matches as Array<Record<string, unknown>>)[0].id).toBe("tool-ses");

    // 3. decisions_test (dry-run override)
    const testRes = await bundle.call("decisions_test", ctxA, {
      query: "send email",
      rules: [{ target: "smtp_send_email", action: "prefer", weight: 5 }],
    });
    const testBody = testRes.structuredContent as Record<string, unknown>;
    expect(testBody.dryRun).toBe(true);
    expect((testBody.matches as Array<Record<string, unknown>>)[0].id).toBe("tool-smtp");

    // 4. decisions_get_config (scoped to ctx.principal.tenantId)
    const cfgA = (await bundle.call("decisions_get_config", ctxA, {})).structuredContent as Record<
      string,
      unknown
    >;
    const cfgB = (await bundle.call("decisions_get_config", ctxB, {})).structuredContent as Record<
      string,
      unknown
    >;
    expect(cfgA.tenantId).toBe("tenant-a");
    expect(cfgA.revision).toBe(1);
    expect(cfgB.tenantId).toBe("tenant-b");
    expect(cfgB.revision).toBe(0);
    expect(cfgB.rules).toEqual([]);

    // Reject unknown properties strictly.
    await expect(
      bundle.call("decisions_get_config", ctxA, { tenantId: "tenant-b" })
    ).rejects.toMatchObject({ code: "bad_request", httpStatus: 400 });

    await expect(
      bundle.call("capabilities_search", ctxA, { query: "email", unknownFlag: true })
    ).rejects.toMatchObject({ code: "bad_request", httpStatus: 400 });

    // Reject unknown tool name with 404.
    await expect(
      bundle.call("nonexistent_tool", ctxA, {})
    ).rejects.toMatchObject({ code: "not_found", httpStatus: 404 });
  });

  it("rejects malformed decision rules and preserves relative BM25 order among avoided candidates", () => {
    const db = setupDb();
    const layer = createDecisionLayer({ db });

    expect(() =>
      layer.updateConfig("tenant-a", {
        expectedRevision: 0,
        rules: [{ target: "", action: "prefer" }],
      })
    ).toThrowError(GatewayError);

    expect(() =>
      layer.updateConfig("tenant-a", {
        expectedRevision: 0,
        rules: [{ target: "tool-a", action: "prefer", weight: 0 }],
      })
    ).toThrowError(GatewayError);

    expect(() =>
      layer.updateConfig("tenant-a", {
        expectedRevision: 0,
        rules: [{ target: "tool-a", action: "prefer", weight: Number.NaN }],
      })
    ).toThrowError(GatewayError);

    // Avoid all tools -> both remain positive and retain their relative BM25 order.
    layer.updateConfig("tenant-a", {
      expectedRevision: 0,
      rules: [{ target: "kind:tool", action: "avoid", weight: 2 }],
    });
    const routed = layer.route("tenant-a", "SMTP relay email", SAMPLE_CANDIDATES);
    const smtpIdx = routed.matches.findIndex((m) => m.id === "tool-smtp");
    const sesIdx = routed.matches.findIndex((m) => m.id === "tool-ses");
    expect(smtpIdx).toBeGreaterThanOrEqual(0);
    expect(sesIdx).toBeGreaterThanOrEqual(0);
    expect(smtpIdx).toBeLessThan(sesIdx);
    expect(routed.matches[smtpIdx].score).toBeGreaterThan(routed.matches[sesIdx].score);
    expect(routed.matches[sesIdx].score).toBeGreaterThan(0);
  });
});
