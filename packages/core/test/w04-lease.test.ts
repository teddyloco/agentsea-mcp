import { describe, expect, it, vi } from "vitest";
import {
  GatewayError,
  KIT_SKILLS_DEFAULT_LEASE_SECONDS,
  SCOPES,
  createUuidV7,
  type Clock,
  type Deps,
  type EntitlementProvider,
  type Principal,
  type SkillRecord,
} from "../src/contracts.js";
import { createSqliteDb } from "../src/store/sqlite.js";
import { createKitLease, createSkillLibrary } from "../src/skills/index.js";

function createTestContext(initialTime = 1_700_000_000_000): {
  deps: Deps;
  advanceSeconds: (seconds: number) => void;
  advanceMs: (ms: number) => void;
} {
  let now = initialTime;
  const clock: Clock = { now: () => now };
  let seq = 0;
  const deps: Deps = {
    db: createSqliteDb(":memory:"),
    clock,
    id: () => {
      seq += 1;
      return `${createUuidV7(now)}-${seq}`;
    },
  };
  return {
    deps,
    advanceSeconds: (seconds: number) => {
      now += seconds * 1000;
    },
    advanceMs: (ms: number) => {
      now += ms;
    },
  };
}

function makePrincipal(overrides: Partial<Principal> = {}): Principal {
  return {
    tenantId: "tenant-pro",
    subject: "user-alice",
    plan: "pro",
    scopes: [SCOPES.SKILLS_READ, SCOPES.SKILLS_WRITE],
    roles: ["member"],
    authMethod: "oauth",
    ...overrides,
  };
}

function seedKitSkill(deps: Deps, tenantId = "tenant-pro"): SkillRecord {
  const library = createSkillLibrary(deps);
  return library.createSkill(tenantId, {
    slug: "agentsea-enterprise-kit-auditor",
    name: "AgentSea Paid Kit Auditor",
    description: "Premium security compliance auditing skill.",
    content: "# Paid Kit Auditor\nRequires active Paid Skill Kit entitlement.",
    kit: true,
    kitId: "kit-compliance-pro",
    manifest: { kitId: "kit-compliance-pro", tier: "pro" },
  });
}

describe("W04 — Paid Skill Kit Entitlement Leases (900s TTL)", () => {
  it("allows non-kit skills immediately even when kitSkillsEnabled is false", async () => {
    const { deps } = createTestContext();
    const library = createSkillLibrary(deps);
    const freeSkill = library.createSkill("tenant-pro", {
      slug: "free-helper",
      name: "Free Helper",
      content: "# Free Helper\nAlways available.",
      kit: false,
    });

    const checkKitAccess = vi.fn<EntitlementProvider["checkKitAccess"]>();
    const kitLease = createKitLease({
      ...deps,
      kitSkillsEnabled: false,
      entitlementProvider: { checkKitAccess },
    });

    const result = await kitLease.acquireOrValidateLease(makePrincipal(), freeSkill);
    expect(result).toEqual({
      allowed: true,
      requiresLease: false,
      reused: false,
      lease: null,
    });
    expect(checkKitAccess).not.toHaveBeenCalled();

    deps.db.close();
  });

  it("rejects Paid Kit skills with 403 E-mcp-gateway-003 when kitSkillsEnabled is false", async () => {
    const { deps } = createTestContext();
    const kitSkill = seedKitSkill(deps);
    const checkKitAccess = vi.fn<EntitlementProvider["checkKitAccess"]>();

    const kitLease = createKitLease({
      ...deps,
      kitSkillsEnabled: false,
      entitlementProvider: { checkKitAccess },
    });

    try {
      await kitLease.acquireOrValidateLease(makePrincipal(), kitSkill);
      expect.unreachable("Expected INSUFFICIENT_SCOPE when kitSkillsEnabled=false");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const gwErr = err as GatewayError;
      expect(gwErr.code).toBe("insufficient_scope");
      expect(gwErr.httpStatus).toBe(403);
      expect(gwErr.specId).toBe("E-mcp-gateway-003");
    }
    expect(checkKitAccess).not.toHaveBeenCalled();

    deps.db.close();
  });

  it("issues 900s lease, reuses it before expiry, re-checks on expiry, and denies with 403 E-mcp-gateway-003 when revoked", async () => {
    const startMs = 1_700_000_000_000;
    const { deps, advanceSeconds, advanceMs } = createTestContext(startMs);
    const kitSkill = seedKitSkill(deps);
    const principal = makePrincipal();

    let isEntitled = true;
    const checkKitAccess = vi.fn<EntitlementProvider["checkKitAccess"]>(async () => ({
      entitled: isEntitled,
      reason: isEntitled ? undefined : "Subscription expired",
    }));

    const kitLease = createKitLease({
      ...deps,
      kitSkillsEnabled: true,
      entitlementProvider: { checkKitAccess },
    });
    expect(kitLease.leaseSeconds).toBe(KIT_SKILLS_DEFAULT_LEASE_SECONDS);
    expect(kitLease.leaseSeconds).toBe(900);

    // Initial acquisition at t = 0 -> calls entitlement provider and issues 900s lease
    const first = await kitLease.acquireOrValidateLease(principal, kitSkill);
    expect(first.allowed).toBe(true);
    expect(first.requiresLease).toBe(true);
    expect(first.reused).toBe(false);
    expect(first.lease).not.toBeNull();
    expect(first.lease?.createdAt).toBe(startMs);
    expect(first.lease?.expiresAt).toBe(startMs + 900_000);
    expect(checkKitAccess).toHaveBeenCalledTimes(1);
    expect(checkKitAccess).toHaveBeenCalledWith({
      tenantId: "tenant-pro",
      subject: "user-alice",
      kitId: "kit-compliance-pro",
      plan: "pro",
    });

    // At t = 899.999s -> lease still active, reused without calling provider
    advanceMs(899_999);
    const cached = await kitLease.acquireOrValidateLease(principal, kitSkill);
    expect(cached.reused).toBe(true);
    expect(cached.lease?.id).toBe(first.lease?.id);
    expect(checkKitAccess).toHaveBeenCalledTimes(1);

    // At exact boundary t = 900.000s -> lease expired, re-checks provider and issues new lease
    advanceMs(1);
    const renewed = await kitLease.acquireOrValidateLease(principal, kitSkill);
    expect(renewed.reused).toBe(false);
    expect(renewed.lease?.id).not.toBe(first.lease?.id);
    expect(renewed.lease?.expiresAt).toBe(startMs + 1_800_000);
    expect(checkKitAccess).toHaveBeenCalledTimes(2);

    // Entitlement revoked + advance past new 900s expiry -> re-check denies with 403 E-mcp-gateway-003
    isEntitled = false;
    advanceSeconds(900);
    try {
      await kitLease.acquireOrValidateLease(principal, kitSkill);
      expect.unreachable("Expected 403 INSUFFICIENT_SCOPE after entitlement expiry");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const gwErr = err as GatewayError;
      expect(gwErr.code).toBe("insufficient_scope");
      expect(gwErr.httpStatus).toBe(403);
      expect(gwErr.specId).toBe("E-mcp-gateway-003");
      expect(gwErr.message).toContain("Subscription expired");
    }
    expect(checkKitAccess).toHaveBeenCalledTimes(3);

    // Stale leases were purged from skill_leases
    const remainingRows = deps.db.all<{ id: string }>(
      `SELECT id FROM skill_leases WHERE tenant_id = ? AND skill_id = ? AND subject = ?`,
      ["tenant-pro", kitSkill.id, "user-alice"]
    );
    expect(remainingRows).toHaveLength(0);

    deps.db.close();
  });

  it("binds leases strictly to (tenantId, skillId, subject) and supports immediate revocation", async () => {
    const { deps, advanceSeconds } = createTestContext();
    const kitSkill = seedKitSkill(deps, "tenant-pro");
    const kitSkillTenantB = seedKitSkill(deps, "tenant-other");

    const alice = makePrincipal({ tenantId: "tenant-pro", subject: "user-alice" });
    const bob = makePrincipal({ tenantId: "tenant-pro", subject: "user-bob" });
    const otherTenantUser = makePrincipal({ tenantId: "tenant-other", subject: "user-alice" });

    let aliceEntitled = true;
    const checkKitAccess = vi.fn<EntitlementProvider["checkKitAccess"]>(async ({ subject }) => ({
      entitled: subject === "user-alice" && aliceEntitled,
      reason: subject === "user-bob" ? "Bob has no kit seat" : "Revoked",
    }));

    const kitLease = createKitLease({
      ...deps,
      kitSkillsEnabled: true,
      entitlementProvider: { checkKitAccess },
    });

    // Alice gets a lease in tenant-pro and in tenant-other
    const leaseAlice = await kitLease.acquireOrValidateLease(alice, kitSkill);
    expect(leaseAlice.lease).not.toBeNull();
    const leaseOther = await kitLease.acquireOrValidateLease(otherTenantUser, kitSkillTenantB);
    expect(leaseOther.lease).not.toBeNull();

    // Bob in the SAME tenant cannot piggyback on Alice's active lease
    await expect(kitLease.acquireOrValidateLease(bob, kitSkill)).rejects.toMatchObject({
      code: "insufficient_scope",
      httpStatus: 403,
      specId: "E-mcp-gateway-003",
    });

    // Cross-tenant skill object rejected with 404 NOT_FOUND
    await expect(kitLease.acquireOrValidateLease(otherTenantUser, kitSkill)).rejects.toMatchObject({
      code: "not_found",
      httpStatus: 404,
    });

    // Immediate revocation of Alice in tenant-pro invalidates cached lease BEFORE 900s
    advanceSeconds(30);
    aliceEntitled = false;
    const revokedCount = kitLease.revokeLeases("tenant-pro", "user-alice", kitSkill.id);
    expect(revokedCount).toBe(1);

    await expect(kitLease.acquireOrValidateLease(alice, kitSkill)).rejects.toMatchObject({
      code: "insufficient_scope",
      httpStatus: 403,
      specId: "E-mcp-gateway-003",
    });

    // Tenant-other lease was NOT affected by tenant-pro revocation
    expect(kitLease.getActiveLease("tenant-other", "user-alice", kitSkillTenantB.id)).not.toBeNull();

    deps.db.close();
  });

  it("fails closed when entitlement provider throws or is omitted", async () => {
    const { deps } = createTestContext();
    const kitSkill = seedKitSkill(deps);
    const principal = makePrincipal();

    // Default deny when no provider configured
    const noProviderLease = createKitLease({
      ...deps,
      kitSkillsEnabled: true,
    });
    await expect(noProviderLease.acquireOrValidateLease(principal, kitSkill)).rejects.toMatchObject(
      {
        code: "insufficient_scope",
        httpStatus: 403,
        specId: "E-mcp-gateway-003",
      }
    );

    // Provider throws network error -> fail closed with 403 E-mcp-gateway-003
    const throwingLease = createKitLease({
      ...deps,
      kitSkillsEnabled: true,
      entitlementProvider: {
        async checkKitAccess() {
          throw new Error("Upstream billing service timeout");
        },
      },
    });
    await expect(throwingLease.acquireOrValidateLease(principal, kitSkill)).rejects.toMatchObject({
      code: "insufficient_scope",
      httpStatus: 403,
      specId: "E-mcp-gateway-003",
    });

    deps.db.close();
  });
});
