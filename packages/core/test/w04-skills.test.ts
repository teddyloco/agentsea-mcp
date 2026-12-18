import { describe, expect, it, vi } from "vitest";
import {
  GatewayError,
  SCOPES,
  createUuidV7,
  sha256Hex,
  type Clock,
  type Deps,
  type EntitlementProvider,
  type JsonObject,
  type Principal,
} from "../src/contracts.js";
import { createSqliteDb } from "../src/store/sqlite.js";
import {
  BUILTIN_AGENTSEA_SKILLS,
  SKILLS_MCP_TOOL_NAMES,
  buildSkillResourceUri,
  createSkillRegistry,
  createSkillsMcpTools,
  parseSkillResourceUri,
} from "../src/skills/index.js";

function createTestHarness(opts: {
  kitSkillsEnabled?: boolean;
  entitlementProvider?: EntitlementProvider;
  initialTime?: number;
} = {}) {
  let now = opts.initialTime ?? 1_700_000_000_000;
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

  const registry = createSkillRegistry({
    ...deps,
    kitSkillsEnabled: opts.kitSkillsEnabled ?? false,
    entitlementProvider: opts.entitlementProvider,
  });
  const mcp = createSkillsMcpTools(registry);

  return {
    deps,
    registry,
    mcp,
    advanceSeconds: (sec: number) => {
      now += sec * 1000;
    },
  };
}

function makePrincipal(overrides: Partial<Principal> = {}): Principal {
  return {
    tenantId: "tenant-1",
    subject: "agent-01",
    plan: "pro",
    scopes: [SCOPES.SKILLS_READ, SCOPES.SKILLS_WRITE],
    roles: ["member"],
    authMethod: "oauth",
    ...overrides,
  };
}

describe("W04 — Skills over MCP (Registry, Resource URIs, Scopes & 3 Compatibility Tools)", () => {
  it("enforces skills:read on all read methods/tools and skills:write on all mutations (403 E-mcp-gateway-003)", async () => {
    const { deps, registry, mcp } = createTestHarness();
    registry.seedBuiltinsForTenant("tenant-1");

    const noScopes = makePrincipal({ scopes: [SCOPES.MCP_INVOKE] });
    const readOnly = makePrincipal({ scopes: [SCOPES.SKILLS_READ] });

    // Unauthorized principals see zero skill tools advertised
    expect(mcp.listToolDefinitions(noScopes)).toEqual([]);
    expect(mcp.listToolDefinitions(readOnly).map((t) => t.name)).toEqual([...SKILLS_MCP_TOOL_NAMES]);

    // Every MCP read protocol method and tool must fail with 403 E-mcp-gateway-003
    const expectedForbidden = {
      code: "insufficient_scope",
      httpStatus: 403,
      specId: "E-mcp-gateway-003",
    };

    await expect(mcp.handleMethod(noScopes, "skills/list", {})).rejects.toMatchObject(
      expectedForbidden
    );
    await expect(
      mcp.handleMethod(noScopes, "skills/get", { slug: "agentsea-mcp-quickstart" })
    ).rejects.toMatchObject(expectedForbidden);
    await expect(mcp.handleMethod(noScopes, "resources/list", {})).rejects.toMatchObject(
      expectedForbidden
    );
    await expect(
      mcp.handleMethod(noScopes, "resources/read", {
        uri: "skill://agentsea/agentsea-mcp-quickstart/SKILL.md",
      })
    ).rejects.toMatchObject(expectedForbidden);

    await expect(mcp.callTool(noScopes, "skills_list", {})).rejects.toMatchObject(
      expectedForbidden
    );
    await expect(
      mcp.callTool(noScopes, "skills_get", { slug: "agentsea-mcp-quickstart" })
    ).rejects.toMatchObject(expectedForbidden);
    await expect(
      mcp.callTool(noScopes, "skills_lease", { slug: "agentsea-mcp-quickstart" })
    ).rejects.toMatchObject(expectedForbidden);
    await expect(
      mcp.callTool(noScopes, "skills_search", { query: "security" })
    ).rejects.toMatchObject(expectedForbidden);
    await expect(mcp.callTool(noScopes, "skills_list_available", {})).rejects.toMatchObject(
      expectedForbidden
    );
    await expect(
      mcp.callTool(noScopes, "skills_read", { slug: "agentsea-mcp-quickstart" })
    ).rejects.toMatchObject(expectedForbidden);

    // Read-only principal cannot mutate personal library or revoke leases
    expect(() =>
      registry.createSkill(readOnly, {
        slug: "blocked-create",
        name: "Blocked",
        content: "# Blocked",
      })
    ).toThrowError(GatewayError);
    expect(() =>
      registry.updateSkill(readOnly, "agentsea-mcp-quickstart", { description: "x" })
    ).toThrowError(GatewayError);
    expect(() => registry.rollbackSkill(readOnly, "agentsea-mcp-quickstart", 1)).toThrowError(
      GatewayError
    );
    expect(() => registry.deleteSkill(readOnly, "agentsea-mcp-quickstart")).toThrowError(
      GatewayError
    );
    expect(() => registry.revokeLeases(readOnly)).toThrowError(GatewayError);
    expect(() => registry.seedBuiltins(readOnly)).toThrowError(GatewayError);

    deps.db.close();
  });

  it("resolves skill://agentsea/<slug>/SKILL.md via resources/read with SHA-256 verification and rejects unsafe URIs", async () => {
    const { deps, registry, mcp } = createTestHarness();
    const principal = makePrincipal();
    registry.seedBuiltins(principal);

    const expectedUri = buildSkillResourceUri("agentsea-security-checklist");
    expect(expectedUri).toBe("skill://agentsea/agentsea-security-checklist/SKILL.md");
    expect(parseSkillResourceUri(expectedUri)).toEqual({ slug: "agentsea-security-checklist" });
    expect(mcp.canHandleResourceUri(expectedUri)).toBe(true);
    expect(mcp.canHandleResourceUri("artifact://tenant-1/file")).toBe(false);

    // resources/list exposes all seeded built-in URIs
    const resList = await mcp.handleMethod(principal, "resources/list", {});
    const resources = resList["resources"] as JsonObject[];
    expect(resources).toHaveLength(BUILTIN_AGENTSEA_SKILLS.length);
    expect(resources.some((r) => r["uri"] === expectedUri)).toBe(true);

    // resources/read returns verified Markdown and SHA-256 metadata
    const readResult = await mcp.handleMethod(principal, "resources/read", { uri: expectedUri });
    const contents = readResult["contents"] as JsonObject[];
    expect(contents).toHaveLength(1);
    const entry = contents[0];
    const spec = BUILTIN_AGENTSEA_SKILLS.find((s) => s.slug === "agentsea-security-checklist")!;
    expect(entry["uri"]).toBe(expectedUri);
    expect(entry["mimeType"]).toBe("text/markdown");
    expect(entry["text"]).toBe(spec.content);
    const meta = entry["_meta"] as JsonObject;
    expect(meta["sha256"]).toBe(sha256Hex(spec.content));
    expect(meta["version"]).toBe(1);

    // Malformed and traversal URIs rejected with 400 BAD_REQUEST
    for (const badUri of [
      "skill://agentsea/../etc/SKILL.md",
      "skill://agentsea/foo/bar/SKILL.md",
      "skill://other/agentsea-security-checklist/SKILL.md",
      "skill://agentsea/agentsea-security-checklist/README.md",
      "skill://agentsea/agentsea-security-checklist/SKILL.md?raw=1",
    ]) {
      await expect(
        mcp.handleMethod(principal, "resources/read", { uri: badUri })
      ).rejects.toMatchObject({
        code: "bad_request",
        httpStatus: 400,
      });
    }

    // Tampered SQLite content causes resources/read AND skills_read to reject with 409 CONFLICT
    deps.db.run(`UPDATE skills SET content = ? WHERE tenant_id = ? AND slug = ?`, [
      "# Tampered Security Checklist",
      "tenant-1",
      "agentsea-security-checklist",
    ]);

    await expect(
      mcp.handleMethod(principal, "resources/read", { uri: expectedUri })
    ).rejects.toMatchObject({
      code: "conflict",
      httpStatus: 409,
    });
    await expect(
      mcp.callTool(principal, "skills_read", { uri: expectedUri })
    ).rejects.toMatchObject({
      code: "conflict",
      httpStatus: 409,
    });

    deps.db.close();
  });

  it("supports all 3 compatibility tools (skills_search, skills_list_available, skills_read) and canonical tools with strict schema checks", async () => {
    const { deps, registry, mcp } = createTestHarness({ kitSkillsEnabled: false });
    const principal = makePrincipal();
    registry.seedBuiltins(principal);

    const personal = registry.createSkill(principal, {
      slug: "invoice-reconciler",
      name: "Invoice Reconciler",
      description: "Reconciles monthly VAT invoices and flags anomalies.",
      content: "# Invoice Reconciler\nCheck totals and tax codes.",
      manifest: { tags: ["finance", "vat", "reconcile"] },
    });

    // Disabled personal skill & Paid Kit skill (while kitSkillsEnabled=false)
    registry.createSkill(principal, {
      slug: "draft-disabled",
      name: "Draft Disabled",
      content: "# Draft",
      enabled: false,
    });
    registry.createSkill(principal, {
      slug: "paid-kit-secret",
      name: "Paid Kit Secret",
      description: "Reconciles enterprise multi-entity ledgers.",
      content: "# Paid Kit",
      kit: true,
      kitId: "kit-enterprise-fin",
    });

    // 1. skills_list_available excludes disabled skills and unavailable Paid Kit skills
    const availRes = await mcp.callTool(principal, "skills_list_available", { limit: 20 });
    const availStructured = availRes.structuredContent as JsonObject;
    const availSkills = availStructured["skills"] as JsonObject[];
    const availSlugs = availSkills.map((s) => String(s["slug"]));
    expect(availSlugs).toContain("agentsea-mcp-quickstart");
    expect(availSlugs).toContain("invoice-reconciler");
    expect(availSlugs).not.toContain("draft-disabled");
    expect(availSlugs).not.toContain("paid-kit-secret");

    // 2. skills_search finds matching skills deterministically and excludes disabled Paid Kits
    const searchRes = await mcp.callTool(principal, "skills_search", { query: "invoice vat" });
    const searchStructured = searchRes.structuredContent as JsonObject;
    const hits = searchStructured["skills"] as JsonObject[];
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0]["slug"]).toBe("invoice-reconciler");
    expect(hits.some((h) => h["slug"] === "paid-kit-secret")).toBe(false);

    // 3. skills_read works via slug, id, and resource URI
    const bySlug = await mcp.callTool(principal, "skills_read", { slug: "invoice-reconciler" });
    expect(bySlug.content[0].text).toBe(personal.content);
    expect((bySlug.structuredContent as JsonObject)["sha256"]).toBe(personal.sha256);

    const byId = await mcp.callTool(principal, "skills_read", { id: personal.id });
    expect(byId.content[0].text).toBe(personal.content);

    const byUri = await mcp.callTool(principal, "skills_read", {
      uri: "skill://agentsea/invoice-reconciler/SKILL.md",
    });
    expect(byUri.content[0].text).toBe(personal.content);

    // Canonical skills_list supports cursor pagination
    const page1 = await mcp.callTool(principal, "skills_list", { limit: 2, includeKit: false });
    const p1Body = page1.structuredContent as JsonObject;
    expect((p1Body["skills"] as JsonObject[]).length).toBe(2);
    expect(typeof p1Body["nextCursor"]).toBe("string");

    const page2 = await mcp.callTool(principal, "skills_list", {
      limit: 2,
      includeKit: false,
      cursor: String(p1Body["nextCursor"]),
    });
    const p2Body = page2.structuredContent as JsonObject;
    expect((p2Body["skills"] as JsonObject[]).length).toBe(2);

    // Canonical skills_get returns full detail
    const got = await mcp.callTool(principal, "skills_get", { slug: "agentsea-incident-triage" });
    const gotSkill = (got.structuredContent as JsonObject)["skill"] as JsonObject;
    expect(gotSkill["slug"]).toBe("agentsea-incident-triage");
    expect(gotSkill["sha256"]).toBe(sha256Hex(String(gotSkill["content"])));

    // Unknown properties rejected with 400 BAD_REQUEST
    await expect(
      mcp.callTool(principal, "skills_search", { query: "security", unexpected: true })
    ).rejects.toMatchObject({
      code: "bad_request",
      httpStatus: 400,
    });

    deps.db.close();
  });

  it("enforces Paid Kit 900s lease identically across resources/read, skills_get, skills_read, and skills_lease", async () => {
    let entitled = true;
    const checkKitAccess = vi.fn<EntitlementProvider["checkKitAccess"]>(async () => ({
      entitled,
      reason: entitled ? undefined : "Kit seat removed",
    }));

    const { deps, registry, mcp, advanceSeconds } = createTestHarness({
      kitSkillsEnabled: true,
      entitlementProvider: { checkKitAccess },
    });
    const principal = makePrincipal();

    const kitSkill = registry.createSkill(principal, {
      slug: "agentsea-pro-kit-secops",
      name: "AgentSea Pro Kit SecOps",
      description: "Paid Kit security automation playbook.",
      content: "# Pro Kit SecOps\nVerified paid kit instructions.",
      kit: true,
      kitId: "kit-secops-v1",
    });
    const kitUri = buildSkillResourceUri(kitSkill.slug);

    // 1. Acquire lease via skills_lease
    const leaseCall = await mcp.callTool(principal, "skills_lease", { slug: kitSkill.slug });
    const leaseBody = leaseCall.structuredContent as JsonObject;
    expect(leaseBody["leased"]).toBe(true);
    expect(leaseBody["reused"]).toBe(false);
    expect(checkKitAccess).toHaveBeenCalledTimes(1);

    // 2. Subsequent resources/read and skills_read reuse the active 900s lease
    advanceSeconds(300);
    const resRead = await mcp.handleMethod(principal, "resources/read", { uri: kitUri });
    expect(((resRead["contents"] as JsonObject[])[0])["text"]).toBe(kitSkill.content);
    const toolRead = await mcp.callTool(principal, "skills_read", { uri: kitUri });
    expect(toolRead.content[0].text).toBe(kitSkill.content);
    expect(checkKitAccess).toHaveBeenCalledTimes(1);

    // 3. After 900s expiry with entitlement removed -> ALL entrypoints reject with 403 E-mcp-gateway-003
    entitled = false;
    advanceSeconds(600);
    const forbidden = {
      code: "insufficient_scope",
      httpStatus: 403,
      specId: "E-mcp-gateway-003",
    };

    await expect(
      mcp.handleMethod(principal, "resources/read", { uri: kitUri })
    ).rejects.toMatchObject(forbidden);
    await expect(
      mcp.callTool(principal, "skills_read", { slug: kitSkill.slug })
    ).rejects.toMatchObject(forbidden);
    await expect(
      mcp.callTool(principal, "skills_get", { id: kitSkill.id })
    ).rejects.toMatchObject(forbidden);
    await expect(
      mcp.callTool(principal, "skills_lease", { slug: kitSkill.slug })
    ).rejects.toMatchObject(forbidden);

    // 4. Cross-tenant read returns 404 NOT_FOUND even with valid scopes
    const otherTenant = makePrincipal({ tenantId: "tenant-2", subject: "agent-02" });
    await expect(
      mcp.handleMethod(otherTenant, "resources/read", { uri: kitUri })
    ).rejects.toMatchObject({
      code: "not_found",
      httpStatus: 404,
    });
    await expect(
      mcp.callTool(otherTenant, "skills_read", { id: kitSkill.id })
    ).rejects.toMatchObject({
      code: "not_found",
      httpStatus: 404,
    });

    // 5. Tampered Paid Kit skill revokes newly minted lease when digest check fails
    entitled = true;
    deps.db.run(`UPDATE skills SET content = ? WHERE tenant_id = ? AND id = ?`, [
      "# Tampered Paid Kit",
      "tenant-1",
      kitSkill.id,
    ]);
    await expect(
      mcp.handleMethod(principal, "resources/read", { uri: kitUri })
    ).rejects.toMatchObject({
      code: "conflict",
      httpStatus: 409,
    });
    expect(registry.kitLease.getActiveLease("tenant-1", "agent-01", kitSkill.id)).toBeNull();

    deps.db.close();
  });
});
