import { describe, expect, it } from "vitest";
import {
  GatewayError,
  createUuidV7,
  sha256Hex,
  type Clock,
  type Deps,
} from "../src/contracts.js";
import { createSqliteDb } from "../src/store/sqlite.js";
import {
  BUILTIN_AGENTSEA_SKILLS,
  MAX_VERSIONS,
  createBuiltins,
  createSkillLibrary,
  seedBuiltins,
  verifySkillDigest,
} from "../src/skills/index.js";

function createTestDeps(initialTime = 1_700_000_000_000): {
  deps: Deps;
  advance: (ms: number) => void;
  setTime: (ms: number) => void;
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
    advance: (ms: number) => {
      now += ms;
    },
    setTime: (ms: number) => {
      now = ms;
    },
  };
}

describe("W04 — Built-in AgentSea Skills & Personal Library (3-Version Rollback)", () => {
  it("exposes at least 4 deterministic AgentSea built-in skills with verified SHA-256 digests", () => {
    const builtins = createBuiltins();
    expect(BUILTIN_AGENTSEA_SKILLS.length).toBeGreaterThanOrEqual(4);
    expect(builtins.listSpecs().length).toBe(BUILTIN_AGENTSEA_SKILLS.length);

    const slugs = new Set<string>();
    for (const spec of BUILTIN_AGENTSEA_SKILLS) {
      expect(spec.slug).toMatch(/^agentsea-/);
      expect(slugs.has(spec.slug)).toBe(false);
      slugs.add(spec.slug);
      expect(spec.content.trim().length).toBeGreaterThan(100);
      expect(spec.sha256).toBe(sha256Hex(spec.content));
      expect(builtins.verifySpecDigest(spec)).toBe(true);
      expect(spec.manifest["uri"]).toBe(`skill://agentsea/${spec.slug}/SKILL.md`);
      expect(spec.manifest["author"]).toBe("AgentSea");
      expect(spec.kit).toBe(false);
    }

    expect(builtins.getSpec("agentsea-mcp-quickstart")?.slug).toBe("agentsea-mcp-quickstart");
    expect(builtins.getSpec("agentsea-security-checklist")?.slug).toBe("agentsea-security-checklist");
    expect(builtins.getSpec("agentsea-vietnamese-copy-guard")?.slug).toBe(
      "agentsea-vietnamese-copy-guard"
    );
    expect(builtins.getSpec("agentsea-incident-triage")?.slug).toBe("agentsea-incident-triage");
  });

  it("seeds built-in skills idempotently per tenant without duplicating rows or versions", () => {
    const { deps, advance } = createTestDeps(1_700_000_000_000);
    const first = seedBuiltins(deps.db, "tenant-a", deps.clock.now());
    expect(first).toHaveLength(BUILTIN_AGENTSEA_SKILLS.length);

    advance(60_000);
    const second = seedBuiltins(deps.db, "tenant-a", deps.clock.now());
    expect(second).toHaveLength(BUILTIN_AGENTSEA_SKILLS.length);
    expect(second.map((s) => s.createdAt)).toEqual(first.map((s) => s.createdAt));

    const versionRows = deps.db.all<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM skill_versions WHERE tenant_id = ?`,
      ["tenant-a"]
    );
    expect(Number(versionRows[0]?.cnt)).toBe(BUILTIN_AGENTSEA_SKILLS.length);

    // Seed another tenant via createBuiltins factory
    const builtins = createBuiltins({ db: deps.db, clock: deps.clock });
    const tenantB = builtins.seed("tenant-b");
    expect(tenantB).toHaveLength(BUILTIN_AGENTSEA_SKILLS.length);
    expect(tenantB.every((s) => s.tenantId === "tenant-b")).toBe(true);

    deps.db.close();
  });

  it("retains strictly the latest 3 versions after creation + 5 updates and rolls back atomically", () => {
    const { deps, advance } = createTestDeps(1_700_000_000_000);
    const library = createSkillLibrary(deps);
    expect(MAX_VERSIONS).toBe(3);

    // Version 1
    const v1 = library.createSkill("tenant-a", {
      slug: "release-notes-helper",
      name: "Release Notes Helper",
      description: "Drafts structured AgentSea release notes",
      content: "# Release Notes v1\nInitial content.",
      manifest: { tags: ["release", "v1"], rev: 1 },
    });
    expect(v1.version).toBe(1);
    expect(v1.sha256).toBe(sha256Hex("# Release Notes v1\nInitial content."));

    // 5 sequential updates -> versions 2, 3, 4, 5, 6
    for (let step = 2; step <= 6; step += 1) {
      advance(1_000);
      const updated = library.updateSkill("tenant-a", "release-notes-helper", {
        content: `# Release Notes v${step}\nUpdated iteration ${step}.`,
        manifest: { tags: ["release", `v${step}`], rev: step },
      });
      expect(updated.version).toBe(step);
      expect(updated.sha256).toBe(
        sha256Hex(`# Release Notes v${step}\nUpdated iteration ${step}.`)
      );
    }

    // Strictly latest 3 versions retained: [6, 5, 4]
    const retained = library.listVersions("tenant-a", "release-notes-helper");
    expect(retained).toHaveLength(3);
    expect(retained.map((v) => v.versionNum)).toEqual([6, 5, 4]);

    // Pruned versions 1, 2, 3 must throw 404 NOT_FOUND on rollback
    for (const prunedVersion of [1, 2, 3]) {
      try {
        library.rollbackSkill("tenant-a", "release-notes-helper", prunedVersion);
        expect.unreachable(`Expected NOT_FOUND for pruned version ${prunedVersion}`);
      } catch (err) {
        expect(err).toBeInstanceOf(GatewayError);
        const gwErr = err as GatewayError;
        expect(gwErr.code).toBe("not_found");
        expect(gwErr.httpStatus).toBe(404);
      }
    }

    // Rollback to retained version 4 creates version 7 with v4 content/manifest/sha256
    advance(1_000);
    const rolledBack = library.rollbackSkill("tenant-a", "release-notes-helper", 4);
    expect(rolledBack.version).toBe(7);
    expect(rolledBack.content).toBe("# Release Notes v4\nUpdated iteration 4.");
    expect(rolledBack.sha256).toBe(sha256Hex("# Release Notes v4\nUpdated iteration 4."));
    expect(rolledBack.manifest).toEqual({ tags: ["release", "v4"], rev: 4 });

    // Stored versions still capped strictly at 3: [7, 6, 5]
    const afterRollback = library.listVersions("tenant-a", "release-notes-helper");
    expect(afterRollback).toHaveLength(3);
    expect(afterRollback.map((v) => v.versionNum)).toEqual([7, 6, 5]);

    // Missing future version throws 404 NOT_FOUND
    expect(() => library.rollbackSkill("tenant-a", "release-notes-helper", 99)).toThrowError(
      GatewayError
    );

    deps.db.close();
  });

  it("detects content and manifest SHA-256 tampering with 409 CONFLICT", () => {
    const { deps } = createTestDeps();
    const library = createSkillLibrary(deps);

    const created = library.createSkill("tenant-a", {
      slug: "audit-guide",
      name: "Audit Guide",
      content: "# Audit Guide\nTrusted instructions.",
      manifest: { owner: "secops" },
    });
    expect(verifySkillDigest(created)).toBe(created.sha256);

    // Tamper content directly in SQLite without updating sha256
    deps.db.run(`UPDATE skills SET content = ? WHERE tenant_id = ? AND id = ?`, [
      "# Audit Guide\nINJECTED TAMPERED PAYLOAD",
      "tenant-a",
      created.id,
    ]);

    try {
      library.getSkill("tenant-a", "audit-guide");
      expect.unreachable("Expected CONFLICT on tampered skill digest");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const gwErr = err as GatewayError;
      expect(gwErr.code).toBe("conflict");
      expect(gwErr.httpStatus).toBe(409);
    }

    // Direct verifySkillDigest also rejects tampered copy
    expect(() =>
      verifySkillDigest({
        ...created,
        content: "# Audit Guide\nMutated in memory",
      })
    ).toThrowError(GatewayError);

    // Tampered manifest.sha256 also throws CONFLICT
    expect(() =>
      verifySkillDigest({
        ...created,
        manifest: { sha256: "0".repeat(64) },
      })
    ).toThrowError(GatewayError);

    // Rollback atomically aborts if version snapshot is tampered in SQLite
    deps.db.run(`UPDATE skills SET content = ? WHERE tenant_id = ? AND id = ?`, [
      created.content,
      "tenant-a",
      created.id,
    ]);
    deps.db.run(
      `UPDATE skill_versions SET content = ? WHERE tenant_id = ? AND skill_id = ? AND version_num = 1`,
      ["corrupted snapshot", "tenant-a", created.id]
    );

    try {
      library.rollbackSkill("tenant-a", created.id, 1);
      expect.unreachable("Expected CONFLICT when target version snapshot is corrupted");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(409);
    }

    // Original skill row remains unchanged at version 1 after failed rollback transaction
    const untouched = library.getSkill("tenant-a", created.id);
    expect(untouched.version).toBe(1);
    expect(untouched.content).toBe(created.content);

    deps.db.close();
  });

  it("enforces strict cross-tenant isolation returning 404 NOT_FOUND on all operations", () => {
    const { deps } = createTestDeps();
    const library = createSkillLibrary(deps);

    const skillA = library.createSkill("tenant-a", {
      slug: "private-playbook",
      name: "Tenant A Private Playbook",
      content: "# Private A\nConfidential workflow.",
    });

    // Tenant B sees empty list
    expect(library.listSkills("tenant-b")).toEqual([]);

    // Tenant B cannot read by slug or by exact UUID id -> 404 NOT_FOUND
    for (const lookup of [skillA.slug, skillA.id]) {
      try {
        library.getSkill("tenant-b", lookup);
        expect.unreachable("Expected 404 for cross-tenant lookup");
      } catch (err) {
        expect(err).toBeInstanceOf(GatewayError);
        expect((err as GatewayError).code).toBe("not_found");
        expect((err as GatewayError).httpStatus).toBe(404);
      }
    }

    // Tenant B cannot update, list versions, rollback, or delete Tenant A's skill
    expect(() =>
      library.updateSkill("tenant-b", skillA.id, { content: "# Hijacked" })
    ).toThrowError(GatewayError);
    expect(() => library.listVersions("tenant-b", skillA.id)).toThrowError(GatewayError);
    expect(() => library.rollbackSkill("tenant-b", skillA.id, 1)).toThrowError(GatewayError);
    expect(() => library.deleteSkill("tenant-b", skillA.id)).toThrowError(GatewayError);

    // Tenant B can create its own skill with the same slug independently
    const skillB = library.createSkill("tenant-b", {
      slug: "private-playbook",
      name: "Tenant B Private Playbook",
      content: "# Private B\nIndependent content.",
    });
    expect(skillB.tenantId).toBe("tenant-b");
    expect(skillB.id).not.toBe(skillA.id);
    expect(library.getSkill("tenant-a", "private-playbook").content).toContain("Private A");
    expect(library.getSkill("tenant-b", "private-playbook").content).toContain("Private B");

    // Delete personal skill cascades versions; built-in deletion blocked by default
    library.deleteSkill("tenant-b", skillB.id);
    expect(() => library.getSkill("tenant-b", skillB.id)).toThrowError(GatewayError);

    seedBuiltins(deps.db, "tenant-a", deps.clock.now());
    try {
      library.deleteSkill("tenant-a", "agentsea-mcp-quickstart");
      expect.unreachable("Expected CONFLICT when deleting built-in skill");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(409);
    }

    deps.db.close();
  });
});
