/**
 * Per-tenant personal skill library with 3-version retention, atomic rollback,
 * and SHA-256 digest verification.
 * Spec: FR-mcp-gateway-003, BR-mcp-gateway-003.
 */

import {
  GatewayError,
  canonicalJson,
  sha256Hex,
  type Deps,
  type JsonObject,
  type SkillRecord,
  type SkillVersionRecord,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";

export const MAX_VERSIONS = 3;
export const SKILL_SLUG_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export interface CreateSkillInput {
  readonly slug: string;
  readonly name: string;
  readonly description?: string;
  readonly content: string;
  readonly manifest?: JsonObject;
  readonly enabled?: boolean;
  readonly builtin?: boolean;
  readonly kit?: boolean;
  readonly kitId?: string | null;
  readonly expectedSha256?: string;
}

export interface UpdateSkillInput {
  readonly name?: string;
  readonly description?: string;
  readonly content?: string;
  readonly manifest?: JsonObject;
  readonly enabled?: boolean;
  readonly kit?: boolean;
  readonly kitId?: string | null;
  readonly expectedSha256?: string;
}

export interface ListSkillsOptions {
  readonly includeDisabled?: boolean;
  readonly includeKit?: boolean;
  readonly builtinOnly?: boolean;
  readonly personalOnly?: boolean;
  readonly kitOnly?: boolean;
  readonly limit?: number;
  readonly offset?: number;
  readonly verifyDigest?: boolean;
}

export interface GetSkillOptions {
  readonly verifyDigest?: boolean;
}

export interface DeleteSkillOptions {
  readonly allowBuiltin?: boolean;
}

export interface SkillLibrary {
  createSkill(tenantId: TenantId, input: CreateSkillInput): SkillRecord;
  getSkill(tenantId: TenantId, slugOrId: string, opts?: GetSkillOptions): SkillRecord;
  listSkills(tenantId: TenantId, opts?: ListSkillsOptions): SkillRecord[];
  updateSkill(tenantId: TenantId, slugOrId: string, input: UpdateSkillInput): SkillRecord;
  deleteSkill(tenantId: TenantId, slugOrId: string, opts?: DeleteSkillOptions): void;
  listVersions(tenantId: TenantId, slugOrId: string): SkillVersionRecord[];
  rollbackSkill(tenantId: TenantId, slugOrId: string, targetVersionNum: number): SkillRecord;
  verifySkillDigest(
    skill: Pick<SkillRecord, "id" | "slug" | "content" | "sha256" | "manifest">
  ): string;
}

interface SkillRow {
  tenant_id: string;
  id: string;
  slug: string;
  name: string;
  description: string;
  version: number;
  content: string;
  sha256: string;
  manifest: string;
  enabled: number;
  builtin: number;
  kit: number;
  kit_id: string | null;
  created_at: number;
  updated_at: number;
}

interface SkillVersionRow {
  tenant_id: string;
  id: string;
  skill_id: string;
  version_num: number;
  content: string;
  sha256: string;
  manifest: string;
  created_at: number;
}

function parseJsonObject(raw: string, label: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new GatewayError("CONFLICT", `Stored ${label} is not valid JSON`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new GatewayError("CONFLICT", `Stored ${label} must be a JSON object`);
  }
  return parsed as JsonObject;
}

function mapSkillRow(row: SkillRow): SkillRecord {
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    slug: String(row.slug),
    name: String(row.name),
    description: String(row.description),
    version: Number(row.version),
    content: String(row.content),
    sha256: String(row.sha256),
    manifest: parseJsonObject(String(row.manifest), "skill manifest"),
    enabled: Number(row.enabled) === 1,
    builtin: Number(row.builtin) === 1,
    kit: Number(row.kit) === 1,
    kitId: row.kit_id === null || row.kit_id === undefined ? null : String(row.kit_id),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function mapSkillVersionRow(row: SkillVersionRow): SkillVersionRecord {
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    skillId: String(row.skill_id),
    versionNum: Number(row.version_num),
    content: String(row.content),
    sha256: String(row.sha256),
    manifest: parseJsonObject(String(row.manifest), "skill version manifest"),
    createdAt: Number(row.created_at),
  };
}

function assertTenantId(tenantId: TenantId): void {
  if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "tenantId must be a non-empty string");
  }
}

function assertValidSlug(slug: string): string {
  if (typeof slug !== "string" || !SKILL_SLUG_PATTERN.test(slug)) {
    throw new GatewayError(
      "BAD_REQUEST",
      "Skill slug must match /^[a-z0-9][a-z0-9_-]{0,63}$/",
      { details: { field: "slug" } }
    );
  }
  return slug;
}

function assertValidName(name: string): string {
  if (typeof name !== "string" || name.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Skill name must be a non-empty string", {
      details: { field: "name" },
    });
  }
  return name.trim();
}

function assertValidContent(content: string): string {
  if (typeof content !== "string" || content.length === 0) {
    throw new GatewayError("BAD_REQUEST", "Skill content must be a non-empty string", {
      details: { field: "content" },
    });
  }
  return content;
}

function assertValidManifest(manifest: JsonObject | undefined): JsonObject {
  if (manifest === undefined) {
    return {};
  }
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new GatewayError("BAD_REQUEST", "Skill manifest must be a JSON object", {
      details: { field: "manifest" },
    });
  }
  return manifest;
}

/**
 * Recomputes SHA-256 of skill content and verifies it matches stored digest
 * (and optional manifest.sha256 if present). Throws CONFLICT (409) on tamper/mismatch.
 */
export function verifySkillDigest(
  skill: Pick<SkillRecord, "id" | "slug" | "content" | "sha256" | "manifest">
): string {
  const actual = sha256Hex(skill.content);
  if (actual !== skill.sha256) {
    throw new GatewayError(
      "CONFLICT",
      `Skill digest mismatch for '${skill.slug}': content integrity verification failed`,
      {
        details: {
          skillId: skill.id,
          slug: skill.slug,
          expectedSha256: skill.sha256,
          actualSha256: actual,
        },
      }
    );
  }
  if (
    skill.manifest &&
    typeof skill.manifest["sha256"] === "string" &&
    skill.manifest["sha256"] !== actual
  ) {
    throw new GatewayError(
      "CONFLICT",
      `Skill manifest digest mismatch for '${skill.slug}': manifest integrity verification failed`,
      {
        details: {
          skillId: skill.id,
          slug: skill.slug,
          manifestSha256: skill.manifest["sha256"],
          actualSha256: actual,
        },
      }
    );
  }
  return actual;
}

/**
 * Verifies integrity of a stored SkillVersionRecord before restoring.
 */
export function verifySkillVersionDigest(version: SkillVersionRecord): string {
  const actual = sha256Hex(version.content);
  if (actual !== version.sha256) {
    throw new GatewayError(
      "CONFLICT",
      `Skill version ${version.versionNum} digest mismatch for skill '${version.skillId}'`,
      {
        details: {
          skillId: version.skillId,
          versionNum: version.versionNum,
          expectedSha256: version.sha256,
          actualSha256: actual,
        },
      }
    );
  }
  return actual;
}

export function createSkillLibrary(deps: Deps): SkillLibrary {
  const { db, clock, id: generateId } = deps;

  function findSkillRow(tenantId: TenantId, slugOrId: string): SkillRow | undefined {
    if (typeof slugOrId !== "string" || slugOrId.trim().length === 0) {
      return undefined;
    }
    return db.get<SkillRow>(
      `SELECT tenant_id, id, slug, name, description, version, content, sha256,
              manifest, enabled, builtin, kit, kit_id, created_at, updated_at
       FROM skills
       WHERE tenant_id = ? AND (id = ? OR slug = ?)
       LIMIT 1`,
      [tenantId, slugOrId, slugOrId]
    );
  }

  function requireSkill(tenantId: TenantId, slugOrId: string): SkillRecord {
    const row = findSkillRow(tenantId, slugOrId);
    if (!row) {
      throw new GatewayError("NOT_FOUND", `Skill '${slugOrId}' not found`, {
        details: { skill: slugOrId },
      });
    }
    return mapSkillRow(row);
  }

  function pruneVersions(tenantId: TenantId, skillId: string): void {
    db.run(
      `DELETE FROM skill_versions
       WHERE tenant_id = ?
         AND skill_id = ?
         AND version_num NOT IN (
           SELECT version_num
           FROM skill_versions
           WHERE tenant_id = ? AND skill_id = ?
           ORDER BY version_num DESC
           LIMIT ?
         )`,
      [tenantId, skillId, tenantId, skillId, MAX_VERSIONS]
    );
  }

  function recordVersionSnapshot(
    tenantId: TenantId,
    skillId: string,
    versionNum: number,
    content: string,
    digest: string,
    manifestJson: string,
    createdAt: number
  ): void {
    db.run(
      `INSERT INTO skill_versions (
        tenant_id, id, skill_id, version_num, content, sha256, manifest, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [tenantId, generateId(), skillId, versionNum, content, digest, manifestJson, createdAt]
    );
    pruneVersions(tenantId, skillId);
  }

  return {
    createSkill(tenantId: TenantId, input: CreateSkillInput): SkillRecord {
      assertTenantId(tenantId);
      const slug = assertValidSlug(input.slug);
      const name = assertValidName(input.name);
      const description = input.description !== undefined ? String(input.description) : "";
      const content = assertValidContent(input.content);
      const manifest = assertValidManifest(input.manifest);
      const enabled = input.enabled ?? true;
      const builtin = input.builtin ?? false;
      const kit = input.kit ?? false;
      const kitId = input.kitId ?? null;

      if (kit && (!kitId || kitId.trim().length === 0)) {
        throw new GatewayError("BAD_REQUEST", "Paid kit skill requires a non-empty kitId", {
          details: { field: "kitId" },
        });
      }

      const digest = sha256Hex(content);
      if (input.expectedSha256 !== undefined && input.expectedSha256 !== digest) {
        throw new GatewayError(
          "CONFLICT",
          `Provided expectedSha256 does not match computed content digest for '${slug}'`,
          {
            details: {
              slug,
              expectedSha256: input.expectedSha256,
              actualSha256: digest,
            },
          }
        );
      }
      if (typeof manifest["sha256"] === "string" && manifest["sha256"] !== digest) {
        throw new GatewayError(
          "CONFLICT",
          `Provided manifest.sha256 does not match computed content digest for '${slug}'`,
          {
            details: {
              slug,
              manifestSha256: manifest["sha256"],
              actualSha256: digest,
            },
          }
        );
      }

      const manifestJson = canonicalJson(manifest);
      const now = clock.now();
      const skillId = generateId();

      return db.transaction(() => {
        ensureTenant(db, tenantId, "free", now);

        const existing = db.get<{ id: string }>(
          `SELECT id FROM skills WHERE tenant_id = ? AND slug = ? LIMIT 1`,
          [tenantId, slug]
        );
        if (existing) {
          throw new GatewayError("CONFLICT", `Skill with slug '${slug}' already exists`, {
            details: { slug },
          });
        }

        db.run(
          `INSERT INTO skills (
            tenant_id, id, slug, name, description, version, content, sha256,
            manifest, enabled, builtin, kit, kit_id, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            tenantId,
            skillId,
            slug,
            name,
            description,
            content,
            digest,
            manifestJson,
            enabled ? 1 : 0,
            builtin ? 1 : 0,
            kit ? 1 : 0,
            kitId,
            now,
            now,
          ]
        );

        recordVersionSnapshot(tenantId, skillId, 1, content, digest, manifestJson, now);

        return requireSkill(tenantId, skillId);
      });
    },

    getSkill(tenantId: TenantId, slugOrId: string, opts?: GetSkillOptions): SkillRecord {
      assertTenantId(tenantId);
      const skill = requireSkill(tenantId, slugOrId);
      if (opts?.verifyDigest !== false) {
        verifySkillDigest(skill);
      }
      return skill;
    },

    listSkills(tenantId: TenantId, opts: ListSkillsOptions = {}): SkillRecord[] {
      assertTenantId(tenantId);
      const clauses: string[] = ["tenant_id = ?"];
      const params: Array<string | number> = [tenantId];

      if (!opts.includeDisabled) {
        clauses.push("enabled = 1");
      }
      if (opts.includeKit === false) {
        clauses.push("kit = 0");
      }
      if (opts.builtinOnly) {
        clauses.push("builtin = 1");
      }
      if (opts.personalOnly) {
        clauses.push("builtin = 0 AND kit = 0");
      }
      if (opts.kitOnly) {
        clauses.push("kit = 1");
      }

      let sql = `SELECT tenant_id, id, slug, name, description, version, content, sha256,
                        manifest, enabled, builtin, kit, kit_id, created_at, updated_at
                 FROM skills
                 WHERE ${clauses.join(" AND ")}
                 ORDER BY builtin DESC, slug ASC, id ASC`;

      if (opts.limit !== undefined) {
        const clampedLimit = Math.max(1, Math.min(200, Math.floor(opts.limit)));
        sql += " LIMIT ?";
        params.push(clampedLimit);
        if (opts.offset !== undefined && opts.offset > 0) {
          sql += " OFFSET ?";
          params.push(Math.floor(opts.offset));
        }
      }

      const rows = db.all<SkillRow>(sql, params);
      const records = rows.map(mapSkillRow);
      if (opts.verifyDigest) {
        for (const record of records) {
          verifySkillDigest(record);
        }
      }
      return records;
    },

    updateSkill(tenantId: TenantId, slugOrId: string, input: UpdateSkillInput): SkillRecord {
      assertTenantId(tenantId);
      const now = clock.now();

      return db.transaction(() => {
        const existing = requireSkill(tenantId, slugOrId);

        const nextName = input.name !== undefined ? assertValidName(input.name) : existing.name;
        const nextDescription =
          input.description !== undefined ? String(input.description) : existing.description;
        const nextContent =
          input.content !== undefined ? assertValidContent(input.content) : existing.content;
        const nextManifest =
          input.manifest !== undefined ? assertValidManifest(input.manifest) : existing.manifest;
        const nextEnabled = input.enabled !== undefined ? Boolean(input.enabled) : existing.enabled;
        const nextKit = input.kit !== undefined ? Boolean(input.kit) : existing.kit;
        const nextKitId = input.kitId !== undefined ? input.kitId : (existing.kitId ?? null);

        if (nextKit && (!nextKitId || nextKitId.trim().length === 0)) {
          throw new GatewayError("BAD_REQUEST", "Paid kit skill requires a non-empty kitId", {
            details: { field: "kitId" },
          });
        }

        const nextDigest = sha256Hex(nextContent);
        if (input.expectedSha256 !== undefined && input.expectedSha256 !== nextDigest) {
          throw new GatewayError(
            "CONFLICT",
            `Provided expectedSha256 does not match computed content digest for '${existing.slug}'`,
            {
              details: {
                skillId: existing.id,
                slug: existing.slug,
                expectedSha256: input.expectedSha256,
                actualSha256: nextDigest,
              },
            }
          );
        }

        const resolvedManifest: JsonObject =
          input.manifest === undefined && typeof nextManifest["sha256"] === "string"
            ? { ...nextManifest, sha256: nextDigest }
            : nextManifest;

        if (
          typeof resolvedManifest["sha256"] === "string" &&
          resolvedManifest["sha256"] !== nextDigest
        ) {
          throw new GatewayError(
            "CONFLICT",
            `Provided manifest.sha256 does not match computed content digest for '${existing.slug}'`,
            {
              details: {
                skillId: existing.id,
                slug: existing.slug,
                manifestSha256: resolvedManifest["sha256"],
                actualSha256: nextDigest,
              },
            }
          );
        }

        const nextVersion = existing.version + 1;
        const manifestJson = canonicalJson(resolvedManifest);

        db.run(
          `UPDATE skills
           SET name = ?, description = ?, version = ?, content = ?, sha256 = ?,
               manifest = ?, enabled = ?, kit = ?, kit_id = ?, updated_at = ?
           WHERE tenant_id = ? AND id = ?`,
          [
            nextName,
            nextDescription,
            nextVersion,
            nextContent,
            nextDigest,
            manifestJson,
            nextEnabled ? 1 : 0,
            nextKit ? 1 : 0,
            nextKitId,
            now,
            tenantId,
            existing.id,
          ]
        );

        recordVersionSnapshot(
          tenantId,
          existing.id,
          nextVersion,
          nextContent,
          nextDigest,
          manifestJson,
          now
        );

        return requireSkill(tenantId, existing.id);
      });
    },

    deleteSkill(tenantId: TenantId, slugOrId: string, opts: DeleteSkillOptions = {}): void {
      assertTenantId(tenantId);
      db.transaction(() => {
        const existing = requireSkill(tenantId, slugOrId);
        if (existing.builtin && !opts.allowBuiltin) {
          throw new GatewayError("CONFLICT", `Built-in skill '${existing.slug}' cannot be deleted`, {
            details: { skillId: existing.id, slug: existing.slug },
          });
        }
        db.run(`DELETE FROM skills WHERE tenant_id = ? AND id = ?`, [tenantId, existing.id]);
      });
    },

    listVersions(tenantId: TenantId, slugOrId: string): SkillVersionRecord[] {
      assertTenantId(tenantId);
      const existing = requireSkill(tenantId, slugOrId);
      const rows = db.all<SkillVersionRow>(
        `SELECT tenant_id, id, skill_id, version_num, content, sha256, manifest, created_at
         FROM skill_versions
         WHERE tenant_id = ? AND skill_id = ?
         ORDER BY version_num DESC`,
        [tenantId, existing.id]
      );
      return rows.map(mapSkillVersionRow);
    },

    rollbackSkill(tenantId: TenantId, slugOrId: string, targetVersionNum: number): SkillRecord {
      assertTenantId(tenantId);
      if (!Number.isInteger(targetVersionNum) || targetVersionNum <= 0) {
        throw new GatewayError("BAD_REQUEST", "targetVersionNum must be a positive integer", {
          details: { field: "targetVersionNum" },
        });
      }

      const now = clock.now();

      return db.transaction(() => {
        const existing = requireSkill(tenantId, slugOrId);
        const versionRow = db.get<SkillVersionRow>(
          `SELECT tenant_id, id, skill_id, version_num, content, sha256, manifest, created_at
           FROM skill_versions
           WHERE tenant_id = ? AND skill_id = ? AND version_num = ?
           LIMIT 1`,
          [tenantId, existing.id, targetVersionNum]
        );

        if (!versionRow) {
          throw new GatewayError(
            "NOT_FOUND",
            `Version ${targetVersionNum} not found for skill '${existing.slug}'`,
            {
              details: {
                skillId: existing.id,
                slug: existing.slug,
                targetVersionNum,
              },
            }
          );
        }

        const target = mapSkillVersionRow(versionRow);
        verifySkillVersionDigest(target);

        const nextVersion = existing.version + 1;
        const manifestJson = canonicalJson(target.manifest);

        db.run(
          `UPDATE skills
           SET version = ?, content = ?, sha256 = ?, manifest = ?, updated_at = ?
           WHERE tenant_id = ? AND id = ?`,
          [
            nextVersion,
            target.content,
            target.sha256,
            manifestJson,
            now,
            tenantId,
            existing.id,
          ]
        );

        recordVersionSnapshot(
          tenantId,
          existing.id,
          nextVersion,
          target.content,
          target.sha256,
          manifestJson,
          now
        );

        return requireSkill(tenantId, existing.id);
      });
    },

    verifySkillDigest,
  };
}
