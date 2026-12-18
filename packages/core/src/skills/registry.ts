/**
 * Scope-enforcing Skill Registry bridging built-ins, personal library,
 * SHA-256 digest verification, Paid Kit leases, and skill://agentsea/<slug>/SKILL.md URIs.
 * Spec: FR-mcp-gateway-003, BR-mcp-gateway-003, E-mcp-gateway-003.
 */

import {
  GatewayError,
  SCOPES,
  type Deps,
  type EntitlementProvider,
  type JsonObject,
  type Principal,
  type Scope,
  type SkillLeaseRecord,
  type SkillRecord,
  type SkillVersionRecord,
  type TenantId,
} from "../contracts.js";
import { seedBuiltins } from "./builtins.js";
import { createKitLease, type KitLeaseManager } from "./lease.js";
import {
  createSkillLibrary,
  verifySkillDigest,
  type CreateSkillInput,
  type DeleteSkillOptions,
  type SkillLibrary,
  type UpdateSkillInput,
} from "./library.js";

export const SKILL_URI_SCHEME = "skill://agentsea/";
export const SKILL_URI_FILENAME = "SKILL.md";

const SKILL_RESOURCE_URI_REGEX = /^skill:\/\/agentsea\/([a-z0-9][a-z0-9_-]{0,63})\/SKILL\.md$/;

export interface SkillRegistryPorts {
  readonly library?: SkillLibrary;
  readonly kitLease?: KitLeaseManager;
  readonly kitSkillsEnabled?: boolean;
  readonly kitSkillsLeaseSeconds?: number;
  readonly entitlementProvider?: EntitlementProvider;
}

export type SkillRegistryDeps = Deps & SkillRegistryPorts;

export interface SkillSummary {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly version: number;
  readonly sha256: string;
  readonly uri: string;
  readonly manifest: JsonObject;
  readonly enabled: boolean;
  readonly builtin: boolean;
  readonly kit: boolean;
  readonly kitId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface SkillListQuery {
  readonly cursor?: string;
  readonly limit?: number;
  readonly includeDisabled?: boolean;
  readonly includeKit?: boolean;
  readonly builtinOnly?: boolean;
  readonly personalOnly?: boolean;
}

export interface SkillListResult {
  readonly skills: SkillSummary[];
  readonly nextCursor?: string;
}

export interface SkillSearchInput {
  readonly query: string;
  readonly limit?: number;
  readonly includeUnavailableKit?: boolean;
}

export interface SkillSearchHit extends SkillSummary {
  readonly score: number;
}

export interface SkillSearchResult {
  readonly query: string;
  readonly skills: SkillSearchHit[];
  readonly total: number;
}

export interface SkillDetailResult {
  readonly skill: SkillRecord;
  readonly uri: string;
  readonly lease: SkillLeaseRecord | null;
}

export interface SkillResourceDescriptor {
  readonly uri: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: "text/markdown";
  readonly annotations: JsonObject;
}

export interface SkillResourceContent {
  readonly uri: string;
  readonly mimeType: "text/markdown";
  readonly text: string;
  readonly sha256: string;
  readonly version: number;
  readonly skillId: string;
  readonly slug: string;
  readonly leaseExpiresAt: number | null;
}

export interface SkillLeaseSummary {
  readonly skillId: string;
  readonly slug: string;
  readonly kit: boolean;
  readonly kitId: string | null;
  readonly leased: boolean;
  readonly reused: boolean;
  readonly lease: SkillLeaseRecord | null;
}

export interface SkillRegistry {
  readonly library: SkillLibrary;
  readonly kitLease: KitLeaseManager;
  listSkills(principal: Principal, query?: SkillListQuery): SkillListResult;
  listAvailableSkills(
    principal: Principal,
    query?: { cursor?: string; limit?: number }
  ): SkillListResult;
  searchSkills(principal: Principal, input: SkillSearchInput): SkillSearchResult;
  getSkill(
    principal: Principal,
    slugOrId: string,
    opts?: { allowDisabled?: boolean }
  ): Promise<SkillDetailResult>;
  readSkillResource(principal: Principal, uri: string): Promise<SkillResourceContent>;
  listSkillResources(principal: Principal): SkillResourceDescriptor[];
  acquireSkillLease(principal: Principal, slugOrId: string): Promise<SkillLeaseSummary>;
  listVersions(principal: Principal, slugOrId: string): SkillVersionRecord[];
  createSkill(principal: Principal, input: CreateSkillInput): SkillRecord;
  updateSkill(principal: Principal, slugOrId: string, input: UpdateSkillInput): SkillRecord;
  rollbackSkill(principal: Principal, slugOrId: string, targetVersionNum: number): SkillRecord;
  deleteSkill(principal: Principal, slugOrId: string, opts?: DeleteSkillOptions): void;
  revokeLeases(principal: Principal, opts?: { subject?: string; skillId?: string }): number;
  seedBuiltins(principal: Principal): SkillRecord[];
  seedBuiltinsForTenant(tenantId: TenantId): SkillRecord[];
}

export function buildSkillResourceUri(slug: string): string {
  return `${SKILL_URI_SCHEME}${slug}/${SKILL_URI_FILENAME}`;
}

export function tryParseSkillResourceUri(uri: string): { slug: string } | null {
  if (typeof uri !== "string") {
    return null;
  }
  const match = SKILL_RESOURCE_URI_REGEX.exec(uri);
  if (!match) {
    return null;
  }
  return { slug: match[1] };
}

export function parseSkillResourceUri(uri: string): { slug: string } {
  const parsed = tryParseSkillResourceUri(uri);
  if (!parsed) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Invalid skill resource URI '${uri}'. Expected format: skill://agentsea/<slug>/SKILL.md`,
      { details: { uri } }
    );
  }
  return parsed;
}

export function assertSkillScope(principal: Principal, requiredScope: Scope): void {
  if (!principal.scopes.includes(requiredScope)) {
    throw new GatewayError(
      "INSUFFICIENT_SCOPE",
      `Principal '${principal.subject}' lacks required scope '${requiredScope}'`,
      {
        details: {
          requiredScope,
          subject: principal.subject,
          tenantId: principal.tenantId,
        },
      }
    );
  }
}

function encodeCursor(offset: number): string {
  return Buffer.from(JSON.stringify({ o: offset }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string | undefined): number {
  if (cursor === undefined || cursor === "") {
    return 0;
  }
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      typeof (parsed as Record<string, unknown>)["o"] === "number"
    ) {
      const offset = (parsed as Record<string, number>)["o"];
      if (Number.isInteger(offset) && offset >= 0) {
        return offset;
      }
    }
  } catch {
    // Fall through to BAD_REQUEST error.
  }
  throw new GatewayError("BAD_REQUEST", "Invalid pagination cursor", {
    details: { field: "cursor" },
  });
}

function normalizeLimit(limit: number | undefined, defaultVal: number, maxVal: number): number {
  if (limit === undefined) {
    return defaultVal;
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > maxVal) {
    throw new GatewayError("BAD_REQUEST", `limit must be an integer between 1 and ${maxVal}`, {
      details: { field: "limit", limit },
    });
  }
  return limit;
}

function toSkillSummary(skill: SkillRecord): SkillSummary {
  return {
    id: skill.id,
    slug: skill.slug,
    name: skill.name,
    description: skill.description,
    version: skill.version,
    sha256: skill.sha256,
    uri: buildSkillResourceUri(skill.slug),
    manifest: skill.manifest,
    enabled: skill.enabled,
    builtin: skill.builtin,
    kit: skill.kit,
    kitId: skill.kitId ?? null,
    createdAt: skill.createdAt,
    updatedAt: skill.updatedAt,
  };
}

function extractManifestTags(manifest: JsonObject): string[] {
  const tags = manifest["tags"];
  if (!Array.isArray(tags)) {
    return [];
  }
  return tags.filter((item): item is string => typeof item === "string").map((s) => s.toLowerCase());
}

function scoreSkillMatch(skill: SkillRecord, rawQuery: string, terms: readonly string[]): number {
  const slugLower = skill.slug.toLowerCase();
  const nameLower = skill.name.toLowerCase();
  const descLower = skill.description.toLowerCase();
  const contentLower = skill.content.toLowerCase();
  const tags = extractManifestTags(skill.manifest);

  let score = 0;
  if (slugLower === rawQuery) {
    score += 100;
  } else if (slugLower.startsWith(rawQuery)) {
    score += 50;
  }
  if (nameLower === rawQuery) {
    score += 60;
  } else if (nameLower.includes(rawQuery)) {
    score += 25;
  }

  for (const term of terms) {
    if (slugLower.includes(term)) {
      score += 20;
    }
    if (nameLower.includes(term)) {
      score += 15;
    }
    if (tags.some((t) => t === term || t.includes(term))) {
      score += 12;
    }
    if (descLower.includes(term)) {
      score += 8;
    }
    if (contentLower.includes(term)) {
      score += 3;
    }
  }
  return score;
}

export function createSkillRegistry(deps: SkillRegistryDeps): SkillRegistry {
  const library = deps.library ?? createSkillLibrary(deps);
  const kitLease =
    deps.kitLease ??
    createKitLease({
      db: deps.db,
      clock: deps.clock,
      id: deps.id,
      kitSkillsEnabled: deps.kitSkillsEnabled ?? false,
      leaseSeconds: deps.kitSkillsLeaseSeconds,
      entitlementProvider: deps.entitlementProvider,
    });

  async function resolveAuthorizedSkill(
    principal: Principal,
    slugOrId: string,
    opts?: { allowDisabled?: boolean }
  ): Promise<{ skill: SkillRecord; lease: SkillLeaseRecord | null; reused: boolean }> {
    assertSkillScope(principal, SCOPES.SKILLS_READ);

    const skill = library.getSkill(principal.tenantId, slugOrId, { verifyDigest: false });
    if (!skill.enabled && !opts?.allowDisabled) {
      throw new GatewayError("NOT_FOUND", `Skill '${slugOrId}' not found`, {
        details: { skill: slugOrId },
      });
    }

    const leaseResult = await kitLease.acquireOrValidateLease(principal, skill);

    try {
      verifySkillDigest(skill);
    } catch (err) {
      if (leaseResult.lease && !leaseResult.reused) {
        kitLease.revokeLeases(principal.tenantId, principal.subject, skill.id);
      }
      throw err;
    }

    return {
      skill,
      lease: leaseResult.lease,
      reused: leaseResult.reused,
    };
  }

  function listPaged(principal: Principal, query: SkillListQuery = {}): SkillListResult {
    assertSkillScope(principal, SCOPES.SKILLS_READ);
    const limit = normalizeLimit(query.limit, 50, 200);
    const offset = decodeCursor(query.cursor);

    const rows = library.listSkills(principal.tenantId, {
      includeDisabled: query.includeDisabled ?? false,
      includeKit: query.includeKit ?? true,
      builtinOnly: query.builtinOnly,
      personalOnly: query.personalOnly,
      limit: limit + 1,
      offset,
    });

    const hasMore = rows.length > limit;
    const page = hasMore ? rows.slice(0, limit) : rows;
    return {
      skills: page.map(toSkillSummary),
      ...(hasMore ? { nextCursor: encodeCursor(offset + limit) } : {}),
    };
  }

  return {
    library,
    kitLease,

    listSkills(principal: Principal, query: SkillListQuery = {}): SkillListResult {
      return listPaged(principal, query);
    },

    listAvailableSkills(
      principal: Principal,
      query: { cursor?: string; limit?: number } = {}
    ): SkillListResult {
      return listPaged(principal, {
        cursor: query.cursor,
        limit: query.limit,
        includeDisabled: false,
        includeKit: kitLease.kitSkillsEnabled,
      });
    },

    searchSkills(principal: Principal, input: SkillSearchInput): SkillSearchResult {
      assertSkillScope(principal, SCOPES.SKILLS_READ);
      if (typeof input.query !== "string" || input.query.trim().length === 0) {
        throw new GatewayError("BAD_REQUEST", "Search query must be a non-empty string", {
          details: { field: "query" },
        });
      }
      const limit = normalizeLimit(input.limit, 20, 100);
      const rawQuery = input.query.trim().toLowerCase();
      const terms = rawQuery.split(/\s+/).filter((t) => t.length > 0);

      const candidates = library.listSkills(principal.tenantId, {
        includeDisabled: false,
        includeKit: input.includeUnavailableKit ? true : kitLease.kitSkillsEnabled,
      });

      const hits: SkillSearchHit[] = [];
      for (const skill of candidates) {
        const score = scoreSkillMatch(skill, rawQuery, terms);
        if (score > 0) {
          hits.push({
            ...toSkillSummary(skill),
            score,
          });
        }
      }

      hits.sort((a, b) => {
        if (b.score !== a.score) return b.score - a.score;
        if (a.builtin !== b.builtin) return a.builtin ? -1 : 1;
        return a.slug.localeCompare(b.slug);
      });

      return {
        query: input.query.trim(),
        skills: hits.slice(0, limit),
        total: hits.length,
      };
    },

    async getSkill(
      principal: Principal,
      slugOrId: string,
      opts?: { allowDisabled?: boolean }
    ): Promise<SkillDetailResult> {
      const { skill, lease } = await resolveAuthorizedSkill(principal, slugOrId, opts);
      return {
        skill,
        uri: buildSkillResourceUri(skill.slug),
        lease,
      };
    },

    async readSkillResource(principal: Principal, uri: string): Promise<SkillResourceContent> {
      assertSkillScope(principal, SCOPES.SKILLS_READ);
      const { slug } = parseSkillResourceUri(uri);
      const { skill, lease } = await resolveAuthorizedSkill(principal, slug);
      return {
        uri: buildSkillResourceUri(skill.slug),
        mimeType: "text/markdown",
        text: skill.content,
        sha256: skill.sha256,
        version: skill.version,
        skillId: skill.id,
        slug: skill.slug,
        leaseExpiresAt: lease ? lease.expiresAt : null,
      };
    },

    listSkillResources(principal: Principal): SkillResourceDescriptor[] {
      assertSkillScope(principal, SCOPES.SKILLS_READ);
      const records = library.listSkills(principal.tenantId, {
        includeDisabled: false,
        includeKit: kitLease.kitSkillsEnabled,
      });
      return records.map((skill) => ({
        uri: buildSkillResourceUri(skill.slug),
        name: skill.name,
        description: skill.description,
        mimeType: "text/markdown",
        annotations: {
          slug: skill.slug,
          version: skill.version,
          sha256: skill.sha256,
          builtin: skill.builtin,
          kit: skill.kit,
          kitId: skill.kitId ?? null,
        },
      }));
    },

    async acquireSkillLease(principal: Principal, slugOrId: string): Promise<SkillLeaseSummary> {
      const { skill, lease, reused } = await resolveAuthorizedSkill(principal, slugOrId);
      return {
        skillId: skill.id,
        slug: skill.slug,
        kit: skill.kit,
        kitId: skill.kitId ?? null,
        leased: lease !== null,
        reused,
        lease,
      };
    },

    listVersions(principal: Principal, slugOrId: string): SkillVersionRecord[] {
      assertSkillScope(principal, SCOPES.SKILLS_READ);
      return library.listVersions(principal.tenantId, slugOrId);
    },

    createSkill(principal: Principal, input: CreateSkillInput): SkillRecord {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      return library.createSkill(principal.tenantId, input);
    },

    updateSkill(principal: Principal, slugOrId: string, input: UpdateSkillInput): SkillRecord {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      return library.updateSkill(principal.tenantId, slugOrId, input);
    },

    rollbackSkill(principal: Principal, slugOrId: string, targetVersionNum: number): SkillRecord {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      return library.rollbackSkill(principal.tenantId, slugOrId, targetVersionNum);
    },

    deleteSkill(principal: Principal, slugOrId: string, opts?: DeleteSkillOptions): void {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      library.deleteSkill(principal.tenantId, slugOrId, opts);
    },

    revokeLeases(principal: Principal, opts?: { subject?: string; skillId?: string }): number {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      return kitLease.revokeLeases(principal.tenantId, opts?.subject, opts?.skillId);
    },

    seedBuiltins(principal: Principal): SkillRecord[] {
      assertSkillScope(principal, SCOPES.SKILLS_WRITE);
      return seedBuiltins(deps.db, principal.tenantId, deps.clock.now());
    },

    seedBuiltinsForTenant(tenantId: TenantId): SkillRecord[] {
      return seedBuiltins(deps.db, tenantId, deps.clock.now());
    },
  };
}
