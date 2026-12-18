/**
 * Paid Skill Kit entitlement lease manager (900s default TTL, tenant & subject bound).
 * Spec: FR-mcp-gateway-003, BR-mcp-gateway-003 (@policy skills.digest_and_lease), E-mcp-gateway-003.
 */

import {
  GatewayError,
  KIT_SKILLS_DEFAULT_LEASE_SECONDS,
  type Deps,
  type EntitlementProvider,
  type Principal,
  type SkillLeaseRecord,
  type SkillRecord,
  type TenantId,
} from "../contracts.js";

export interface KitLeasePorts {
  readonly kitSkillsEnabled: boolean;
  readonly leaseSeconds?: number;
  readonly entitlementProvider?: EntitlementProvider;
}

export type KitLeaseDeps = Deps & KitLeasePorts;

export interface LeaseCheckResult {
  readonly allowed: true;
  readonly requiresLease: boolean;
  readonly reused: boolean;
  readonly lease: SkillLeaseRecord | null;
}

export interface KitLeaseManager {
  readonly kitSkillsEnabled: boolean;
  readonly leaseSeconds: number;
  acquireOrValidateLease(principal: Principal, skill: SkillRecord): Promise<LeaseCheckResult>;
  getActiveLease(tenantId: TenantId, subject: string, skillId: string): SkillLeaseRecord | null;
  listActiveLeases(tenantId: TenantId, subject?: string): SkillLeaseRecord[];
  revokeLeases(tenantId: TenantId, subject?: string, skillId?: string): number;
  pruneExpiredLeases(tenantId?: TenantId): number;
}

interface SkillLeaseRow {
  tenant_id: string;
  id: string;
  skill_id: string;
  subject: string;
  expires_at: number;
  created_at: number;
}

const DENY_ALL_ENTITLEMENT_PROVIDER: EntitlementProvider = {
  async checkKitAccess() {
    return {
      entitled: false,
      reason: "No Paid Skill Kit entitlement provider configured",
    };
  },
};

function mapLeaseRow(row: SkillLeaseRow): SkillLeaseRecord {
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    skillId: String(row.skill_id),
    subject: String(row.subject),
    expiresAt: Number(row.expires_at),
    createdAt: Number(row.created_at),
  };
}

export function createKitLease(deps: KitLeaseDeps): KitLeaseManager {
  const { db, clock, id: generateId, kitSkillsEnabled } = deps;
  const leaseSeconds = deps.leaseSeconds ?? KIT_SKILLS_DEFAULT_LEASE_SECONDS;
  if (!Number.isInteger(leaseSeconds) || leaseSeconds <= 0) {
    throw new GatewayError("BAD_REQUEST", "leaseSeconds must be a positive integer", {
      details: { leaseSeconds },
    });
  }

  const entitlementProvider = deps.entitlementProvider ?? DENY_ALL_ENTITLEMENT_PROVIDER;

  function findActiveLease(
    tenantId: TenantId,
    subject: string,
    skillId: string,
    nowMs: number
  ): SkillLeaseRecord | null {
    const row = db.get<SkillLeaseRow>(
      `SELECT tenant_id, id, skill_id, subject, expires_at, created_at
       FROM skill_leases
       WHERE tenant_id = ?
         AND skill_id = ?
         AND subject = ?
         AND expires_at > ?
       ORDER BY expires_at DESC
       LIMIT 1`,
      [tenantId, skillId, subject, nowMs]
    );
    return row ? mapLeaseRow(row) : null;
  }

  function revokeLeases(tenantId: TenantId, subject?: string, skillId?: string): number {
    if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
      throw new GatewayError("BAD_REQUEST", "tenantId must be a non-empty string");
    }
    const clauses: string[] = ["tenant_id = ?"];
    const params: string[] = [tenantId];

    if (subject !== undefined) {
      clauses.push("subject = ?");
      params.push(subject);
    }
    if (skillId !== undefined) {
      clauses.push("skill_id = ?");
      params.push(skillId);
    }

    const res = db.run(`DELETE FROM skill_leases WHERE ${clauses.join(" AND ")}`, params);
    return res.changes;
  }

  return {
    kitSkillsEnabled,
    leaseSeconds,

    async acquireOrValidateLease(
      principal: Principal,
      skill: SkillRecord
    ): Promise<LeaseCheckResult> {
      if (skill.tenantId !== principal.tenantId) {
        throw new GatewayError("NOT_FOUND", `Skill '${skill.slug}' not found`, {
          details: { skill: skill.slug },
        });
      }

      if (!skill.kit) {
        return {
          allowed: true,
          requiresLease: false,
          reused: false,
          lease: null,
        };
      }

      if (!kitSkillsEnabled) {
        throw new GatewayError(
          "INSUFFICIENT_SCOPE",
          `Paid Skill Kits are disabled; cannot access kit skill '${skill.slug}'`,
          {
            details: {
              skillId: skill.id,
              slug: skill.slug,
              kitId: skill.kitId ?? null,
              reason: "kit_skills_disabled",
            },
          }
        );
      }

      if (!skill.kitId || skill.kitId.trim().length === 0) {
        throw new GatewayError(
          "INSUFFICIENT_SCOPE",
          `Paid Skill Kit '${skill.slug}' is missing a valid kitId`,
          {
            details: {
              skillId: skill.id,
              slug: skill.slug,
              reason: "missing_kit_id",
            },
          }
        );
      }

      const now = clock.now();
      const existing = findActiveLease(principal.tenantId, principal.subject, skill.id, now);
      if (existing) {
        return {
          allowed: true,
          requiresLease: true,
          reused: true,
          lease: existing,
        };
      }

      // Check entitlement outside any SQLite transaction.
      let entitlement: { entitled: boolean; reason?: string };
      try {
        entitlement = await entitlementProvider.checkKitAccess({
          tenantId: principal.tenantId,
          subject: principal.subject,
          kitId: skill.kitId,
          plan: principal.plan,
        });
      } catch (err) {
        revokeLeases(principal.tenantId, principal.subject, skill.id);
        if (err instanceof GatewayError) {
          throw err;
        }
        throw new GatewayError(
          "INSUFFICIENT_SCOPE",
          `Paid Skill Kit entitlement check failed for '${skill.kitId}'`,
          {
            details: {
              skillId: skill.id,
              slug: skill.slug,
              kitId: skill.kitId,
              reason: "entitlement_provider_error",
            },
          }
        );
      }

      if (!entitlement.entitled) {
        revokeLeases(principal.tenantId, principal.subject, skill.id);
        throw new GatewayError(
          "INSUFFICIENT_SCOPE",
          entitlement.reason ?? `Account is not entitled to Paid Skill Kit '${skill.kitId}'`,
          {
            details: {
              skillId: skill.id,
              slug: skill.slug,
              kitId: skill.kitId,
              reason: entitlement.reason ?? "entitlement_denied",
            },
          }
        );
      }

      const issuedAt = clock.now();
      const expiresAt = issuedAt + leaseSeconds * 1000;
      const leaseId = generateId();

      const lease = db.transaction(() => {
        // Remove stale expired leases for this (tenant, skill, subject).
        db.run(
          `DELETE FROM skill_leases
           WHERE tenant_id = ? AND skill_id = ? AND subject = ? AND expires_at <= ?`,
          [principal.tenantId, skill.id, principal.subject, issuedAt]
        );

        db.run(
          `INSERT INTO skill_leases (
            tenant_id, id, skill_id, subject, expires_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?)`,
          [principal.tenantId, leaseId, skill.id, principal.subject, expiresAt, issuedAt]
        );

        return {
          tenantId: principal.tenantId,
          id: leaseId,
          skillId: skill.id,
          subject: principal.subject,
          expiresAt,
          createdAt: issuedAt,
        } satisfies SkillLeaseRecord;
      });

      return {
        allowed: true,
        requiresLease: true,
        reused: false,
        lease,
      };
    },

    getActiveLease(tenantId: TenantId, subject: string, skillId: string): SkillLeaseRecord | null {
      return findActiveLease(tenantId, subject, skillId, clock.now());
    },

    listActiveLeases(tenantId: TenantId, subject?: string): SkillLeaseRecord[] {
      const now = clock.now();
      const clauses = ["tenant_id = ?", "expires_at > ?"];
      const params: Array<string | number> = [tenantId, now];

      if (subject !== undefined) {
        clauses.push("subject = ?");
        params.push(subject);
      }

      const rows = db.all<SkillLeaseRow>(
        `SELECT tenant_id, id, skill_id, subject, expires_at, created_at
         FROM skill_leases
         WHERE ${clauses.join(" AND ")}
         ORDER BY expires_at DESC, id ASC`,
        params
      );
      return rows.map(mapLeaseRow);
    },

    revokeLeases,

    pruneExpiredLeases(tenantId?: TenantId): number {
      const now = clock.now();
      if (tenantId !== undefined) {
        return db.run(
          `DELETE FROM skill_leases WHERE tenant_id = ? AND expires_at <= ?`,
          [tenantId, now]
        ).changes;
      }
      return db.run(`DELETE FROM skill_leases WHERE expires_at <= ?`, [now]).changes;
    },
  };
}
