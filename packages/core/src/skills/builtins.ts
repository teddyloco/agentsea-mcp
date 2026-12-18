/**
 * Deterministic built-in AgentSea skills and idempotent SQLite seeding.
 * Spec: FR-mcp-gateway-003, BR-mcp-gateway-003.
 */

import {
  canonicalJson,
  defaultClock,
  sha256Hex,
  type Clock,
  type Db,
  type JsonObject,
  type SkillRecord,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";

export interface BuiltinSkillSpec {
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly version: number;
  readonly content: string;
  readonly sha256: string;
  readonly manifest: JsonObject;
  readonly kit: boolean;
  readonly kitId: string | null;
}

export interface BuiltinsPorts {
  readonly db?: Db;
  readonly clock?: Clock;
  readonly specs?: readonly BuiltinSkillSpec[];
}

export interface BuiltinsCatalog {
  readonly specs: readonly BuiltinSkillSpec[];
  listSpecs(): readonly BuiltinSkillSpec[];
  getSpec(slug: string): BuiltinSkillSpec | undefined;
  verifySpecDigest(spec: BuiltinSkillSpec): boolean;
  seed(tenantId: TenantId, dbOverride?: Db, nowOverride?: number): SkillRecord[];
}

interface BuiltinSkillRow {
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

export function builtinSkillId(slug: string): string {
  return `builtin:${slug}`;
}

function defineBuiltinSkill(input: {
  slug: string;
  name: string;
  description: string;
  category: string;
  tags: readonly string[];
  content: string;
}): BuiltinSkillSpec {
  const sha256 = sha256Hex(input.content);
  const manifest: JsonObject = {
    schemaVersion: "1.0",
    author: "AgentSea",
    license: "Apache-2.0",
    category: input.category,
    tags: [...input.tags],
    uri: `skill://agentsea/${input.slug}/SKILL.md`,
    entryFile: "SKILL.md",
    digestAlgorithm: "sha256",
  };
  return Object.freeze({
    slug: input.slug,
    name: input.name,
    description: input.description,
    version: 1,
    content: input.content,
    sha256,
    manifest,
    kit: false,
    kitId: null,
  });
}

const QUICKSTART_MD = `# AgentSea MCP Gateway Quickstart

## Overview
Connect MCP-compatible clients to \`https://mcp.agentsea.space\` (Hosted Mode B) or a local loopback instance (Personal Mode A) using Streamable HTTP at \`POST /mcp\`.

## Step 1: Verify Capabilities
1. Send \`GET /healthz\` and confirm \`200 { "status": "ok" }\`.
2. Send \`GET /api/v1/capabilities\` to inspect active \`authMode\`, supported MCP protocol versions, and Paid Skill Kit flags.
3. Send \`GET /llms.txt\` for machine-readable integration instructions.

## Step 2: Authenticate Requests
- **Personal Mode A (\`AUTH_MODE=personal\`):** Send \`Authorization: Bearer <PERSONAL_ACCESS_TOKEN>\`.
- **Hosted Mode B (\`AUTH_MODE=required\`):** Acquire an OAuth 2.1 access token issued for the configured \`OAUTH_AUDIENCE\` with least-privilege scopes (\`skills:read\`, \`mcp:invoke\`).
- Never pass tokens in URL query parameters.

## Step 3: Discover & Read Skills
1. Call \`skills/list\` (or compatibility tool \`skills_list_available\`) with scope \`skills:read\`.
2. Search by topic using \`skills_search\`.
3. Read verified Markdown instructions via \`resources/read\` with \`skill://agentsea/<slug>/SKILL.md\` or \`skills_read\`.
4. Confirm every skill read completes SHA-256 digest verification before following instructions.

## Step 4: Respect Upstream Quarantine
- New or modified upstream tools enter \`quarantined\` state until an operator approves the new SHA-256 fingerprint.
- Non-read-only tool invocations require a single-use approval bound to \`(toolDigest, requestHash)\`.
`;

const SECURITY_CHECKLIST_MD = `# AgentSea Security & Governance Checklist

## 1. Tenant Isolation
- Derive \`tenantId\` strictly from the verified \`Principal\`; never trust client-supplied tenant headers.
- Ensure cross-tenant lookups return \`404 not_found\` without leaking resource existence.

## 2. Scope & Separation of Duties
- Require \`skills:read\` for all skill discovery, read, and resource operations (\`E-mcp-gateway-003\`).
- Require \`skills:write\` for personal skill library creation, update, deletion, and version rollback.
- Enforce Separation of Duties (\`E-mcp-gateway-002\`): reject write requests when a token holds both \`mcp:manage\` and \`mcp:invoke\`.

## 3. Skill Integrity & Paid Kit Leases
- Verify \`sha256(content)\` against the stored manifest digest on every read; abort with \`409 conflict\` on any mismatch.
- Bind Paid Skill Kit leases to \`(tenantId, skillId, subject)\` with a \`900s\` TTL and re-check entitlement upon expiration or revocation.

## 4. Secret Vault & Network Egress
- Seal upstream credentials and webhook secrets using AES-256-GCM with unique 96-bit nonces and tenant-bound AAD.
- Block SSRF targets including RFC1918 private networks, loopback, link-local, and cloud metadata endpoints (\`E-mcp-gateway-004\`).

## 5. Tool Quarantine & Single-Use Approvals
- Recompute canonical SHA-256 tool fingerprints on every upstream sync; quarantine any drift (\`E-mcp-gateway-005\`).
- Consume approvals atomically inside a \`BEGIN IMMEDIATE\` SQLite transaction so replay attempts execute zero upstream calls.
`;

const VIETNAMESE_COPY_GUARD_MD = `# AgentSea Vietnamese Copy & Brand Hygiene Guard

## 1. Diacritic & Clarity Rules
- Write Vietnamese UI copy and operational notices with complete, accurate diacritics.
- Use natural technical Vietnamese while preserving protocol names, HTTP status codes, JSON keys, and CLI commands verbatim.
- Keep user-facing error messages concise and pair every error code (\`E-mcp-gateway-001..008\`) with a concrete recovery step.

## 2. AgentSea Brand Consistency
- Use the official **AgentSea** name, \`AS\` monogram, \`--ags-*\` CSS custom properties, and \`https://mcp.agentsea.space\` origin.
- Ship zero external CDN dependencies and zero unrelated third-party brand names in console assets or built-in templates.

## 3. Evidence & Safety Discipline
- Distinguish verified metrics from unmeasured estimates; never fabricate quota numbers when \`ags-gateway-shield\` is unavailable.
- Never include plaintext tokens, vault ciphertexts, or raw session cookies inside user-visible text, audit logs, or CSV exports.
- Prefix spreadsheet-sensitive characters (\`=\`, \`+\`, \`-\`, \`@\`) when exporting tabular diagnostics to CSV.
`;

const INCIDENT_TRIAGE_MD = `# AgentSea Gateway Incident Triage Runbook

## 1. Classify the Error Code
| Spec ID | HTTP | Immediate Check |
|---|---|---|
| \`E-mcp-gateway-001\` | \`401\` | Inspect OAuth JWKS reachability, \`iss\`/\`aud\`, or PAT SHA-256 hash. |
| \`E-mcp-gateway-002\` | \`403\` | Confirm admin console tokens omit \`mcp:invoke\`. |
| \`E-mcp-gateway-003\` | \`403\` | Check missing \`skills:read\`/\`skills:write\` scope or expired 900s Kit lease. |
| \`E-mcp-gateway-004\` | \`400\` | Review rejected upstream/webhook URL against SSRF egress rules. |
| \`E-mcp-gateway-005\` | \`409\` | Compare old vs. new canonical tool schema before approving drift. |
| \`E-mcp-gateway-006\` | \`413\` | Enforce 4 MiB MCP / 64 KiB REST payload limits or offload to Artifacts. |
| \`E-mcp-gateway-007\` | \`429\` | Inspect tenant \`quota_usage\` bucket and honor \`Retry-After\`. |
| \`E-mcp-gateway-008\` | \`400\` | Review JSON Pointer validation issues and unsafe regex patterns. |

## 2. Contain Skill & Entitlement Incidents
1. If a personal skill update introduces a regression, list recent snapshots (up to 3 retained versions) and run atomic \`rollbackSkill\`.
2. If a skill digest mismatch (\`409\`) occurs, treat the record as tampered and inspect SQLite integrity plus audit trails before restoring.
3. If a Paid Skill Kit entitlement is revoked, execute \`revokeLeases(tenantId, subject, skillId)\` immediately to invalidate cached 900s leases.

## 3. Inspect Observability
- Query \`audit_events\` and \`trace_spans\` by \`traceId\` within the affected \`tenantId\`.
- Check \`shield_quota_status\` (read-only) to confirm whether upstream quota pressure is external to Gateway tier limits.
- Resolve open \`attention_items\` only after verifying recovery with health and smoke checks.
`;

export const BUILTIN_AGENTSEA_SKILLS: readonly BuiltinSkillSpec[] = Object.freeze([
  defineBuiltinSkill({
    slug: "agentsea-mcp-quickstart",
    name: "AgentSea MCP Gateway Quickstart",
    description:
      "Step-by-step setup guide for connecting MCP clients to AgentSea MCP Gateway in Personal or Hosted mode.",
    category: "onboarding",
    tags: ["agentsea", "mcp", "quickstart", "streamable-http", "setup"],
    content: QUICKSTART_MD,
  }),
  defineBuiltinSkill({
    slug: "agentsea-security-checklist",
    name: "AgentSea Security & Governance Checklist",
    description:
      "Mandatory verification checklist covering tenant isolation, scopes, SHA-256 skill digests, Paid Kit leases, vault encryption, and SSRF defense.",
    category: "security",
    tags: ["agentsea", "security", "governance", "ssrf", "vault", "quarantine"],
    content: SECURITY_CHECKLIST_MD,
  }),
  defineBuiltinSkill({
    slug: "agentsea-vietnamese-copy-guard",
    name: "AgentSea Vietnamese Copy & Brand Hygiene Guard",
    description:
      "Quality and hygiene guardrails for Vietnamese UI copy, AgentSea brand tokens, error messages, and safe diagnostic exports.",
    category: "content",
    tags: ["agentsea", "vietnamese", "copy", "brand", "hygiene", "i18n"],
    content: VIETNAMESE_COPY_GUARD_MD,
  }),
  defineBuiltinSkill({
    slug: "agentsea-incident-triage",
    name: "AgentSea Gateway Incident Triage",
    description:
      "Operational runbook for triaging E-mcp-gateway-001..008 errors, revoking Paid Kit leases, and executing atomic skill rollbacks.",
    category: "operations",
    tags: ["agentsea", "incident", "triage", "rollback", "observability", "runbook"],
    content: INCIDENT_TRIAGE_MD,
  }),
]);

function mapBuiltinRow(row: BuiltinSkillRow): SkillRecord {
  const manifest = JSON.parse(String(row.manifest)) as JsonObject;
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    slug: String(row.slug),
    name: String(row.name),
    description: String(row.description),
    version: Number(row.version),
    content: String(row.content),
    sha256: String(row.sha256),
    manifest,
    enabled: Number(row.enabled) === 1,
    builtin: Number(row.builtin) === 1,
    kit: Number(row.kit) === 1,
    kitId: row.kit_id === null || row.kit_id === undefined ? null : String(row.kit_id),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

/**
 * Idempotently seeds AgentSea built-in skills and their initial version snapshots for a tenant.
 */
export function seedBuiltins(
  db: Db,
  tenantId: TenantId,
  now: number = Date.now(),
  specs: readonly BuiltinSkillSpec[] = BUILTIN_AGENTSEA_SKILLS
): SkillRecord[] {
  return db.transaction(() => {
    ensureTenant(db, tenantId, "free", now);

    for (const spec of specs) {
      const id = builtinSkillId(spec.slug);
      const manifestJson = canonicalJson(spec.manifest);
      const inserted = db.run(
        `INSERT OR IGNORE INTO skills (
          tenant_id, id, slug, name, description, version, content, sha256,
          manifest, enabled, builtin, kit, kit_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)`,
        [
          tenantId,
          id,
          spec.slug,
          spec.name,
          spec.description,
          spec.version,
          spec.content,
          spec.sha256,
          manifestJson,
          spec.kit ? 1 : 0,
          spec.kitId,
          now,
          now,
        ]
      );

      if (inserted.changes > 0) {
        db.run(
          `INSERT OR IGNORE INTO skill_versions (
            tenant_id, id, skill_id, version_num, content, sha256, manifest, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            tenantId,
            `${id}:v${spec.version}`,
            id,
            spec.version,
            spec.content,
            spec.sha256,
            manifestJson,
            now,
          ]
        );
      }
    }

    const rows = db.all<BuiltinSkillRow>(
      `SELECT tenant_id, id, slug, name, description, version, content, sha256,
              manifest, enabled, builtin, kit, kit_id, created_at, updated_at
       FROM skills
       WHERE tenant_id = ? AND builtin = 1
       ORDER BY slug ASC`,
      [tenantId]
    );
    return rows.map(mapBuiltinRow);
  });
}

export function createBuiltins(ports: BuiltinsPorts = {}): BuiltinsCatalog {
  const specs = Object.freeze([...(ports.specs ?? BUILTIN_AGENTSEA_SKILLS)]);
  const clock: Clock = ports.clock ?? defaultClock;

  return {
    specs,
    listSpecs(): readonly BuiltinSkillSpec[] {
      return specs;
    },
    getSpec(slug: string): BuiltinSkillSpec | undefined {
      return specs.find((item) => item.slug === slug);
    },
    verifySpecDigest(spec: BuiltinSkillSpec): boolean {
      return sha256Hex(spec.content) === spec.sha256;
    },
    seed(tenantId: TenantId, dbOverride?: Db, nowOverride?: number): SkillRecord[] {
      const targetDb = dbOverride ?? ports.db;
      if (!targetDb) {
        throw new Error("createBuiltins.seed requires a Db instance");
      }
      return seedBuiltins(targetDb, tenantId, nowOverride ?? clock.now(), specs);
    },
  };
}
