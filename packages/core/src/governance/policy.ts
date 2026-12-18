/**
 * Deterministic tenant-scoped policy engine for @agentsea/mcp-gateway.
 * Enforces precedence: deny > approval > allow, with fail-closed default deny
 * and BR-mcp-gateway-006 protection for non-read-only tools.
 */

import {
  createUuidV7,
  defaultClock,
  GatewayError,
  type Clock,
  type Db,
  type DecisionEffect,
  type IdGenerator,
  type JsonObject,
  type PolicyEvaluation,
  type PolicyRule,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";

const VALID_EFFECTS: ReadonlySet<string> = new Set<DecisionEffect>([
  "allow",
  "deny",
  "approval",
]);

const EFFECT_PRECEDENCE: Record<DecisionEffect, number> = {
  deny: 3,
  approval: 2,
  allow: 1,
};

const ALLOWED_MATCH_KEYS: ReadonlySet<string> = new Set([
  "toolName",
  "connectionId",
  "subject",
  "readOnlyHint",
  "action",
  "scopes",
]);

export interface PolicyMatch {
  toolName?: string | readonly string[];
  connectionId?: string | readonly string[];
  subject?: string | readonly string[];
  readOnlyHint?: boolean;
  action?: string | readonly string[];
  scopes?: readonly string[];
}

export interface CreatePolicyRuleInput {
  id?: string;
  priority: number;
  match: PolicyMatch;
  effect: DecisionEffect;
  enabled?: boolean;
}

export interface UpdatePolicyRuleInput {
  priority?: number;
  match?: PolicyMatch;
  effect?: DecisionEffect;
  enabled?: boolean;
}

export interface ListPolicyRulesOptions {
  enabledOnly?: boolean;
  limit?: number;
  offset?: number;
}

export interface PolicyEvaluateInput {
  tenantId: TenantId;
  subject: string;
  scopes: readonly string[];
  toolName: string;
  connectionId?: string;
  readOnlyHint?: boolean;
  action?: string;
  /** Optional per-evaluation default effect override when no rule matches. */
  defaultEffect?: DecisionEffect;
}

export interface PolicyEngineOptions {
  db: Db;
  clock?: Clock;
  id?: IdGenerator;
  /** Default effect when no policy rule matches. Defaults to "deny". */
  defaultEffect?: DecisionEffect;
}

export interface PolicyEngine {
  addRule(tenantId: TenantId, input: CreatePolicyRuleInput): PolicyRule;
  getRule(tenantId: TenantId, ruleId: string): PolicyRule | null;
  updateRule(
    tenantId: TenantId,
    ruleId: string,
    patch: UpdatePolicyRuleInput
  ): PolicyRule;
  deleteRule(tenantId: TenantId, ruleId: string): void;
  listRules(tenantId: TenantId, opts?: ListPolicyRulesOptions): PolicyRule[];
  evaluate(input: PolicyEvaluateInput): PolicyEvaluation;
}

interface PolicyRuleRow {
  tenant_id: string;
  id: string;
  priority: number;
  match: string;
  effect: DecisionEffect;
  enabled: number;
  created_at: number;
  updated_at: number;
}

/**
 * Iterative linear-time glob matcher supporting `*` wildcards without regex
 * backtracking (immune to ReDoS).
 */
export function matchGlob(pattern: string, value: string): boolean {
  if (pattern === "*") {
    return true;
  }
  if (!pattern.includes("*")) {
    return pattern === value;
  }
  let pi = 0;
  let vi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (vi < value.length) {
    if (pi < pattern.length && pattern[pi] === value[vi]) {
      pi += 1;
      vi += 1;
    } else if (pi < pattern.length && pattern[pi] === "*") {
      starIdx = pi;
      matchIdx = vi;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      vi = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < pattern.length && pattern[pi] === "*") {
    pi += 1;
  }

  return pi === pattern.length;
}

function assertValidEffect(effect: unknown): asserts effect is DecisionEffect {
  if (typeof effect !== "string" || !VALID_EFFECTS.has(effect)) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Invalid policy effect: expected one of 'allow', 'deny', 'approval'`
    );
  }
}

function assertValidPriority(priority: unknown): asserts priority is number {
  if (typeof priority !== "number" || !Number.isInteger(priority)) {
    throw new GatewayError(
      "BAD_REQUEST",
      "Policy rule priority must be an integer"
    );
  }
}

function isStringOrStringArray(value: unknown): value is string | string[] {
  if (typeof value === "string") {
    return value.length > 0;
  }
  if (Array.isArray(value) && value.length > 0) {
    return value.every((item) => typeof item === "string" && item.length > 0);
  }
  return false;
}

function normalizeAndValidateMatch(match: unknown): JsonObject {
  if (match === null || typeof match !== "object" || Array.isArray(match)) {
    throw new GatewayError(
      "BAD_REQUEST",
      "Policy rule match must be a plain JSON object"
    );
  }

  const normalized: JsonObject = {};
  const entries = Object.entries(match as Record<string, unknown>);

  for (const [key, value] of entries) {
    if (value === undefined) {
      continue;
    }
    if (!ALLOWED_MATCH_KEYS.has(key)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Unsupported policy match field: '${key}'`
      );
    }
    if (key === "readOnlyHint") {
      if (typeof value !== "boolean") {
        throw new GatewayError(
          "BAD_REQUEST",
          "Policy match 'readOnlyHint' must be a boolean"
        );
      }
      normalized[key] = value;
      continue;
    }
    if (key === "scopes") {
      if (
        !Array.isArray(value) ||
        !value.every((item) => typeof item === "string" && item.length > 0)
      ) {
        throw new GatewayError(
          "BAD_REQUEST",
          "Policy match 'scopes' must be an array of non-empty strings"
        );
      }
      normalized[key] = [...value];
      continue;
    }
    if (!isStringOrStringArray(value)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Policy match '${key}' must be a non-empty string or non-empty string array`
      );
    }
    normalized[key] = Array.isArray(value) ? [...value] : value;
  }

  return normalized;
}

function mapPolicyRule(row: PolicyRuleRow): PolicyRule {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    priority: row.priority,
    match: JSON.parse(row.match) as JsonObject,
    effect: row.effect,
    enabled: row.enabled !== 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function matchesStringCriterion(
  criterion: unknown,
  candidate: string | undefined
): boolean {
  if (criterion === undefined) {
    return true;
  }
  if (typeof criterion === "string") {
    if (criterion === "*") {
      return true;
    }
    if (candidate === undefined) {
      return false;
    }
    return matchGlob(criterion, candidate);
  }
  if (Array.isArray(criterion)) {
    return criterion.some((item) => matchesStringCriterion(item, candidate));
  }
  return false;
}

function ruleMatchesInput(match: JsonObject, input: PolicyEvaluateInput): boolean {
  for (const key of Object.keys(match)) {
    if (!ALLOWED_MATCH_KEYS.has(key)) {
      return false;
    }
  }

  if (
    Object.prototype.hasOwnProperty.call(match, "toolName") &&
    !matchesStringCriterion(match.toolName, input.toolName)
  ) {
    return false;
  }

  if (
    Object.prototype.hasOwnProperty.call(match, "connectionId") &&
    !matchesStringCriterion(match.connectionId, input.connectionId)
  ) {
    return false;
  }

  if (
    Object.prototype.hasOwnProperty.call(match, "subject") &&
    !matchesStringCriterion(match.subject, input.subject)
  ) {
    return false;
  }

  if (
    Object.prototype.hasOwnProperty.call(match, "action") &&
    !matchesStringCriterion(match.action, input.action)
  ) {
    return false;
  }

  if (Object.prototype.hasOwnProperty.call(match, "readOnlyHint")) {
    const effectiveReadOnly = input.readOnlyHint === true;
    if (typeof match.readOnlyHint !== "boolean" || match.readOnlyHint !== effectiveReadOnly) {
      return false;
    }
  }

  if (Object.prototype.hasOwnProperty.call(match, "scopes")) {
    const required = match.scopes;
    if (!Array.isArray(required)) {
      return false;
    }
    const callerScopes = new Set(input.scopes);
    for (const req of required) {
      if (typeof req !== "string" || !callerScopes.has(req)) {
        return false;
      }
    }
  }

  return true;
}

export function createPolicyEngine(options: PolicyEngineOptions): PolicyEngine {
  const { db } = options;
  const clock = options.clock ?? defaultClock;
  const idGen = options.id ?? (() => createUuidV7(clock.now()));
  const configuredDefaultEffect: DecisionEffect =
    options.defaultEffect ?? "deny";

  assertValidEffect(configuredDefaultEffect);

  return {
    addRule(tenantId: TenantId, input: CreatePolicyRuleInput): PolicyRule {
      if (!tenantId) {
        throw new GatewayError("BAD_REQUEST", "tenantId is required");
      }
      assertValidPriority(input.priority);
      assertValidEffect(input.effect);
      const normalizedMatch = normalizeAndValidateMatch(input.match);
      const enabled = input.enabled ?? true;
      const now = clock.now();
      const ruleId = input.id ?? idGen();

      return db.transaction(() => {
        ensureTenant(db, tenantId, "free", now);
        const existing = db.get<{ id: string }>(
          `SELECT id FROM policy_rules WHERE tenant_id = ? AND id = ?`,
          [tenantId, ruleId]
        );
        if (existing) {
          throw new GatewayError(
            "CONFLICT",
            `Policy rule '${ruleId}' already exists`
          );
        }

        db.run(
          `INSERT INTO policy_rules (tenant_id, id, priority, match, effect, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            tenantId,
            ruleId,
            input.priority,
            JSON.stringify(normalizedMatch),
            input.effect,
            enabled ? 1 : 0,
            now,
            now,
          ]
        );

        return {
          tenantId,
          id: ruleId,
          priority: input.priority,
          match: normalizedMatch,
          effect: input.effect,
          enabled,
          createdAt: now,
          updatedAt: now,
        };
      });
    },

    getRule(tenantId: TenantId, ruleId: string): PolicyRule | null {
      const row = db.get<PolicyRuleRow>(
        `SELECT tenant_id, id, priority, match, effect, enabled, created_at, updated_at
         FROM policy_rules
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, ruleId]
      );
      return row ? mapPolicyRule(row) : null;
    },

    updateRule(
      tenantId: TenantId,
      ruleId: string,
      patch: UpdatePolicyRuleInput
    ): PolicyRule {
      return db.transaction(() => {
        const existingRow = db.get<PolicyRuleRow>(
          `SELECT tenant_id, id, priority, match, effect, enabled, created_at, updated_at
           FROM policy_rules
           WHERE tenant_id = ? AND id = ?`,
          [tenantId, ruleId]
        );
        if (!existingRow) {
          throw new GatewayError(
            "NOT_FOUND",
            `Policy rule '${ruleId}' not found`
          );
        }

        const existing = mapPolicyRule(existingRow);
        const nextPriority =
          patch.priority !== undefined ? patch.priority : existing.priority;
        const nextEffect =
          patch.effect !== undefined ? patch.effect : existing.effect;
        const nextMatch =
          patch.match !== undefined
            ? normalizeAndValidateMatch(patch.match)
            : existing.match;
        const nextEnabled =
          patch.enabled !== undefined ? patch.enabled : existing.enabled;

        assertValidPriority(nextPriority);
        assertValidEffect(nextEffect);

        const now = clock.now();
        db.run(
          `UPDATE policy_rules
           SET priority = ?, match = ?, effect = ?, enabled = ?, updated_at = ?
           WHERE tenant_id = ? AND id = ?`,
          [
            nextPriority,
            JSON.stringify(nextMatch),
            nextEffect,
            nextEnabled ? 1 : 0,
            now,
            tenantId,
            ruleId,
          ]
        );

        return {
          tenantId,
          id: ruleId,
          priority: nextPriority,
          match: nextMatch,
          effect: nextEffect,
          enabled: nextEnabled,
          createdAt: existing.createdAt,
          updatedAt: now,
        };
      });
    },

    deleteRule(tenantId: TenantId, ruleId: string): void {
      const res = db.run(
        `DELETE FROM policy_rules WHERE tenant_id = ? AND id = ?`,
        [tenantId, ruleId]
      );
      if (res.changes !== 1) {
        throw new GatewayError(
          "NOT_FOUND",
          `Policy rule '${ruleId}' not found`
        );
      }
    },

    listRules(
      tenantId: TenantId,
      opts?: ListPolicyRulesOptions
    ): PolicyRule[] {
      const enabledClause = opts?.enabledOnly ? "AND enabled = 1" : "";
      const limit = opts?.limit;
      const offset = opts?.offset ?? 0;

      if (limit !== undefined) {
        if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
          throw new GatewayError(
            "BAD_REQUEST",
            "limit must be an integer between 1 and 200"
          );
        }
        if (!Number.isInteger(offset) || offset < 0) {
          throw new GatewayError(
            "BAD_REQUEST",
            "offset must be a non-negative integer"
          );
        }
        const rows = db.all<PolicyRuleRow>(
          `SELECT tenant_id, id, priority, match, effect, enabled, created_at, updated_at
           FROM policy_rules
           WHERE tenant_id = ? ${enabledClause}
           ORDER BY priority ASC, created_at ASC, id ASC
           LIMIT ? OFFSET ?`,
          [tenantId, limit, offset]
        );
        return rows.map(mapPolicyRule);
      }

      const rows = db.all<PolicyRuleRow>(
        `SELECT tenant_id, id, priority, match, effect, enabled, created_at, updated_at
         FROM policy_rules
         WHERE tenant_id = ? ${enabledClause}
         ORDER BY priority ASC, created_at ASC, id ASC`,
        [tenantId]
      );
      return rows.map(mapPolicyRule);
    },

    evaluate(input: PolicyEvaluateInput): PolicyEvaluation {
      const rows = db.all<PolicyRuleRow>(
        `SELECT tenant_id, id, priority, match, effect, enabled, created_at, updated_at
         FROM policy_rules
         WHERE tenant_id = ? AND enabled = 1
         ORDER BY priority ASC, created_at ASC, id ASC`,
        [input.tenantId]
      );

      let winningRule: PolicyRule | null = null;
      let winningPrecedence = 0;

      for (const row of rows) {
        const rule = mapPolicyRule(row);
        if (!ruleMatchesInput(rule.match, input)) {
          continue;
        }
        const prec = EFFECT_PRECEDENCE[rule.effect];
        // Strictly greater precedence overrides previous winner; equal precedence keeps earlier priority ASC rule.
        if (prec > winningPrecedence) {
          winningRule = rule;
          winningPrecedence = prec;
          if (rule.effect === "deny") {
            // Nothing can override deny, and rows are already ordered by priority ASC.
            break;
          }
        }
      }

      if (winningRule !== null) {
        return {
          effect: winningRule.effect,
          matchedRuleId: winningRule.id,
          reason: `Matched policy rule '${winningRule.id}' (priority ${winningRule.priority}) with effect '${winningRule.effect}'`,
        };
      }

      const fallbackEffect = input.defaultEffect ?? configuredDefaultEffect;
      assertValidEffect(fallbackEffect);

      const isReadOnly = input.readOnlyHint === true;

      // BR-mcp-gateway-006: any non-read-only tool without an explicit allow rule requires approval or deny.
      if (fallbackEffect === "allow" && !isReadOnly) {
        return {
          effect: "approval",
          matchedRuleId: null,
          reason:
            "No policy rule matched; non-read-only tool requires approval without explicit allow rule (BR-mcp-gateway-006)",
        };
      }

      if (fallbackEffect === "approval") {
        return {
          effect: "approval",
          matchedRuleId: null,
          reason: isReadOnly
            ? "No policy rule matched; default effect requires approval"
            : "No policy rule matched; non-read-only tool requires approval (BR-mcp-gateway-006)",
        };
      }

      if (fallbackEffect === "allow") {
        return {
          effect: "allow",
          matchedRuleId: null,
          reason:
            "No policy rule matched; read-only operation allowed by configured defaultEffect",
        };
      }

      return {
        effect: "deny",
        matchedRuleId: null,
        reason: "No policy rule matched; denied by default",
      };
    },
  };
}
