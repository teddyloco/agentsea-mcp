/**
 * Deterministic Decision Layer & Discovery MCP Tools for @agentsea/mcp-gateway.
 * - Persists per-tenant prefer/avoid DecisionConfig in SQLite with optimistic revision concurrency (409).
 * - Ranks only authorized, non-quarantined capabilities via BM25, then applies prefer/avoid rules deterministically.
 * - Exposes 4 read-only MCP tools: capabilities_search, decisions_route, decisions_test, decisions_get_config.
 */

import {
  GatewayError,
  defaultClock,
  type Clock,
  type Db,
  type DecisionConfig,
  type DecisionRulePreference,
  type DiscoveryCandidate,
  type DiscoveryItemKind,
  type DiscoveryMatch,
  type Json,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type RequestContext,
  type TenantId,
} from "../contracts.js";
import {
  DEFAULT_BM25_LIMIT,
  MAX_BM25_LIMIT,
  compareDiscoveryOrder,
  createBm25Index,
  type Bm25Hit,
  type Bm25Options,
} from "./bm25.js";

const VALID_KINDS = new Set<DiscoveryItemKind>(["tool", "skill", "resource", "prompt"]);
const MAX_RULES_PER_TENANT = 200;
const MAX_RULE_TARGET_LEN = 256;
const MAX_RULE_REASON_LEN = 512;
const MAX_RULE_WEIGHT = 100;
const DEFAULT_RULE_WEIGHT = 1;

export interface DecisionLayerDeps {
  db: Db;
  clock?: Clock;
  bm25Options?: Bm25Options;
}

export interface UpdateDecisionConfigInput {
  expectedRevision: number;
  rules: readonly DecisionRulePreference[];
}

export interface DecisionRouteOptions {
  limit?: number;
  kinds?: readonly DiscoveryItemKind[];
  includeZeroScore?: boolean;
}

export interface DecisionTestOptions extends DecisionRouteOptions {
  /** Optional hypothetical rules to evaluate in dry-run mode without persisting. */
  rules?: readonly DecisionRulePreference[];
}

export interface DecisionRuleApplication {
  target: string;
  action: "prefer" | "avoid";
  weight: number;
  reason?: string;
}

export interface DecisionTraceEntry {
  id: string;
  kind: DiscoveryItemKind;
  name: string;
  baseScore: number;
  finalScore: number;
  delta: number;
  preference: "prefer" | "neutral" | "avoid";
  matchedTerms: readonly string[];
  appliedRules: readonly DecisionRuleApplication[];
}

export interface DecisionRouteResult {
  tenantId: TenantId;
  query: string;
  revision: number;
  dryRun: boolean;
  visibleCandidates: number;
  matches: DiscoveryMatch[];
  trace: DecisionTraceEntry[];
}

export interface DecisionLayer {
  getConfig(tenantId: TenantId): DecisionConfig;
  updateConfig(tenantId: TenantId, input: UpdateDecisionConfigInput): DecisionConfig;
  route(
    tenantId: TenantId,
    query: string,
    candidates: readonly DiscoveryCandidate[],
    opts?: DecisionRouteOptions
  ): DecisionRouteResult;
  test(
    tenantId: TenantId,
    query: string,
    candidates: readonly DiscoveryCandidate[],
    opts?: DecisionTestOptions
  ): DecisionRouteResult;
}

export type DiscoveryMcpToolName =
  | "capabilities_search"
  | "decisions_route"
  | "decisions_test"
  | "decisions_get_config";

export interface DiscoveryMcpToolEntry {
  definition: McpToolDefinition;
  handler: (ctx: RequestContext, args: JsonObject) => Promise<McpToolCallResult>;
}

export interface DiscoveryMcpToolsBundle {
  readonly definitions: readonly McpToolDefinition[];
  readonly tools: Readonly<Record<DiscoveryMcpToolName, DiscoveryMcpToolEntry>>;
  call(name: string, ctx: RequestContext, args?: JsonObject): Promise<McpToolCallResult>;
}

export interface CreateDiscoveryMcpToolsOptions {
  decisionLayer: DecisionLayer;
  getCandidates: (
    ctx: RequestContext
  ) => readonly DiscoveryCandidate[] | Promise<readonly DiscoveryCandidate[]>;
  bm25Options?: Bm25Options;
}

interface DecisionConfigRow {
  tenant_id: string;
  revision: number;
  rules: string;
  updated_at: number;
}

interface TenantRow {
  id: string;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  context: string
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new GatewayError("BAD_REQUEST", `Unknown property "${key}" in ${context}`);
    }
  }
}

function assertTenantId(tenantId: string): TenantId {
  if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "tenantId must be a non-empty string");
  }
  return tenantId;
}

function roundScore(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.round(value * 1e9) / 1e9;
}

function normalizeLimit(limit: number | undefined): number {
  if (limit === undefined) return DEFAULT_BM25_LIMIT;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > MAX_BM25_LIMIT) {
    throw new GatewayError(
      "BAD_REQUEST",
      `limit must be an integer between 1 and ${MAX_BM25_LIMIT}`
    );
  }
  return limit;
}

function normalizeKinds(kinds: unknown): readonly DiscoveryItemKind[] | undefined {
  if (kinds === undefined) return undefined;
  if (!Array.isArray(kinds)) {
    throw new GatewayError("BAD_REQUEST", "kinds must be an array of capability kinds");
  }
  const out: DiscoveryItemKind[] = [];
  for (const item of kinds) {
    if (typeof item !== "string" || !VALID_KINDS.has(item as DiscoveryItemKind)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Invalid capability kind "${String(item)}"; expected one of tool, skill, resource, prompt`
      );
    }
    out.push(item as DiscoveryItemKind);
  }
  return out;
}

const ALLOWED_RULE_KEYS = new Set(["target", "action", "weight", "reason"]);

export function validateDecisionRules(rawRules: unknown): DecisionRulePreference[] {
  if (!Array.isArray(rawRules)) {
    throw new GatewayError("BAD_REQUEST", "rules must be an array");
  }
  if (rawRules.length > MAX_RULES_PER_TENANT) {
    throw new GatewayError(
      "BAD_REQUEST",
      `rules count exceeds maximum of ${MAX_RULES_PER_TENANT}`
    );
  }

  const normalized: DecisionRulePreference[] = [];
  for (let i = 0; i < rawRules.length; i += 1) {
    const raw = rawRules[i];
    if (!isPlainRecord(raw)) {
      throw new GatewayError("BAD_REQUEST", `rules[${i}] must be an object`);
    }
    assertAllowedKeys(raw, ALLOWED_RULE_KEYS, `rules[${i}]`);

    const target = typeof raw.target === "string" ? raw.target.trim() : "";
    if (target.length === 0 || target.length > MAX_RULE_TARGET_LEN) {
      throw new GatewayError(
        "BAD_REQUEST",
        `rules[${i}].target must be a non-empty string of at most ${MAX_RULE_TARGET_LEN} characters`
      );
    }

    if (raw.action !== "prefer" && raw.action !== "avoid") {
      throw new GatewayError(
        "BAD_REQUEST",
        `rules[${i}].action must be "prefer" or "avoid"`
      );
    }

    let weight: number | undefined;
    if (raw.weight !== undefined) {
      if (
        typeof raw.weight !== "number" ||
        !Number.isFinite(raw.weight) ||
        raw.weight <= 0 ||
        raw.weight > MAX_RULE_WEIGHT
      ) {
        throw new GatewayError(
          "BAD_REQUEST",
          `rules[${i}].weight must be a finite number in (0, ${MAX_RULE_WEIGHT}]`
        );
      }
      weight = raw.weight;
    }

    let reason: string | undefined;
    if (raw.reason !== undefined) {
      if (typeof raw.reason !== "string" || raw.reason.length > MAX_RULE_REASON_LEN) {
        throw new GatewayError(
          "BAD_REQUEST",
          `rules[${i}].reason must be a string of at most ${MAX_RULE_REASON_LEN} characters`
        );
      }
      reason = raw.reason;
    }

    normalized.push({
      target,
      action: raw.action,
      ...(weight !== undefined ? { weight } : {}),
      ...(reason !== undefined ? { reason } : {}),
    });
  }
  return normalized;
}

function matchPattern(value: string, pattern: string, caseInsensitive: boolean): boolean {
  const lhs = caseInsensitive ? value.toLowerCase() : value;
  const rhs = caseInsensitive ? pattern.toLowerCase() : pattern;
  if (rhs === "*") return true;
  if (rhs.endsWith("*")) {
    const prefix = rhs.slice(0, -1);
    return lhs.startsWith(prefix);
  }
  return lhs === rhs;
}

function ruleMatchesHit(rule: DecisionRulePreference, hit: Bm25Hit): boolean {
  const target = rule.target;
  if (target === "*") return true;

  if (target.startsWith("id:")) {
    return matchPattern(hit.id, target.slice(3), false);
  }
  if (target.startsWith("name:")) {
    return matchPattern(hit.name, target.slice(5), true);
  }
  if (target.startsWith("kind:")) {
    return hit.kind === target.slice(5).toLowerCase();
  }
  if (target.startsWith("source:")) {
    return hit.sourceId !== undefined && matchPattern(hit.sourceId, target.slice(7), false);
  }
  if (target.startsWith("tag:")) {
    const wanted = target.slice(4);
    return hit.tags !== undefined && hit.tags.some((t) => matchPattern(t, wanted, true));
  }

  if (matchPattern(hit.id, target, false)) return true;
  if (matchPattern(hit.name, target, true)) return true;
  if (hit.sourceId !== undefined && matchPattern(hit.sourceId, target, false)) return true;
  if (hit.tags !== undefined && hit.tags.some((t) => matchPattern(t, target, true))) return true;
  return false;
}

function parsePersistedRules(rawJson: string): DecisionRulePreference[] {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return [];
    return validateDecisionRules(parsed);
  } catch {
    return [];
  }
}

function applyDecisionRules(
  hit: Bm25Hit,
  rules: readonly DecisionRulePreference[]
): { match: DiscoveryMatch; trace: DecisionTraceEntry } {
  let preferWeight = 0;
  let avoidWeight = 0;
  const appliedRules: DecisionRuleApplication[] = [];

  for (const rule of rules) {
    if (!ruleMatchesHit(rule, hit)) continue;
    const weight = rule.weight ?? DEFAULT_RULE_WEIGHT;
    if (rule.action === "prefer") {
      preferWeight += weight;
    } else {
      avoidWeight += weight;
    }
    appliedRules.push({
      target: rule.target,
      action: rule.action,
      weight,
      ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
    });
  }

  const baseScore = hit.score;
  const netWeight = preferWeight - avoidWeight;

  let preference: "prefer" | "neutral" | "avoid" = "neutral";
  let finalScore = baseScore;

  if (netWeight > 0) {
    preference = "prefer";
    finalScore = roundScore(baseScore * (1 + 0.5 * netWeight) + 1.0 * netWeight);
  } else if (netWeight < 0) {
    preference = "avoid";
    finalScore = roundScore(baseScore / (1 + 2.5 * Math.abs(netWeight)));
  }

  const delta = roundScore(finalScore - baseScore);

  return {
    match: {
      id: hit.id,
      kind: hit.kind,
      name: hit.name,
      description: hit.description,
      score: finalScore,
      preference,
    },
    trace: {
      id: hit.id,
      kind: hit.kind,
      name: hit.name,
      baseScore,
      finalScore,
      delta,
      preference,
      matchedTerms: hit.matchedTerms,
      appliedRules,
    },
  };
}

/**
 * Create the SQLite-backed deterministic Decision Layer.
 */
export function createDecisionLayer(deps: DecisionLayerDeps): DecisionLayer {
  const { db, bm25Options } = deps;
  const clock: Clock = deps.clock ?? defaultClock;

  function readConfigRow(tenantId: TenantId): DecisionConfig {
    const row = db.get<DecisionConfigRow>(
      `SELECT tenant_id, revision, rules, updated_at FROM decision_configs WHERE tenant_id = ?`,
      [tenantId]
    );
    if (!row) {
      return {
        tenantId,
        revision: 0,
        rules: [],
        updatedAt: 0,
      };
    }
    // Node 22 node:sqlite rows have null prototype: access fields explicitly.
    return {
      tenantId: String(row.tenant_id),
      revision: Number(row.revision),
      rules: parsePersistedRules(String(row.rules)),
      updatedAt: Number(row.updated_at),
    };
  }

  function evaluateRoute(
    tenantId: TenantId,
    query: string,
    candidates: readonly DiscoveryCandidate[],
    rules: readonly DecisionRulePreference[],
    revision: number,
    dryRun: boolean,
    opts?: DecisionRouteOptions
  ): DecisionRouteResult {
    const limit = normalizeLimit(opts?.limit);
    const kinds = normalizeKinds(opts?.kinds);
    const includeZeroScore = opts?.includeZeroScore === true;

    // Visibility filter runs inside createBm25Index BEFORE IDF/scoring.
    const index = createBm25Index(candidates, bm25Options);
    // Retrieve all visible hits before rule re-ranking so prefer/avoid never lose promoted items.
    const rawHits = index.search(query, {
      limit: Math.max(index.size, 1),
      kinds,
      includeZeroScore,
    });

    const scored = rawHits.map((hit) => applyDecisionRules(hit, rules));
    scored.sort((a, b) => compareDiscoveryOrder(a.match, b.match));
    const sliced = scored.slice(0, limit);

    return {
      tenantId,
      query,
      revision,
      dryRun,
      visibleCandidates: index.size,
      matches: sliced.map((entry) => entry.match),
      trace: sliced.map((entry) => entry.trace),
    };
  }

  return {
    getConfig(tenantId: TenantId): DecisionConfig {
      const safeTenant = assertTenantId(tenantId);
      return readConfigRow(safeTenant);
    },

    updateConfig(tenantId: TenantId, input: UpdateDecisionConfigInput): DecisionConfig {
      const safeTenant = assertTenantId(tenantId);
      if (
        typeof input.expectedRevision !== "number" ||
        !Number.isInteger(input.expectedRevision) ||
        input.expectedRevision < 0
      ) {
        throw new GatewayError(
          "BAD_REQUEST",
          "expectedRevision must be a non-negative integer"
        );
      }

      const validatedRules = validateDecisionRules(input.rules);
      const serializedRules = JSON.stringify(validatedRules);
      const now = clock.now();

      return db.transaction(() => {
        const tenantRow = db.get<TenantRow>(`SELECT id FROM tenants WHERE id = ?`, [safeTenant]);
        if (!tenantRow) {
          throw new GatewayError("NOT_FOUND", `Tenant "${safeTenant}" not found`);
        }

        const existing = db.get<DecisionConfigRow>(
          `SELECT tenant_id, revision, rules, updated_at FROM decision_configs WHERE tenant_id = ?`,
          [safeTenant]
        );
        const actualRevision = existing ? Number(existing.revision) : 0;

        if (input.expectedRevision !== actualRevision) {
          throw new GatewayError(
            "CONFLICT",
            `Decision config revision conflict: expected ${input.expectedRevision}, actual ${actualRevision}`,
            {
              details: {
                expectedRevision: input.expectedRevision,
                actualRevision,
              },
            }
          );
        }

        const nextRevision = actualRevision + 1;
        if (!existing) {
          db.run(
            `INSERT INTO decision_configs (tenant_id, revision, rules, updated_at) VALUES (?, ?, ?, ?)`,
            [safeTenant, nextRevision, serializedRules, now]
          );
        } else {
          const res = db.run(
            `UPDATE decision_configs SET revision = ?, rules = ?, updated_at = ? WHERE tenant_id = ? AND revision = ?`,
            [nextRevision, serializedRules, now, safeTenant, actualRevision]
          );
          if (res.changes !== 1) {
            throw new GatewayError(
              "CONFLICT",
              `Decision config concurrent modification detected for tenant "${safeTenant}"`,
              {
                details: {
                  expectedRevision: input.expectedRevision,
                  actualRevision,
                },
              }
            );
          }
        }

        return {
          tenantId: safeTenant,
          revision: nextRevision,
          rules: validatedRules,
          updatedAt: now,
        };
      });
    },

    route(
      tenantId: TenantId,
      query: string,
      candidates: readonly DiscoveryCandidate[],
      opts?: DecisionRouteOptions
    ): DecisionRouteResult {
      const safeTenant = assertTenantId(tenantId);
      const cfg = readConfigRow(safeTenant);
      return evaluateRoute(safeTenant, query, candidates, cfg.rules, cfg.revision, false, opts);
    },

    test(
      tenantId: TenantId,
      query: string,
      candidates: readonly DiscoveryCandidate[],
      opts?: DecisionTestOptions
    ): DecisionRouteResult {
      const safeTenant = assertTenantId(tenantId);
      const cfg = readConfigRow(safeTenant);
      const rules =
        opts?.rules !== undefined ? validateDecisionRules(opts.rules) : cfg.rules;
      return evaluateRoute(safeTenant, query, candidates, rules, cfg.revision, true, opts);
    },
  };
}

// ── MCP Tool Definitions & Handlers ───────────────────────────────────────────

const CAPABILITIES_SEARCH_DEFINITION: McpToolDefinition = {
  name: "capabilities_search",
  description:
    "Unified deterministic BM25 search across authorized, unquarantined tools, skills, resources, and prompts (English & Vietnamese).",
  inputSchema: {
    type: "object",
    properties: {
      query: { type: "string", description: "Search query string" },
      limit: { type: "integer", minimum: 1, maximum: MAX_BM25_LIMIT },
      kinds: {
        type: "array",
        items: { type: "string", enum: ["tool", "skill", "resource", "prompt"] },
      },
    },
    required: ["query"],
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
  },
};

const DECISIONS_ROUTE_DEFINITION: McpToolDefinition = {
  name: "decisions_route",
  description:
    "Rank authorized, unquarantined capabilities with BM25 and apply the tenant's deterministic prefer/avoid decision rules.",
  inputSchema: {
    type: "object",
    properties: {
      query: { type: "string", description: "Intent or capability query to route" },
      limit: { type: "integer", minimum: 1, maximum: MAX_BM25_LIMIT },
      kinds: {
        type: "array",
        items: { type: "string", enum: ["tool", "skill", "resource", "prompt"] },
      },
    },
    required: ["query"],
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
  },
};

const DECISIONS_TEST_DEFINITION: McpToolDefinition = {
  name: "decisions_test",
  description:
    "Dry-run deterministic decision routing with explanation trace and optional hypothetical prefer/avoid rules without persisting changes.",
  inputSchema: {
    type: "object",
    properties: {
      query: { type: "string", description: "Query to evaluate in dry-run mode" },
      limit: { type: "integer", minimum: 1, maximum: MAX_BM25_LIMIT },
      kinds: {
        type: "array",
        items: { type: "string", enum: ["tool", "skill", "resource", "prompt"] },
      },
      rules: {
        type: "array",
        description: "Optional hypothetical prefer/avoid rules to simulate without saving",
        items: {
          type: "object",
          properties: {
            target: { type: "string", minLength: 1, maxLength: MAX_RULE_TARGET_LEN },
            action: { type: "string", enum: ["prefer", "avoid"] },
            weight: { type: "number", exclusiveMinimum: 0, maximum: MAX_RULE_WEIGHT },
            reason: { type: "string", maxLength: MAX_RULE_REASON_LEN },
          },
          required: ["target", "action"],
          additionalProperties: false,
        },
      },
    },
    required: ["query"],
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
  },
};

const DECISIONS_GET_CONFIG_DEFINITION: McpToolDefinition = {
  name: "decisions_get_config",
  description:
    "Read the current tenant's deterministic decision configuration (revision and prefer/avoid rules).",
  inputSchema: {
    type: "object",
    properties: {},
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
  },
};

const ALLOWED_SEARCH_ARGS = new Set(["query", "limit", "kinds"]);
const ALLOWED_TEST_ARGS = new Set(["query", "limit", "kinds", "rules"]);
const ALLOWED_EMPTY_ARGS = new Set<string>();

function requireQueryArg(args: Record<string, unknown>, toolName: string): string {
  if (typeof args.query !== "string") {
    throw new GatewayError("BAD_REQUEST", `${toolName}: "query" must be a string`);
  }
  return args.query;
}

function parseOptionalLimit(args: Record<string, unknown>): number | undefined {
  if (args.limit === undefined) return undefined;
  return normalizeLimit(args.limit as number);
}

function serializeMatch(match: DiscoveryMatch): JsonObject {
  return {
    id: match.id,
    kind: match.kind,
    name: match.name,
    description: match.description,
    score: match.score,
    preference: match.preference,
  };
}

function serializeTrace(entry: DecisionTraceEntry): JsonObject {
  return {
    id: entry.id,
    kind: entry.kind,
    name: entry.name,
    baseScore: entry.baseScore,
    finalScore: entry.finalScore,
    delta: entry.delta,
    preference: entry.preference,
    matchedTerms: [...entry.matchedTerms],
    appliedRules: entry.appliedRules.map((r): JsonObject => ({
      target: r.target,
      action: r.action,
      weight: r.weight,
      ...(r.reason !== undefined ? { reason: r.reason } : {}),
    })),
  };
}

function serializeRule(rule: DecisionRulePreference): JsonObject {
  return {
    target: rule.target,
    action: rule.action,
    ...(rule.weight !== undefined ? { weight: rule.weight } : {}),
    ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
  };
}

function toToolResult(structured: Json): McpToolCallResult {
  return {
    content: [{ type: "text", text: JSON.stringify(structured) }],
    structuredContent: structured,
  };
}

/**
 * Create the 4 MCP discovery & decision tools:
 * `capabilities_search`, `decisions_route`, `decisions_test`, `decisions_get_config`.
 */
export function createDiscoveryMcpTools(
  opts: CreateDiscoveryMcpToolsOptions
): DiscoveryMcpToolsBundle {
  const { decisionLayer, getCandidates, bm25Options } = opts;

  const capabilitiesSearch: DiscoveryMcpToolEntry = {
    definition: CAPABILITIES_SEARCH_DEFINITION,
    async handler(ctx: RequestContext, args: JsonObject): Promise<McpToolCallResult> {
      if (!isPlainRecord(args)) {
        throw new GatewayError("BAD_REQUEST", "capabilities_search arguments must be an object");
      }
      assertAllowedKeys(args, ALLOWED_SEARCH_ARGS, "capabilities_search");
      const query = requireQueryArg(args, "capabilities_search");
      const limit = parseOptionalLimit(args);
      const kinds = normalizeKinds(args.kinds);

      const candidates = await getCandidates(ctx);
      const index = createBm25Index(candidates, bm25Options);
      const hits = index.search(query, { limit, kinds });
      const matches: DiscoveryMatch[] = hits.map((hit) => ({
        id: hit.id,
        kind: hit.kind,
        name: hit.name,
        description: hit.description,
        score: hit.score,
        preference: hit.preference,
      }));

      const structured: JsonObject = {
        query,
        visibleCandidates: index.size,
        count: matches.length,
        matches: matches.map(serializeMatch),
      };
      return toToolResult(structured);
    },
  };

  const decisionsRoute: DiscoveryMcpToolEntry = {
    definition: DECISIONS_ROUTE_DEFINITION,
    async handler(ctx: RequestContext, args: JsonObject): Promise<McpToolCallResult> {
      if (!isPlainRecord(args)) {
        throw new GatewayError("BAD_REQUEST", "decisions_route arguments must be an object");
      }
      assertAllowedKeys(args, ALLOWED_SEARCH_ARGS, "decisions_route");
      const query = requireQueryArg(args, "decisions_route");
      const limit = parseOptionalLimit(args);
      const kinds = normalizeKinds(args.kinds);

      const candidates = await getCandidates(ctx);
      const result = decisionLayer.route(ctx.principal.tenantId, query, candidates, {
        limit,
        kinds,
      });

      const structured: JsonObject = {
        tenantId: result.tenantId,
        query: result.query,
        revision: result.revision,
        dryRun: result.dryRun,
        visibleCandidates: result.visibleCandidates,
        matches: result.matches.map(serializeMatch),
        trace: result.trace.map(serializeTrace),
      };
      return toToolResult(structured);
    },
  };

  const decisionsTest: DiscoveryMcpToolEntry = {
    definition: DECISIONS_TEST_DEFINITION,
    async handler(ctx: RequestContext, args: JsonObject): Promise<McpToolCallResult> {
      if (!isPlainRecord(args)) {
        throw new GatewayError("BAD_REQUEST", "decisions_test arguments must be an object");
      }
      assertAllowedKeys(args, ALLOWED_TEST_ARGS, "decisions_test");
      const query = requireQueryArg(args, "decisions_test");
      const limit = parseOptionalLimit(args);
      const kinds = normalizeKinds(args.kinds);
      const rules =
        args.rules !== undefined ? validateDecisionRules(args.rules) : undefined;

      const candidates = await getCandidates(ctx);
      const result = decisionLayer.test(ctx.principal.tenantId, query, candidates, {
        limit,
        kinds,
        rules,
      });

      const structured: JsonObject = {
        tenantId: result.tenantId,
        query: result.query,
        revision: result.revision,
        dryRun: true,
        visibleCandidates: result.visibleCandidates,
        matches: result.matches.map(serializeMatch),
        trace: result.trace.map(serializeTrace),
      };
      return toToolResult(structured);
    },
  };

  const decisionsGetConfig: DiscoveryMcpToolEntry = {
    definition: DECISIONS_GET_CONFIG_DEFINITION,
    async handler(ctx: RequestContext, args: JsonObject): Promise<McpToolCallResult> {
      if (!isPlainRecord(args)) {
        throw new GatewayError("BAD_REQUEST", "decisions_get_config arguments must be an object");
      }
      assertAllowedKeys(args, ALLOWED_EMPTY_ARGS, "decisions_get_config");

      const config = decisionLayer.getConfig(ctx.principal.tenantId);
      const structured: JsonObject = {
        tenantId: config.tenantId,
        revision: config.revision,
        rules: config.rules.map(serializeRule),
        updatedAt: config.updatedAt,
      };
      return toToolResult(structured);
    },
  };

  const tools: Readonly<Record<DiscoveryMcpToolName, DiscoveryMcpToolEntry>> = {
    capabilities_search: capabilitiesSearch,
    decisions_route: decisionsRoute,
    decisions_test: decisionsTest,
    decisions_get_config: decisionsGetConfig,
  };

  const definitions: readonly McpToolDefinition[] = [
    CAPABILITIES_SEARCH_DEFINITION,
    DECISIONS_ROUTE_DEFINITION,
    DECISIONS_TEST_DEFINITION,
    DECISIONS_GET_CONFIG_DEFINITION,
  ];

  return {
    definitions,
    tools,
    async call(
      name: string,
      ctx: RequestContext,
      args: JsonObject = {}
    ): Promise<McpToolCallResult> {
      if (!Object.prototype.hasOwnProperty.call(tools, name)) {
        throw new GatewayError("NOT_FOUND", `Unknown discovery tool "${name}"`);
      }
      const entry = tools[name as DiscoveryMcpToolName];
      return entry.handler(ctx, args);
    },
  };
}
