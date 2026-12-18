/**
 * Unified W-MERGE composition root for @agentsea/mcp-gateway.
 * Wires all 10 domain modules (W01..W09 + Console/Node integration ports) into
 * a single fail-closed `createGateway()` HTTP handler and lifecycle handle.
 */

import { createHash } from "node:crypto";
import {
  GatewayError,
  SUPPORTED_MCP_PROTOCOLS,
  createUuidV7,
  defaultClock,
  sha256Hex,
  type CatalogTool,
  type Clock,
  type Db,
  type Deps,
  type DiscoveryCandidate,
  type EntitlementProvider,
  type ExposureProfile,
  type GatewayConfig,
  type Handler,
  type IdGenerator,
  type Json,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type PolicyRule,
  type Principal,
  type RequestContext,
  type SkillRecord,
  type ToolStatus,
  type UpstreamConnection,
} from "./contracts.js";
import { createSqliteDb, ensureTenant } from "./store/sqlite.js";
import { createSchemaMigrator, type SchemaMigrator } from "./store/schema.js";
import {
  createAuth,
  toConsolePrincipal,
  type AuthDeps,
  type AuthEngine,
} from "./auth/index.js";
import {
  createSchemaValidator,
  createSsrfGuard,
  createVault,
  createVaultRepository,
  type SchemaValidator,
  type SsrfGuard,
  type Vault,
  type VaultRepository,
} from "./security/index.js";
import {
  createHardening,
  createMcpHandler,
  createMcpSessionStore,
  type Hardening,
  type McpCallContext,
} from "./protocol/index.js";
import { createLandingHandler } from "./landing/index.js";
import {
  createSkillRegistry,
  createSkillsMcpTools,
  seedBuiltins,
  type SkillRegistry,
  type SkillsMcpTools,
} from "./skills/index.js";
import {
  createFederation,
  createFederationMcpTools,
  type FederationMcpToolRegistry,
  type FederationService,
} from "./federation/index.js";
import {
  createApprovalStore,
  createPolicyEngine,
  createRateLimiter,
  createWriteGuard,
  type ApprovalStore,
  type PolicyEngine,
  type PolicyMatch,
  type RateLimiter,
  type WriteGuard,
} from "./governance/index.js";
import {
  createDecisionLayer,
  createDiscoveryMcpTools,
  type DecisionLayer,
  type DiscoveryMcpToolsBundle,
} from "./discovery/index.js";
import { createShieldBridge, type ShieldBridge, type ShieldFetchFn } from "./shield/index.js";
import {
  MCP_REFRESH_CATALOG_KIND,
  createJobQueue,
  createJobRunner,
  type JobQueue,
  type JobRunner,
} from "./jobs/index.js";
import {
  createOutbox,
  createWebhookSender,
  type WebhookOutbox,
  type WebhookSender,
} from "./events/index.js";
import {
  createArtifactGateway,
  createFilesystemStore,
  type ArtifactGateway,
} from "./artifacts/index.js";
import {
  buildHealthSnapshot,
  createAttentionInbox,
  createAuditLog,
  createCsvExporter,
  createTracer,
  createUsageMeter,
  type AttentionInbox,
  type AuditLog,
  type Tracer,
  type UsageMeter,
} from "./observability/index.js";
import {
  createRestHandler,
  type PageResult,
  type PaginationInput,
  type RestPorts,
} from "./rest/index.js";

export interface GatewayOptions {
  config: GatewayConfig;
  db?: Db;
  clock?: Clock;
  id?: IdGenerator;
  version?: string;
  consoleEnabled?: boolean;
  entitlementProvider?: EntitlementProvider;
  jwksResolver?: AuthDeps["jwksResolver"];
  fetchFn?: ShieldFetchFn;
  resolveHost?: (hostname: string) => Promise<string[]>;
}

export interface GatewayServices {
  migrator: SchemaMigrator;
  auth: AuthEngine;
  vault: Vault;
  vaultRepo: VaultRepository;
  ssrf: SsrfGuard;
  schemaValidator: SchemaValidator;
  hardening: Hardening;
  skills: SkillRegistry;
  skillsMcp: SkillsMcpTools;
  federation: FederationService;
  federationMcp: FederationMcpToolRegistry;
  policy: PolicyEngine;
  approvals: ApprovalStore;
  writeGuard: WriteGuard;
  rateLimiter: RateLimiter;
  decisions: DecisionLayer;
  discoveryMcp: DiscoveryMcpToolsBundle;
  shield: ShieldBridge;
  jobs: JobQueue;
  jobRunner: JobRunner;
  outbox: WebhookOutbox;
  webhookSender: WebhookSender;
  artifacts: ArtifactGateway;
  audit: AuditLog;
  tracer: Tracer;
  usage: UsageMeter;
  attention: AttentionInbox;
}

export interface GatewayInstance {
  readonly config: GatewayConfig;
  readonly db: Db;
  readonly handler: Handler;
  readonly services: GatewayServices;
  close(): void;
}

function deriveSecretKey(config: GatewayConfig, purpose: string): Uint8Array {
  const active =
    config.vaultKeys.find((k) => k.keyId === config.activeVaultKeyId) ??
    config.vaultKeys[0];
  const material = active?.keyMaterial ?? "agentsea-default-ephemeral-key";
  return createHash("sha256").update(`${purpose}:`).update(material, "utf8").digest();
}

function paginateArray<T>(
  allItems: readonly T[],
  query: PaginationInput
): PageResult<T> {
  const limit = Math.min(200, Math.max(1, query.limit ?? 50));
  let offset = 0;
  if (query.cursor !== undefined && query.cursor !== "") {
    if (!/^(0|[1-9]\d*)$/.test(query.cursor)) {
      throw new GatewayError("BAD_REQUEST", "Invalid pagination cursor");
    }
    offset = Number.parseInt(query.cursor, 10);
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new GatewayError("BAD_REQUEST", "Invalid pagination cursor");
    }
  }
  const slice = allItems.slice(offset, offset + limit);
  const nextCursor = offset + limit < allItems.length ? String(offset + limit) : undefined;
  return { items: slice, ...(nextCursor ? { nextCursor } : {}) };
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
      ...extraHeaders,
    },
  });
}

function asString(value: Json | undefined, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", `Field "${field}" must be a non-empty string`);
  }
  return value.trim();
}

function asOptionalString(value: Json | undefined): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

function asOptionalJsonObject(value: Json | undefined): JsonObject {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as JsonObject;
  }
  return {};
}

export function createGateway(options: GatewayOptions): GatewayInstance {
  const { config } = options;
  const clock: Clock = options.clock ?? defaultClock;
  const id: IdGenerator = options.id ?? (() => createUuidV7(clock.now()));
  const version = options.version ?? "1.0.0";
  const consoleEnabled = options.consoleEnabled ?? true;

  const ownsDb = !options.db;
  const db: Db = options.db ?? createSqliteDb(config.databasePath, { initSchema: false });
  const deps: Deps = { db, clock, id };

  // 1. Schema migration + baseline tenant + built-in AgentSea skills
  const migrator = createSchemaMigrator({
    db,
    clock,
    ensurePersonalTenant: true,
  });
  try {
    migrator.migrate();
    ensureTenant(db, "personal", "free", clock.now());
    seedBuiltins(db, "personal", clock.now());
  } catch (err) {
    if (ownsDb) {
      db.close();
    }
    throw err;
  }

  // 2. Auth & Security primitives
  const auth = createAuth({
    config,
    clock,
    db,
    jwksResolver: options.jwksResolver,
  });

  const vault = createVault({
    keys: config.vaultKeys,
    activeKeyId: config.activeVaultKeyId,
  });
  const vaultRepo = createVaultRepository({ ...deps, vault });

  const selfHosts: string[] = [];
  try {
    selfHosts.push(new URL(config.publicBaseUrl).hostname);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[agentsea-mcp-gateway] invalid publicBaseUrl ignored for selfHosts: ${msg}\n`);
  }
  const ssrf = createSsrfGuard({
    allowLoopbackUpstream: config.allowLoopbackUpstream,
    selfHosts,
    resolveHost: options.resolveHost,
    fetchFn: options.fetchFn,
  });

  const schemaValidator = createSchemaValidator();
  const hardening = createHardening({
    allowedHosts: config.allowedHosts,
    allowedOrigins: config.allowedOrigins,
  });

  // 3. Observability
  const audit = createAuditLog(deps);
  const tracer = createTracer(deps);
  const usage = createUsageMeter(deps);
  const attention = createAttentionInbox(deps);
  const csv = createCsvExporter();

  // 4. Governance
  const policy = createPolicyEngine({ db, clock, id, defaultEffect: "deny" });
  const approvals = createApprovalStore({
    db,
    clock,
    id,
    allowSelfApproveInPersonalMode:
      config.authMode === "personal" || config.authMode === "disabled",
  });
  const writeGuard = createWriteGuard();
  const rateLimiter = createRateLimiter({
    db,
    clock,
    authMode: config.authMode,
    planLimits: config.planLimits,
  });

  // 5. Skills
  const skills = createSkillRegistry({
    ...deps,
    kitSkillsEnabled: config.kitSkillsEnabled,
    kitSkillsLeaseSeconds: config.kitSkillsLeaseSeconds,
    entitlementProvider: options.entitlementProvider,
  });
  const skillsMcp = createSkillsMcpTools(skills);

  // 6. Federation & Quarantine
  const federation = createFederation({
    ...deps,
    safeFetch: (url, init) => ssrf.safeFetch(url, init),
    getSecret: async (tenantId, secretId) => {
      const plaintext = await vaultRepo.getSecret(tenantId, secretId);
      return { headerName: "Authorization", headerValue: `Bearer ${plaintext}` };
    },
    validateUrl: async (url) => {
      await ssrf.assertSafeUrl(url);
    },
    onAudit: (evt) => {
      try {
        ensureTenant(db, evt.tenantId, "free", clock.now());
        audit.append({
          tenantId: evt.tenantId,
          subject: config.gatewayOwnerSubject,
          action: evt.action,
          resource: evt.resource,
          outcome: evt.outcome,
          traceId: id(),
          detail: evt.detail,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`[agentsea-mcp-gateway] non-fatal federation audit write error: ${msg}\n`);
      }
    },
  });

  const enforceToolGovernance = async (input: {
    ctx: RequestContext;
    tool: CatalogTool;
    connection: UpstreamConnection;
    args: JsonObject;
    approvalId?: string;
  }): Promise<void> => {
    const { ctx, tool, connection, args, approvalId } = input;
    ensureTenant(db, ctx.principal.tenantId, ctx.principal.plan, clock.now());

    // Rate limit
    rateLimiter.consumeCallQuota(ctx.principal.tenantId, ctx.principal.plan);

    // Schema validation + ReDoS guard
    const validation = schemaValidator.validate(tool.inputSchema, args);
    if (!validation.valid) {
      throw new GatewayError("SCHEMA_UNSUPPORTED", "Tool arguments failed schema validation", {
        details: {
          issues: validation.issues.map((i) => ({
            pointer: i.pointer,
            message: i.message,
          })),
        },
      });
    }

    // Policy evaluation
    const evaluation = policy.evaluate({
      tenantId: ctx.principal.tenantId,
      subject: ctx.principal.subject,
      scopes: ctx.principal.scopes,
      toolName: tool.name,
      connectionId: connection.id,
      readOnlyHint: tool.readOnlyHint,
      action: "tool.call",
      defaultEffect: tool.readOnlyHint ? "allow" : "approval",
    });

    if (evaluation.effect === "deny") {
      audit.append({
        tenantId: ctx.principal.tenantId,
        subject: ctx.principal.subject,
        action: "tool.call",
        resource: tool.id,
        outcome: "denied",
        traceId: ctx.traceId,
        detail: { reason: evaluation.reason, ruleId: evaluation.matchedRuleId },
      });
      throw new GatewayError("INSUFFICIENT_SCOPE", `Tool call denied by policy: ${evaluation.reason}`);
    }

    if (evaluation.effect === "approval") {
      if (!approvalId) {
        const pending = approvals.createPendingApproval({
          tenantId: ctx.principal.tenantId,
          subject: ctx.principal.subject,
          toolId: tool.id,
          toolDigest: tool.digest,
          arguments: args,
        });
        throw new GatewayError("APPROVAL_REQUIRED", "Single-use approval required before execution", {
          details: { approvalId: pending.id, expiresAt: pending.expiresAt, toolId: tool.id },
        });
      }
      approvals.consumeApproval({
        tenantId: ctx.principal.tenantId,
        approvalId,
        subject: ctx.principal.subject,
        toolId: tool.id,
        toolDigest: tool.digest,
        arguments: args,
      });
    }
  };

  const federationMcp = createFederationMcpTools(federation, {
    beforeDispatch: async ({ ctx, tool, connection, args }) => {
      const approvalId =
        typeof args._approvalId === "string" ? args._approvalId : undefined;
      const cleanArgs: JsonObject = { ...args };
      delete cleanArgs._approvalId;
      await enforceToolGovernance({ ctx, tool, connection, args: cleanArgs, approvalId });
    },
  });

  // 7. Discovery, Decision Layer & Shield Quota Bridge
  const decisions = createDecisionLayer({ db, clock });
  const shield = createShieldBridge({
    url: config.shield?.url,
    token: config.shield?.token,
    timeoutMs: config.shield?.timeoutMs ?? 3_000,
    clock,
    fetchFn: options.fetchFn,
  });

  const discoveryMcp = createDiscoveryMcpTools({
    decisionLayer: decisions,
    getCandidates: (ctx) => {
      ensureTenant(db, ctx.principal.tenantId, ctx.principal.plan, clock.now());
      const candidates: DiscoveryCandidate[] = [];
      const hasSkillsRead =
        ctx.principal.scopes.includes("skills:read") ||
        ctx.principal.authMethod === "personal" ||
        ctx.principal.authMethod === "disabled";
      if (hasSkillsRead) {
        const skillRes = skills.listSkills(ctx.principal, { includeDisabled: false, limit: 200 });
        for (const s of skillRes.skills) {
          candidates.push({
            id: `skill:${s.slug}`,
            kind: "skill",
            name: s.name,
            description: s.description,
            sourceId: s.id,
            authorized: true,
            quarantined: false,
          });
        }
      }
      const hasMcpInvoke =
        ctx.principal.scopes.includes("mcp:invoke") ||
        ctx.principal.authMethod === "personal" ||
        ctx.principal.authMethod === "disabled";
      const tools = federation.listTools(ctx.principal.tenantId, { limit: 200 });
      for (const t of tools) {
        candidates.push({
          id: `tool:${t.id}`,
          kind: "tool",
          name: t.name,
          description: t.description,
          sourceId: t.connectionId,
          authorized: hasMcpInvoke && t.status === "approved",
          quarantined: t.status !== "approved",
        });
      }
      return candidates;
    },
  });

  // 8. Durable Jobs, Outbox Webhooks & FS Artifacts
  const jobs = createJobQueue(deps);
  const jobRunner = createJobRunner({ ...deps, queue: jobs });
  jobRunner.register(MCP_REFRESH_CATALOG_KIND, async (payload, jobCtx) => {
    const connectionId = asString(payload.connectionId, "connectionId");
    const tenantId = jobCtx.job.tenantId;
    const report = await federation.syncConnection(tenantId, connectionId, {
      signal: jobCtx.signal,
    });
    if (report.quarantined > 0) {
      attention.raise({
        tenantId,
        category: "tool_quarantine",
        severity: "warning",
        title: `Quarantined ${report.quarantined} tool(s) on connection ${connectionId}`,
        detail: {
          connectionId,
          quarantinedTools: [...report.quarantinedTools],
        },
      });
    }
    return report as unknown as JsonObject;
  });

  const outbox = createOutbox({
    ...deps,
    validateUrl: (url) => {
      if (!url.startsWith("https://") && !(config.allowLoopbackUpstream && url.startsWith("http://127.0.0.1"))) {
        throw new GatewayError("SSRF_BLOCKED", "Webhook URL must use HTTPS");
      }
    },
  });
  const webhookSender = createWebhookSender({
    clock,
    safeFetch: (url, init) => ssrf.safeFetch(url, init),
    getSecret: async (tenantId, secretId) => vaultRepo.getSecret(tenantId, secretId),
  });

  const fsStore = createFilesystemStore({ artifactsDir: config.artifactsDir });
  const artifacts = createArtifactGateway({
    ...deps,
    store: fsStore,
    intentSecret: deriveSecretKey(config, "ags-artifact-intent:v1"),
  });

  // 9. Helper to build RequestContext from McpCallContext
  const toRequestContext = (ctx: McpCallContext): RequestContext => ({
    principal: ctx.principal,
    traceId: ctx.traceId,
    signal: ctx.signal,
  });

  // 10. MCP Streamable HTTP Handler (`/mcp`)
  const mcpSessions = createMcpSessionStore({ clock, id });
  const mcpHandler = createMcpHandler({
    hardening,
    sessions: mcpSessions,
    allowedHosts: config.allowedHosts,
    allowedOrigins: config.allowedOrigins,
    clock,
    id,
    serverInfo: { name: "agentsea-mcp-gateway", version },
    instructions:
      "AgentSea MCP Gateway (https://mcp.agentsea.space) — Skills over MCP, Federated Tools with SHA-256 Quarantine, Deterministic Discovery, and ags-gateway-shield Quota Bridge.",
    resolvePrincipal: async (req) => {
      const principal = await auth.authenticate(req);
      ensureTenant(db, principal.tenantId, principal.plan, clock.now());
      seedBuiltins(db, principal.tenantId, clock.now());
      return principal;
    },
    ports: {
      toolsList: (_params, ctx) => {
        const defs: McpToolDefinition[] = [
          ...skillsMcp.listToolDefinitions(ctx.principal),
          ...federation.listExposedTools(ctx.principal.tenantId),
          ...discoveryMcp.definitions,
          shield.mcpTool.definition,
        ];
        // Deduplicate by name preserving first registration order
        const seen = new Set<string>();
        const unique: McpToolDefinition[] = [];
        for (const d of defs) {
          if (!seen.has(d.name)) {
            seen.add(d.name);
            unique.push(d);
          }
        }
        return { tools: unique };
      },
      toolsCall: async ({ name, arguments: rawArgs }, ctx): Promise<McpToolCallResult> => {
        const startMs = clock.now();
        const reqCtx = toRequestContext(ctx);
        const args = rawArgs ?? {};
        let isError = false;
        try {
          let result: McpToolCallResult;
          if (skillsMcp.canHandleTool(name)) {
            result = await skillsMcp.callTool(ctx.principal, name, args);
          } else if (federationMcp.has(name)) {
            result = await federationMcp.call(reqCtx, name, args);
          } else if (
            name === "capabilities_search" ||
            name === "decisions_route" ||
            name === "decisions_test" ||
            name === "decisions_get_config"
          ) {
            result = await discoveryMcp.call(name, reqCtx, args);
          } else if (name === "shield_quota_status") {
            result = await shield.mcpTool.handler(reqCtx, args);
          } else {
            result = await federation.invokeExposedTool(reqCtx, name, args);
          }
          isError = result.isError === true;
          return result;
        } catch (err) {
          isError = true;
          if (err instanceof GatewayError) {
            return {
              isError: true,
              content: [{ type: "text", text: JSON.stringify(err.toEnvelope(ctx.traceId)) }],
            };
          }
          throw err;
        } finally {
          const latencyMs = Math.max(0, clock.now() - startMs);
          try {
            usage.recordCall(ctx.principal.tenantId, latencyMs, isError);
            audit.append({
              tenantId: ctx.principal.tenantId,
              subject: ctx.principal.subject,
              action: `mcp.tools.call:${name}`,
              resource: name,
              outcome: isError ? "error" : "ok",
              traceId: ctx.traceId,
              detail: { latencyMs },
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            process.stderr.write(`[agentsea-mcp-gateway] non-fatal telemetry record error: ${msg}\n`);
          }
        }
      },
      skillsList: (params, ctx) => skillsMcp.handleSkillsList(ctx.principal, params),
      skillsGet: (params, ctx) => skillsMcp.handleSkillsGet(ctx.principal, params),
      resourcesList: (params, ctx) => skillsMcp.handleResourcesList(ctx.principal, params),
      resourcesRead: (params, ctx) => skillsMcp.handleResourcesRead(ctx.principal, params),
      promptsList: () => ({ prompts: [] }),
    },
  });

  // 11. REST `/api/v1/*` Hono Handler
  const restPorts: RestPorts = {
    authenticate: async (req) => {
      // Support both Console HttpOnly session cookie (with CSRF check on writes) AND Bearer/Personal/OAuth auth
      const cookieHeader = req.headers.get("cookie");
      let principal: Principal;
      if (cookieHeader && cookieHeader.includes("ags_console_session=")) {
        const res = await auth.authenticateConsoleCookie(req);
        principal = res.principal;
      } else {
        principal = await auth.authenticate(req);
      }
      ensureTenant(db, principal.tenantId, principal.plan, clock.now());
      seedBuiltins(db, principal.tenantId, clock.now());
      return principal;
    },
    enforceWriteGuard: (principal, method, path) => {
      writeGuard.check({ principal, method, path });
    },
    getCapabilities: () => ({
      service: "@agentsea/mcp-gateway",
      version,
      authMode: config.authMode,
      transports: ["streamable-http"],
      protocols: [...SUPPORTED_MCP_PROTOCOLS],
      features: {
        skills: true,
        federation: true,
        quarantine: true,
        approvals: true,
        jobs: true,
        webhooks: true,
        artifacts: true,
        diagnostics: true,
        console: consoleEnabled,
        kitSkills: config.kitSkillsEnabled,
        shield: shield.configured,
      },
      plan: { tier: "free" },
    }),
    skills: {
      list: (ctx, query) => {
        const list = skills.library.listSkills(ctx.principal.tenantId, {
          includeDisabled: true,
          includeKit: true,
        });
        return paginateArray<SkillRecord>(list, query);
      },
      create: (ctx, input) =>
        skills.library.createSkill(ctx.principal.tenantId, {
          slug: asString(input.slug, "slug"),
          name: asString(input.name, "name"),
          description: asOptionalString(input.description) ?? "",
          content: asString(input.content, "content"),
          manifest: asOptionalJsonObject(input.manifest),
          enabled: typeof input.enabled === "boolean" ? input.enabled : true,
          kit: typeof input.kit === "boolean" ? input.kit : false,
          kitId: asOptionalString(input.kitId) ?? null,
        }),
      get: (ctx, skillId) => {
        try {
          return skills.library.getSkill(ctx.principal.tenantId, skillId);
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
      update: (ctx, skillId, input) => {
        try {
          return skills.library.updateSkill(ctx.principal.tenantId, skillId, {
            name: asOptionalString(input.name),
            description: asOptionalString(input.description),
            content: asOptionalString(input.content),
            manifest: input.manifest ? asOptionalJsonObject(input.manifest) : undefined,
            enabled: typeof input.enabled === "boolean" ? input.enabled : undefined,
          });
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
      delete: (ctx, skillId) => {
        try {
          skills.library.deleteSkill(ctx.principal.tenantId, skillId);
          return true;
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return false;
          throw err;
        }
      },
      rollback: (ctx, skillId, input) => {
        const targetVersion = Number(input.versionNum ?? input.version);
        if (!Number.isInteger(targetVersion) || targetVersion < 1) {
          throw new GatewayError("BAD_REQUEST", "version must be a positive integer");
        }
        return skills.library.rollbackSkill(ctx.principal.tenantId, skillId, targetVersion);
      },
    },
    connections: {
      list: (ctx, query) => {
        const list = federation.listConnections(ctx.principal.tenantId, { includeDisabled: true });
        return paginateArray(list, query);
      },
      create: async (ctx, input) => {
        rateLimiter.checkConnectionLimit(ctx.principal.tenantId, ctx.principal.plan);
        let secretId: string | null = asOptionalString(input.secretId) ?? null;
        if (typeof input.secretPlaintext === "string" && input.secretPlaintext.length > 0) {
          const sid = id();
          await vaultRepo.putSecret(ctx.principal.tenantId, sid, input.secretPlaintext);
          secretId = sid;
        }
        const exposureProfile =
          input.exposureProfile === "hybrid" || input.exposureProfile === "direct"
            ? (input.exposureProfile as ExposureProfile)
            : "on_demand";
        return federation.createConnection(ctx.principal.tenantId, {
          name: asString(input.name, "name"),
          url: asString(input.url, "url"),
          secretId,
          exposureProfile,
          enabled: typeof input.enabled === "boolean" ? input.enabled : true,
        });
      },
      get: (ctx, connId) => {
        try {
          return federation.getConnection(ctx.principal.tenantId, connId);
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
      update: async (ctx, connId, input) => {
        try {
          return await federation.updateConnection(ctx.principal.tenantId, connId, {
            name: asOptionalString(input.name),
            url: asOptionalString(input.url),
            enabled: typeof input.enabled === "boolean" ? input.enabled : undefined,
            exposureProfile:
              input.exposureProfile === "on_demand" ||
              input.exposureProfile === "hybrid" ||
              input.exposureProfile === "direct"
                ? (input.exposureProfile as ExposureProfile)
                : undefined,
          });
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
      delete: (ctx, connId) => {
        try {
          federation.deleteConnection(ctx.principal.tenantId, connId);
          return true;
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return false;
          throw err;
        }
      },
      sync: (ctx, connId) => federation.syncConnection(ctx.principal.tenantId, connId),
    },
    tools: {
      list: (ctx, query) => {
        const list = federation.listTools(ctx.principal.tenantId, {
          connectionId: query.connectionId,
          status:
            query.status === "quarantined" ||
            query.status === "approved" ||
            query.status === "blocked"
              ? (query.status as ToolStatus)
              : undefined,
          limit: 200,
        });
        return paginateArray(list, query);
      },
      approve: (ctx, toolId, input) => {
        const digest = asString(input.digest ?? input.expectedDigest, "digest");
        return federation.approveTool(ctx.principal.tenantId, toolId, digest);
      },
      block: (ctx, toolId) => federation.blockTool(ctx.principal.tenantId, toolId),
      call: async (ctx, toolId, input) => {
        const args = asOptionalJsonObject(input.arguments ?? input.input);
        const approvalId = asOptionalString(input.approvalId);
        const res = await federation.invokeTool(ctx, toolId, args, {
          beforeDispatch: async ({ tool, connection }) => {
            await enforceToolGovernance({ ctx, tool, connection, args, approvalId });
          },
        });
        return res as unknown as Json;
      },
    },
    policies: {
      list: (ctx, query) => {
        const rules = policy.listRules(ctx.principal.tenantId, { enabledOnly: false });
        return paginateArray<PolicyRule>(rules, query);
      },
      create: (ctx, input) => {
        const priority = typeof input.priority === "number" ? input.priority : 100;
        const effect =
          input.effect === "allow" || input.effect === "deny" || input.effect === "approval"
            ? input.effect
            : "deny";
        return policy.addRule(ctx.principal.tenantId, {
          priority,
          match: asOptionalJsonObject(input.match) as unknown as PolicyMatch,
          effect,
          enabled: typeof input.enabled === "boolean" ? input.enabled : true,
        });
      },
      delete: (ctx, ruleId) => {
        try {
          policy.deleteRule(ctx.principal.tenantId, ruleId);
          return true;
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return false;
          throw err;
        }
      },
      evaluate: (ctx, input) =>
        policy.evaluate({
          tenantId: ctx.principal.tenantId,
          subject: asOptionalString(input.subject) ?? ctx.principal.subject,
          scopes: ctx.principal.scopes,
          toolName: asString(input.toolName ?? input.toolId, "toolName"),
          connectionId: asOptionalString(input.connectionId),
          readOnlyHint: typeof input.readOnlyHint === "boolean" ? input.readOnlyHint : false,
          action: asOptionalString(input.action) ?? "tool.call",
        }),
    },
    approvals: {
      list: (ctx, query) => {
        const list = approvals.listApprovals(ctx.principal.tenantId, {
          status:
            query.status === "pending" ||
            query.status === "approved" ||
            query.status === "denied" ||
            query.status === "consumed"
              ? query.status
              : undefined,
        });
        return paginateArray(list, query);
      },
      approve: (ctx, approvalId) =>
        approvals.decideApproval(
          ctx.principal.tenantId,
          approvalId,
          ctx.principal.subject,
          "approved",
          ctx.principal.scopes
        ),
      deny: (ctx, approvalId) =>
        approvals.decideApproval(
          ctx.principal.tenantId,
          approvalId,
          ctx.principal.subject,
          "denied",
          ctx.principal.scopes
        ),
    },
    jobs: {
      list: (ctx, query) =>
        jobs.list(ctx.principal.tenantId, {
          cursor: query.cursor,
          limit: query.limit,
          status:
            query.status === "queued" ||
            query.status === "running" ||
            query.status === "succeeded" ||
            query.status === "failed" ||
            query.status === "cancelled"
              ? query.status
              : undefined,
        }),
      create: (ctx, input, idempotencyKey) => {
        rateLimiter.checkConcurrentJobsLimit(ctx.principal.tenantId, ctx.principal.plan);
        return jobs.enqueue({
          tenantId: ctx.principal.tenantId,
          subject: ctx.principal.subject,
          kind: asString(input.kind, "kind"),
          payload: asOptionalJsonObject(input.payload),
          idempotencyKey: idempotencyKey ?? asOptionalString(input.idempotencyKey),
        });
      },
      get: (ctx, jobId) => jobs.get(ctx.principal.tenantId, jobId) ?? undefined,
      cancel: (ctx, jobId) => jobs.cancel(ctx.principal.tenantId, jobId),
      retry: (ctx, jobId) => jobs.retry(ctx.principal.tenantId, jobId),
    },
    webhooks: {
      list: (ctx, query) => paginateArray(outbox.listSubscriptions(ctx.principal.tenantId), query),
      create: async (ctx, input) => {
        const url = asString(input.url, "url");
        await ssrf.assertSafeUrl(url);
        const secretPlaintext =
          asOptionalString(input.secret) ?? sha256Hex(id()).slice(0, 32);
        const secretId = id();
        await vaultRepo.putSecret(ctx.principal.tenantId, secretId, secretPlaintext);
        const events = Array.isArray(input.events)
          ? input.events.filter((e): e is string => typeof e === "string")
          : ["*"];
        return outbox.subscribe({
          tenantId: ctx.principal.tenantId,
          url,
          events,
          secretId,
          enabled: typeof input.enabled === "boolean" ? input.enabled : true,
        });
      },
      delete: (ctx, subId) => {
        try {
          outbox.unsubscribe(ctx.principal.tenantId, subId);
          return true;
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return false;
          throw err;
        }
      },
    },
    artifacts: {
      list: (ctx, query) =>
        artifacts.list(ctx.principal.tenantId, { cursor: query.cursor, limit: query.limit }),
      create: async (ctx, input) => {
        const filename = asString(input.filename, "filename");
        const mimeType = asOptionalString(input.mimeType) ?? "application/octet-stream";
        const dataBase64 = asOptionalString(input.dataBase64) ?? "";
        const bytes = Buffer.from(dataBase64, "base64");
        return artifacts.put({
          tenantId: ctx.principal.tenantId,
          subject: ctx.principal.subject,
          filename,
          mimeType,
          bytes,
        });
      },
      get: (ctx, artifactId) => {
        try {
          return artifacts.getMetadata(ctx.principal.tenantId, artifactId);
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
      delete: async (ctx, artifactId) => {
        try {
          await artifacts.delete(ctx.principal.tenantId, artifactId);
          return true;
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return false;
          throw err;
        }
      },
      uploadTransfer: async (ctx, artifactId, bytes, meta) =>
        artifacts.put({
          tenantId: ctx.principal.tenantId,
          subject: ctx.principal.subject,
          artifactId,
          filename: `${artifactId}.bin`,
          mimeType: meta.contentType || "application/octet-stream",
          bytes,
          intentToken: meta.intent,
        }),
      downloadTransfer: async (ctx, artifactId) => {
        try {
          const res = await artifacts.get(ctx.principal.tenantId, artifactId);
          return {
            body: res.bytes,
            mimeType: res.record.mimeType,
            filename: res.record.filename,
            sha256: res.record.sha256,
          };
        } catch (err) {
          if (err instanceof GatewayError && err.code === "not_found") return undefined;
          throw err;
        }
      },
    },
    diagnostics: {
      audit,
      tracer,
      usage,
      attention,
      csv,
      health: (ctx) =>
        buildHealthSnapshot({
          tenantId: ctx.principal.tenantId,
          clock,
          db,
          audit,
          usage,
          attention,
        }),
    },
    shield: {
      getQuotaStatus: (ctx) =>
        shield.getQuotaStatus({ tenantId: ctx.principal.tenantId, signal: ctx.signal }),
    },
  };

  const restHandler = createRestHandler({
    ...restPorts,
    db,
    clock,
    id,
  });

  // 12. Landing & public discovery handler (`/`, `/healthz`, `/llms.txt`)
  const landingHandler = createLandingHandler({
    publicBaseUrl: config.publicBaseUrl,
    authMode: config.authMode,
    version,
    kitSkillsEnabled: config.kitSkillsEnabled,
    shieldConfigured: shield.configured,
    clock,
    id,
    hardening,
    allowedHosts: config.allowedHosts,
    allowedOrigins: config.allowedOrigins,
    healthCheck: () => {
      try {
        const row = db.get<{ ok: number }>("SELECT 1 AS ok");
        return { ok: row?.ok === 1 };
      } catch (err) {
        return { ok: false, reason: err instanceof Error ? err.message : "db_error" };
      }
    },
  });

  // 13. Top-level router composing all endpoints
  const handler: Handler = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const { pathname } = url;

    // RFC 9728 OAuth Protected Resource Metadata
    if (
      request.method === "GET" &&
      (pathname === "/.well-known/oauth-protected-resource" ||
        pathname === "/.well-known/oauth-protected-resource/mcp")
    ) {
      return jsonResponse(auth.getProtectedResourceMetadata(), 200);
    }

    // Console session login exchange (strips mcp:invoke for strict SoD)
    if (request.method === "POST" && pathname === "/api/v1/console/session") {
      const traceId = id();
      try {
        const principal = await auth.authenticate(request);
        const consolePrincipal = toConsolePrincipal(principal);
        const sealed = auth.createConsoleSession(consolePrincipal);
        return jsonResponse(
          {
            data: {
              tenantId: consolePrincipal.tenantId,
              subject: consolePrincipal.subject,
              plan: consolePrincipal.plan,
              csrfToken: sealed.csrfToken,
              expiresAt: sealed.expiresAt,
            },
            meta: { requestId: traceId },
          },
          200,
          { "Set-Cookie": sealed.setCookieHeader }
        );
      } catch (err) {
        if (err instanceof GatewayError) {
          return jsonResponse(err.toEnvelope(traceId), err.httpStatus);
        }
        return jsonResponse(
          new GatewayError("INTERNAL_ERROR", "Unable to establish console session").toEnvelope(traceId),
          500
        );
      }
    }

    // Public discovery, healthz, llms.txt & landing page
    if (
      pathname === "/" ||
      pathname === "/healthz" ||
      pathname === "/llms.txt"
    ) {
      return landingHandler(request);
    }

    // Streamable HTTP MCP endpoint
    if (pathname === "/mcp" || pathname === "/mcp/") {
      return mcpHandler(request);
    }

    // REST Management API v1
    if (pathname === "/api/v1" || pathname.startsWith("/api/v1/")) {
      return restHandler(request);
    }

    const traceId = id();
    const notFound = new GatewayError("NOT_FOUND", `Route not found: ${pathname}`);
    return jsonResponse(notFound.toEnvelope(traceId), notFound.httpStatus);
  };

  let closed = false;

  return {
    config,
    db,
    handler,
    services: {
      migrator,
      auth,
      vault,
      vaultRepo,
      ssrf,
      schemaValidator,
      hardening,
      skills,
      skillsMcp,
      federation,
      federationMcp,
      policy,
      approvals,
      writeGuard,
      rateLimiter,
      decisions,
      discoveryMcp,
      shield,
      jobs,
      jobRunner,
      outbox,
      webhookSender,
      artifacts,
      audit,
      tracer,
      usage,
      attention,
    },
    close() {
      if (closed) {
        return;
      }
      closed = true;
      if (ownsDb) {
        db.close();
      }
    },
  };
}
