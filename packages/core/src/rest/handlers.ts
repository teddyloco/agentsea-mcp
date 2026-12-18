/**
 * Typed injectable `RestPorts`, request parsing helpers, scope guards,
 * bounded body readers, and route handler builders for `/api/v1/*`.
 *
 * Canonical specs: FR-mcp-gateway-008, BR-mcp-gateway-002, TECH-SPEC.md §5, api-map.md.
 */

import type { Context, MiddlewareHandler } from "hono";
import { z } from "zod";
import {
  GatewayError,
  REST_MAX_BODY_BYTES,
  type ApprovalRecord,
  type ArtifactRecord,
  type AttentionSeverity,
  type AttentionStatus,
  type AuthMode,
  type CatalogTool,
  type Clock,
  type Db,
  type DurableJob,
  type IdGenerator,
  type Json,
  type JsonObject,
  type PlanTier,
  type PolicyEvaluation,
  type PolicyRule,
  type Principal,
  type RequestContext,
  type Scope,
  type ShieldQuotaStatus,
  type SkillRecord,
  type UpstreamConnection,
  type UpstreamSyncReport,
  type WebhookSubscription,
} from "../contracts.js";
import {
  DEFAULT_PAGE_LIMIT,
  DEFAULT_USAGE_DAYS,
  MAX_PAGE_LIMIT,
  buildHealthSnapshot,
  createCsvExporter,
  type AttentionInbox,
  type AuditLog,
  type CsvExporter,
  type HealthSnapshot,
  type Tracer,
  type UsageMeter,
} from "../observability/index.js";
import { jsonSuccess, noContentResponse } from "./errors.js";

export const DEFAULT_ARTIFACT_TRANSFER_MAX_BYTES = 16 * 1024 * 1024; // 16 MiB

export interface PageResult<T> {
  items: readonly T[];
  nextCursor?: string;
}

export interface PaginationInput {
  cursor?: string;
  limit?: number;
}

export interface CapabilitiesInfo {
  service: string;
  version: string;
  authMode: AuthMode;
  transports: readonly string[];
  protocols: readonly string[];
  features: Record<string, boolean>;
  plan?: { tier: PlanTier };
}

export interface SkillsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput
  ): Promise<PageResult<SkillRecord>> | PageResult<SkillRecord>;
  create(ctx: RequestContext, input: JsonObject): Promise<SkillRecord> | SkillRecord;
  get(
    ctx: RequestContext,
    id: string
  ): Promise<SkillRecord | undefined> | SkillRecord | undefined;
  update(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<SkillRecord | undefined> | SkillRecord | undefined;
  delete(ctx: RequestContext, id: string): Promise<boolean> | boolean;
  rollback(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<SkillRecord | undefined> | SkillRecord | undefined;
  run?(
    ctx: RequestContext,
    id: string,
    input: JsonObject,
    idempotencyKey?: string
  ): Promise<{ status?: 200 | 202; result: Json }> | { status?: 200 | 202; result: Json };
  installFromLibrary?(
    ctx: RequestContext,
    input: JsonObject
  ): Promise<SkillRecord> | SkillRecord;
}

export interface ConnectionsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput
  ): Promise<PageResult<UpstreamConnection>> | PageResult<UpstreamConnection>;
  create(
    ctx: RequestContext,
    input: JsonObject
  ): Promise<UpstreamConnection> | UpstreamConnection;
  get(
    ctx: RequestContext,
    id: string
  ): Promise<UpstreamConnection | undefined> | UpstreamConnection | undefined;
  update(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<UpstreamConnection | undefined> | UpstreamConnection | undefined;
  delete(ctx: RequestContext, id: string): Promise<boolean> | boolean;
  sync(
    ctx: RequestContext,
    id: string
  ): Promise<UpstreamSyncReport | undefined> | UpstreamSyncReport | undefined;
  approveTool?(
    ctx: RequestContext,
    connectionId: string,
    input: JsonObject
  ): Promise<CatalogTool | undefined> | CatalogTool | undefined;
}

export interface ToolsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput & { connectionId?: string; status?: string }
  ): Promise<PageResult<CatalogTool>> | PageResult<CatalogTool>;
  approve(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<CatalogTool | undefined> | CatalogTool | undefined;
  block(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<CatalogTool | undefined> | CatalogTool | undefined;
  call(
    ctx: RequestContext,
    id: string,
    input: JsonObject,
    idempotencyKey?: string
  ): Promise<Json> | Json;
}

export interface PoliciesPort {
  list(
    ctx: RequestContext,
    query: PaginationInput
  ): Promise<PageResult<PolicyRule>> | PageResult<PolicyRule>;
  create(ctx: RequestContext, input: JsonObject): Promise<PolicyRule> | PolicyRule;
  get?(
    ctx: RequestContext,
    id: string
  ): Promise<PolicyRule | undefined> | PolicyRule | undefined;
  update?(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<PolicyRule | undefined> | PolicyRule | undefined;
  delete(ctx: RequestContext, id: string): Promise<boolean> | boolean;
  evaluate(ctx: RequestContext, input: JsonObject): Promise<PolicyEvaluation> | PolicyEvaluation;
}

export interface ApprovalsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput & { status?: string }
  ): Promise<PageResult<ApprovalRecord>> | PageResult<ApprovalRecord>;
  approve(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<ApprovalRecord | undefined> | ApprovalRecord | undefined;
  deny(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<ApprovalRecord | undefined> | ApprovalRecord | undefined;
}

export interface JobsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput & { status?: string }
  ): Promise<PageResult<DurableJob>> | PageResult<DurableJob>;
  create(
    ctx: RequestContext,
    input: JsonObject,
    idempotencyKey?: string
  ): Promise<DurableJob> | DurableJob;
  get(
    ctx: RequestContext,
    id: string
  ): Promise<DurableJob | undefined> | DurableJob | undefined;
  cancel(
    ctx: RequestContext,
    id: string
  ): Promise<DurableJob | undefined> | DurableJob | undefined;
  retry(
    ctx: RequestContext,
    id: string
  ): Promise<DurableJob | undefined> | DurableJob | undefined;
}

export interface WebhooksPort {
  list(
    ctx: RequestContext,
    query: PaginationInput
  ): Promise<PageResult<WebhookSubscription>> | PageResult<WebhookSubscription>;
  create(
    ctx: RequestContext,
    input: JsonObject
  ): Promise<WebhookSubscription> | WebhookSubscription;
  get?(
    ctx: RequestContext,
    id: string
  ): Promise<WebhookSubscription | undefined> | WebhookSubscription | undefined;
  update?(
    ctx: RequestContext,
    id: string,
    input: JsonObject
  ): Promise<WebhookSubscription | undefined> | WebhookSubscription | undefined;
  delete(ctx: RequestContext, id: string): Promise<boolean> | boolean;
}

export interface ArtifactDownload {
  body: Uint8Array;
  mimeType: string;
  filename?: string;
  sha256?: string;
}

export interface ArtifactsPort {
  list(
    ctx: RequestContext,
    query: PaginationInput
  ): Promise<PageResult<ArtifactRecord>> | PageResult<ArtifactRecord>;
  create(ctx: RequestContext, input: JsonObject): Promise<ArtifactRecord> | ArtifactRecord;
  get(
    ctx: RequestContext,
    id: string
  ): Promise<ArtifactRecord | undefined> | ArtifactRecord | undefined;
  delete(ctx: RequestContext, id: string): Promise<boolean> | boolean;
  uploadTransfer(
    ctx: RequestContext,
    id: string,
    bytes: Uint8Array,
    meta: { contentType: string; intent?: string }
  ): Promise<ArtifactRecord> | ArtifactRecord;
  downloadTransfer(
    ctx: RequestContext,
    id: string
  ): Promise<ArtifactDownload | undefined> | ArtifactDownload | undefined;
}

export interface DiagnosticsPort {
  audit: AuditLog;
  tracer: Tracer;
  usage: UsageMeter;
  attention: AttentionInbox;
  csv?: CsvExporter;
  health?: (ctx: RequestContext) => Promise<HealthSnapshot> | HealthSnapshot;
}

export interface ShieldPort {
  getQuotaStatus(ctx: RequestContext): Promise<ShieldQuotaStatus> | ShieldQuotaStatus;
}

export interface RestPorts {
  authenticate: (
    request: Request
  ) => Promise<Principal | null | undefined> | Principal | null | undefined;
  enforceWriteGuard?: (
    principal: Principal,
    method: string,
    path: string
  ) => Promise<void> | void;
  getCapabilities: () => Promise<CapabilitiesInfo> | CapabilitiesInfo;
  skills?: SkillsPort;
  connections?: ConnectionsPort;
  tools?: ToolsPort;
  policies?: PoliciesPort;
  approvals?: ApprovalsPort;
  jobs?: JobsPort;
  webhooks?: WebhooksPort;
  artifacts?: ArtifactsPort;
  diagnostics?: DiagnosticsPort;
  shield?: ShieldPort;
  maxJsonBodyBytes?: number;
  maxArtifactTransferBytes?: number;
}

export interface RestDeps extends RestPorts {
  db?: Db;
  clock: Clock;
  id: IdGenerator;
}

export interface RestVariables {
  traceId: string;
  requestContext?: RequestContext;
  rawBody?: Uint8Array;
}

export type RestEnv = {
  Variables: RestVariables;
};

export type RestContext = Context<RestEnv>;

export function getRequestContext(c: RestContext): RequestContext {
  const ctx = c.get("requestContext");
  if (!ctx) {
    throw new GatewayError("INVALID_TOKEN", "Authentication required");
  }
  return ctx;
}

export function requireScope(scope: Scope): MiddlewareHandler<RestEnv> {
  return async (c, next) => {
    const ctx = getRequestContext(c);
    if (!ctx.principal.scopes.includes(scope)) {
      throw new GatewayError("INSUFFICIENT_SCOPE", `Missing required scope: ${scope}`, {
        details: { requiredScope: scope },
      });
    }
    await next();
  };
}

export function requireAnyScope(scopes: readonly Scope[]): MiddlewareHandler<RestEnv> {
  return async (c, next) => {
    const ctx = getRequestContext(c);
    const matched = scopes.some((scope) => ctx.principal.scopes.includes(scope));
    if (!matched) {
      throw new GatewayError(
        "INSUFFICIENT_SCOPE",
        `Missing required scope (one of: ${scopes.join(", ")})`,
        { details: { requiredAnyScope: [...scopes] } }
      );
    }
    await next();
  };
}

/**
 * Reads up to `maxBytes` from a Web Fetch `Request`, rejecting immediately on
 * oversized `Content-Length` OR streaming overflow with HTTP 413 (`E-mcp-gateway-006`).
 */
export async function readBoundedBody(request: Request, maxBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const parsedLength = Number(contentLengthHeader);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new GatewayError(
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds limit of ${maxBytes} bytes`,
        { details: { maxBytes, contentLength: parsedLength } }
      );
    }
  }

  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel("payload_too_large").catch(() => undefined);
        throw new GatewayError(
          "PAYLOAD_TOO_LARGE",
          `Request body exceeds limit of ${maxBytes} bytes`,
          { details: { maxBytes } }
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1) {
    return chunks[0];
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

export function enforceBodyLimit(maxBytes: number = REST_MAX_BODY_BYTES): MiddlewareHandler<RestEnv> {
  return async (c, next) => {
    const bytes = await readBoundedBody(c.req.raw, maxBytes);
    c.set("rawBody", bytes);
    await next();
  };
}

export function parseJsonObjectBody(
  c: RestContext,
  opts?: { allowEmpty?: boolean }
): JsonObject {
  const bytes = c.get("rawBody") ?? new Uint8Array(0);
  if (bytes.byteLength === 0) {
    if (opts?.allowEmpty) {
      return {};
    }
    throw new GatewayError("BAD_REQUEST", "Request body is required");
  }

  const text = new TextDecoder("utf-8").decode(bytes).trim();
  if (text.length === 0) {
    if (opts?.allowEmpty) {
      return {};
    }
    throw new GatewayError("BAD_REQUEST", "Request body is required");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new GatewayError("BAD_REQUEST", "Malformed JSON request body");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new GatewayError("BAD_REQUEST", "Request body must be a JSON object");
  }
  return parsed as JsonObject;
}

export function parsePaginationQuery(c: RestContext): PaginationInput {
  const cursor = c.req.query("cursor") || undefined;
  const limitRaw = c.req.query("limit");
  if (limitRaw === undefined || limitRaw === "") {
    return { cursor, limit: DEFAULT_PAGE_LIMIT };
  }
  if (!/^\d+$/.test(limitRaw)) {
    throw new GatewayError("BAD_REQUEST", "limit must be a positive integer");
  }
  const parsed = Number.parseInt(limitRaw, 10);
  if (parsed < 1) {
    throw new GatewayError("BAD_REQUEST", "limit must be a positive integer");
  }
  return {
    cursor,
    limit: Math.min(parsed, MAX_PAGE_LIMIT),
  };
}

function parseOptionalTimestamp(raw: string | undefined, name: string): number | undefined {
  if (raw === undefined || raw === "") {
    return undefined;
  }
  if (/^-?\d+$/.test(raw)) {
    const num = Number.parseInt(raw, 10);
    if (Number.isSafeInteger(num)) {
      return num;
    }
  }
  const parsed = Date.parse(raw);
  if (!Number.isNaN(parsed)) {
    return parsed;
  }
  throw new GatewayError("BAD_REQUEST", `Invalid timestamp query parameter: ${name}`);
}

function requirePort<T>(port: T | undefined, name: string): T {
  if (!port) {
    throw new GatewayError("SERVICE_UNAVAILABLE", `Subsystem '${name}' is not configured`);
  }
  return port;
}

function requireParam(c: RestContext, name: string): string {
  const value = c.req.param(name);
  if (!value) {
    throw new GatewayError("BAD_REQUEST", `Missing required route parameter: ${name}`);
  }
  return value;
}

function assertFound<T>(value: T | undefined | null, label: string): T {
  if (value === undefined || value === null) {
    throw new GatewayError("NOT_FOUND", `${label} not found`);
  }
  return value;
}

function sanitizeDownloadFilename(name: string, fallback: string): string {
  const cleaned = name
    .replace(/[\x00-\x1f\x7f"\\/\r\n]/g, "_")
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, 180) : fallback;
}

const attentionTransitionSchema = z
  .object({
    expectedRevision: z.number().int().positive().optional(),
    revision: z.number().int().positive().optional(),
  })
  .refine((v) => v.expectedRevision !== undefined || v.revision !== undefined, {
    message: "expectedRevision must be a positive integer",
  });

const approvalDecideSchema = z.object({
  decision: z.enum(["approve", "deny"]),
  reason: z.string().max(1024).optional(),
});

const VALID_ATTENTION_STATUSES: ReadonlySet<string> = new Set<AttentionStatus>([
  "open",
  "acknowledged",
  "resolved",
]);
const VALID_ATTENTION_SEVERITIES: ReadonlySet<string> = new Set<AttentionSeverity>([
  "info",
  "warning",
  "critical",
]);

export interface RestHandlers {
  capabilities: (c: RestContext) => Promise<Response>;
  skillsList: (c: RestContext) => Promise<Response>;
  skillsCreate: (c: RestContext) => Promise<Response>;
  skillsInstallLibrary: (c: RestContext) => Promise<Response>;
  skillsGet: (c: RestContext) => Promise<Response>;
  skillsPatch: (c: RestContext) => Promise<Response>;
  skillsDelete: (c: RestContext) => Promise<Response>;
  skillsRollback: (c: RestContext) => Promise<Response>;
  skillsRun: (c: RestContext) => Promise<Response>;
  connectionsList: (c: RestContext) => Promise<Response>;
  connectionsCreate: (c: RestContext) => Promise<Response>;
  connectionsGet: (c: RestContext) => Promise<Response>;
  connectionsPatch: (c: RestContext) => Promise<Response>;
  connectionsDelete: (c: RestContext) => Promise<Response>;
  connectionsSync: (c: RestContext) => Promise<Response>;
  connectionsApproveTool: (c: RestContext) => Promise<Response>;
  toolsList: (c: RestContext) => Promise<Response>;
  toolsApprove: (c: RestContext) => Promise<Response>;
  toolsBlock: (c: RestContext) => Promise<Response>;
  toolsCall: (c: RestContext) => Promise<Response>;
  policiesList: (c: RestContext) => Promise<Response>;
  policiesCreate: (c: RestContext) => Promise<Response>;
  policiesGet: (c: RestContext) => Promise<Response>;
  policiesPatch: (c: RestContext) => Promise<Response>;
  policiesDelete: (c: RestContext) => Promise<Response>;
  decisionsEvaluate: (c: RestContext) => Promise<Response>;
  approvalsList: (c: RestContext) => Promise<Response>;
  approvalsApprove: (c: RestContext) => Promise<Response>;
  approvalsDeny: (c: RestContext) => Promise<Response>;
  approvalsDecide: (c: RestContext) => Promise<Response>;
  jobsList: (c: RestContext) => Promise<Response>;
  jobsCreate: (c: RestContext) => Promise<Response>;
  jobsGet: (c: RestContext) => Promise<Response>;
  jobsCancel: (c: RestContext) => Promise<Response>;
  jobsRetry: (c: RestContext) => Promise<Response>;
  webhooksList: (c: RestContext) => Promise<Response>;
  webhooksCreate: (c: RestContext) => Promise<Response>;
  webhooksGet: (c: RestContext) => Promise<Response>;
  webhooksPatch: (c: RestContext) => Promise<Response>;
  webhooksDelete: (c: RestContext) => Promise<Response>;
  artifactsList: (c: RestContext) => Promise<Response>;
  artifactsCreate: (c: RestContext) => Promise<Response>;
  artifactsGet: (c: RestContext) => Promise<Response>;
  artifactsDelete: (c: RestContext) => Promise<Response>;
  artifactTransferUpload: (c: RestContext) => Promise<Response>;
  artifactTransferDownload: (c: RestContext) => Promise<Response>;
  diagnosticsAudit: (c: RestContext) => Promise<Response>;
  diagnosticsTrace: (c: RestContext) => Promise<Response>;
  diagnosticsUsage: (c: RestContext) => Promise<Response>;
  diagnosticsHealth: (c: RestContext) => Promise<Response>;
  diagnosticsAttentionList: (c: RestContext) => Promise<Response>;
  diagnosticsAttentionAck: (c: RestContext) => Promise<Response>;
  diagnosticsAttentionResolve: (c: RestContext) => Promise<Response>;
  observabilityOverview: (c: RestContext) => Promise<Response>;
  shieldQuota: (c: RestContext) => Promise<Response>;
}

export function createRestHandlers(deps: RestDeps): RestHandlers {
  const defaultCsv = createCsvExporter();

  const resolveHealthSnapshot = async (
    ctx: RequestContext,
    diag: DiagnosticsPort
  ): Promise<HealthSnapshot> => {
    if (diag.health) {
      return await diag.health(ctx);
    }
    return buildHealthSnapshot({
      tenantId: ctx.principal.tenantId,
      clock: deps.clock,
      db: deps.db,
      audit: diag.audit,
      usage: diag.usage,
      attention: diag.attention,
    });
  };

  return {
    async capabilities(c) {
      const requestId = c.get("traceId");
      const info = await deps.getCapabilities();
      return jsonSuccess(info, { requestId });
    },

    // --- Skills ---
    async skillsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const page = await port.list(ctx, parsePaginationQuery(c));
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async skillsCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const body = parseJsonObjectBody(c);
      const created = await port.create(ctx, body);
      return jsonSuccess(created, { requestId: ctx.traceId, status: 201 });
    },
    async skillsInstallLibrary(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      if (!port.installFromLibrary) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Skill library install is not configured");
      }
      const body = parseJsonObjectBody(c);
      const installed = await port.installFromLibrary(ctx, body);
      return jsonSuccess(installed, { requestId: ctx.traceId, status: 201 });
    },
    async skillsGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const skill = assertFound(await port.get(ctx, requireParam(c, "id")), "Skill");
      return jsonSuccess(skill, { requestId: ctx.traceId });
    },
    async skillsPatch(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const body = parseJsonObjectBody(c);
      const updated = assertFound(await port.update(ctx, requireParam(c, "id"), body), "Skill");
      return jsonSuccess(updated, { requestId: ctx.traceId });
    },
    async skillsDelete(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const deleted = await port.delete(ctx, requireParam(c, "id"));
      if (!deleted) {
        throw new GatewayError("NOT_FOUND", "Skill not found");
      }
      return noContentResponse(ctx.traceId);
    },
    async skillsRollback(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const rolled = assertFound(await port.rollback(ctx, requireParam(c, "id"), body), "Skill");
      return jsonSuccess(rolled, { requestId: ctx.traceId });
    },
    async skillsRun(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.skills, "skills");
      if (!port.run) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Skill execution is not configured");
      }
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const idempotencyKey = c.req.header("idempotency-key") ?? undefined;
      const outcome = await port.run(ctx, requireParam(c, "id"), body, idempotencyKey);
      return jsonSuccess(outcome.result, { requestId: ctx.traceId, status: outcome.status ?? 200 });
    },

    // --- Connections ---
    async connectionsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const page = await port.list(ctx, parsePaginationQuery(c));
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async connectionsCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const body = parseJsonObjectBody(c);
      const created = await port.create(ctx, body);
      return jsonSuccess(created, { requestId: ctx.traceId, status: 201 });
    },
    async connectionsGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const conn = assertFound(await port.get(ctx, requireParam(c, "id")), "Connection");
      return jsonSuccess(conn, { requestId: ctx.traceId });
    },
    async connectionsPatch(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const body = parseJsonObjectBody(c);
      const updated = assertFound(
        await port.update(ctx, requireParam(c, "id"), body),
        "Connection"
      );
      return jsonSuccess(updated, { requestId: ctx.traceId });
    },
    async connectionsDelete(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const deleted = await port.delete(ctx, requireParam(c, "id"));
      if (!deleted) {
        throw new GatewayError("NOT_FOUND", "Connection not found");
      }
      return noContentResponse(ctx.traceId);
    },
    async connectionsSync(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      const report = assertFound(await port.sync(ctx, requireParam(c, "id")), "Connection");
      return jsonSuccess(report, { requestId: ctx.traceId });
    },
    async connectionsApproveTool(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.connections, "connections");
      if (!port.approveTool) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Connection tool approval is not configured");
      }
      const body = parseJsonObjectBody(c);
      const approved = assertFound(
        await port.approveTool(ctx, requireParam(c, "id"), body),
        "Tool"
      );
      return jsonSuccess(approved, { requestId: ctx.traceId });
    },

    // --- Tools ---
    async toolsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.tools, "tools");
      const page = await port.list(ctx, {
        ...parsePaginationQuery(c),
        connectionId: c.req.query("connectionId") || undefined,
        status: c.req.query("status") || undefined,
      });
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async toolsApprove(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.tools, "tools");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const tool = assertFound(await port.approve(ctx, requireParam(c, "id"), body), "Tool");
      return jsonSuccess(tool, { requestId: ctx.traceId });
    },
    async toolsBlock(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.tools, "tools");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const tool = assertFound(await port.block(ctx, requireParam(c, "id"), body), "Tool");
      return jsonSuccess(tool, { requestId: ctx.traceId });
    },
    async toolsCall(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.tools, "tools");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const idempotencyKey = c.req.header("idempotency-key") ?? undefined;
      const result = await port.call(ctx, requireParam(c, "id"), body, idempotencyKey);
      return jsonSuccess(result, { requestId: ctx.traceId });
    },

    // --- Policies & Decisions ---
    async policiesList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      const page = await port.list(ctx, parsePaginationQuery(c));
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async policiesCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      const body = parseJsonObjectBody(c);
      const rule = await port.create(ctx, body);
      return jsonSuccess(rule, { requestId: ctx.traceId, status: 201 });
    },
    async policiesGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      if (!port.get) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Policy get is not configured");
      }
      const rule = assertFound(await port.get(ctx, requireParam(c, "id")), "Policy");
      return jsonSuccess(rule, { requestId: ctx.traceId });
    },
    async policiesPatch(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      if (!port.update) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Policy update is not configured");
      }
      const body = parseJsonObjectBody(c);
      const rule = assertFound(await port.update(ctx, requireParam(c, "id"), body), "Policy");
      return jsonSuccess(rule, { requestId: ctx.traceId });
    },
    async policiesDelete(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      const deleted = await port.delete(ctx, requireParam(c, "id"));
      if (!deleted) {
        throw new GatewayError("NOT_FOUND", "Policy not found");
      }
      return noContentResponse(ctx.traceId);
    },
    async decisionsEvaluate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.policies, "policies");
      const body = parseJsonObjectBody(c);
      const evaluation = await port.evaluate(ctx, body);
      return jsonSuccess(evaluation, { requestId: ctx.traceId });
    },

    // --- Approvals ---
    async approvalsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.approvals, "approvals");
      const page = await port.list(ctx, {
        ...parsePaginationQuery(c),
        status: c.req.query("status") || undefined,
      });
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async approvalsApprove(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.approvals, "approvals");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const record = assertFound(await port.approve(ctx, requireParam(c, "id"), body), "Approval");
      return jsonSuccess(record, { requestId: ctx.traceId });
    },
    async approvalsDeny(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.approvals, "approvals");
      const body = parseJsonObjectBody(c, { allowEmpty: true });
      const record = assertFound(await port.deny(ctx, requireParam(c, "id"), body), "Approval");
      return jsonSuccess(record, { requestId: ctx.traceId });
    },
    async approvalsDecide(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.approvals, "approvals");
      const rawBody = parseJsonObjectBody(c);
      const parsed = approvalDecideSchema.parse(rawBody);
      const payload: JsonObject = parsed.reason ? { reason: parsed.reason } : {};
      const id = requireParam(c, "id");
      const record = assertFound(
        parsed.decision === "approve"
          ? await port.approve(ctx, id, payload)
          : await port.deny(ctx, id, payload),
        "Approval"
      );
      return jsonSuccess(record, { requestId: ctx.traceId });
    },

    // --- Jobs ---
    async jobsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.jobs, "jobs");
      const page = await port.list(ctx, {
        ...parsePaginationQuery(c),
        status: c.req.query("status") || undefined,
      });
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async jobsCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.jobs, "jobs");
      const body = parseJsonObjectBody(c);
      const idempotencyKey = c.req.header("idempotency-key") ?? undefined;
      const job = await port.create(ctx, body, idempotencyKey);
      return jsonSuccess(job, { requestId: ctx.traceId, status: 202 });
    },
    async jobsGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.jobs, "jobs");
      const job = assertFound(await port.get(ctx, requireParam(c, "id")), "Job");
      return jsonSuccess(job, { requestId: ctx.traceId });
    },
    async jobsCancel(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.jobs, "jobs");
      const job = assertFound(await port.cancel(ctx, requireParam(c, "id")), "Job");
      return jsonSuccess(job, { requestId: ctx.traceId });
    },
    async jobsRetry(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.jobs, "jobs");
      const job = assertFound(await port.retry(ctx, requireParam(c, "id")), "Job");
      return jsonSuccess(job, { requestId: ctx.traceId });
    },

    // --- Webhooks ---
    async webhooksList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.webhooks, "webhooks");
      const page = await port.list(ctx, parsePaginationQuery(c));
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async webhooksCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.webhooks, "webhooks");
      const body = parseJsonObjectBody(c);
      const sub = await port.create(ctx, body);
      return jsonSuccess(sub, { requestId: ctx.traceId, status: 201 });
    },
    async webhooksGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.webhooks, "webhooks");
      if (!port.get) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Webhook get is not configured");
      }
      const sub = assertFound(await port.get(ctx, requireParam(c, "id")), "Webhook");
      return jsonSuccess(sub, { requestId: ctx.traceId });
    },
    async webhooksPatch(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.webhooks, "webhooks");
      if (!port.update) {
        throw new GatewayError("SERVICE_UNAVAILABLE", "Webhook update is not configured");
      }
      const body = parseJsonObjectBody(c);
      const sub = assertFound(await port.update(ctx, requireParam(c, "id"), body), "Webhook");
      return jsonSuccess(sub, { requestId: ctx.traceId });
    },
    async webhooksDelete(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.webhooks, "webhooks");
      const deleted = await port.delete(ctx, requireParam(c, "id"));
      if (!deleted) {
        throw new GatewayError("NOT_FOUND", "Webhook not found");
      }
      return noContentResponse(ctx.traceId);
    },

    // --- Artifacts & Transfers ---
    async artifactsList(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const page = await port.list(ctx, parsePaginationQuery(c));
      return jsonSuccess({ items: page.items }, { requestId: ctx.traceId, nextCursor: page.nextCursor });
    },
    async artifactsCreate(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const body = parseJsonObjectBody(c);
      const artifact = await port.create(ctx, body);
      return jsonSuccess(artifact, { requestId: ctx.traceId, status: 201 });
    },
    async artifactsGet(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const artifact = assertFound(await port.get(ctx, requireParam(c, "id")), "Artifact");
      return jsonSuccess(artifact, { requestId: ctx.traceId });
    },
    async artifactsDelete(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const deleted = await port.delete(ctx, requireParam(c, "id"));
      if (!deleted) {
        throw new GatewayError("NOT_FOUND", "Artifact not found");
      }
      return noContentResponse(ctx.traceId);
    },
    async artifactTransferUpload(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const bytes = c.get("rawBody") ?? new Uint8Array(0);
      const contentType = c.req.header("content-type") ?? "application/octet-stream";
      const intent = c.req.header("artifact-intent") ?? undefined;
      const artifact = await port.uploadTransfer(ctx, requireParam(c, "id"), bytes, {
        contentType,
        intent,
      });
      return jsonSuccess(artifact, { requestId: ctx.traceId });
    },
    async artifactTransferDownload(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.artifacts, "artifacts");
      const id = requireParam(c, "id");
      const download = assertFound(await port.downloadTransfer(ctx, id), "Artifact transfer");
      const filename = sanitizeDownloadFilename(download.filename ?? id, id);
      const headers = new Headers();
      headers.set("content-type", download.mimeType);
      headers.set("content-disposition", `attachment; filename="${filename}"`);
      headers.set("content-length", String(download.body.byteLength));
      headers.set("x-request-id", ctx.traceId);
      headers.set("cache-control", "no-store");
      headers.set("x-content-type-options", "nosniff");
      if (download.sha256) {
        headers.set("etag", `"${download.sha256}"`);
      }
      const copy = new Uint8Array(download.body.byteLength);
      copy.set(download.body);
      return new Response(copy.buffer, { status: 200, headers });
    },

    // --- Hybrid Observability (diagnostics/v1) ---
    async diagnosticsAudit(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const format = (c.req.query("format") ?? "json").toLowerCase();
      if (format !== "json" && format !== "csv") {
        throw new GatewayError("BAD_REQUEST", "Unsupported format; expected 'json' or 'csv'");
      }

      const pagination = parsePaginationQuery(c);
      const fromAt = parseOptionalTimestamp(
        c.req.query("fromAt") ?? c.req.query("from"),
        "fromAt"
      );
      const toAt = parseOptionalTimestamp(c.req.query("toAt") ?? c.req.query("to"), "toAt");

      const page = diag.audit.list({
        tenantId: ctx.principal.tenantId,
        cursor: pagination.cursor,
        limit: pagination.limit,
        action: c.req.query("action") || undefined,
        outcome: c.req.query("outcome") || undefined,
        subject: c.req.query("subject") || undefined,
        resource: c.req.query("resource") || undefined,
        traceId: c.req.query("traceId") || undefined,
        fromAt,
        toAt,
      });

      if (format === "csv") {
        const csvExporter = diag.csv ?? defaultCsv;
        const csvText = csvExporter.exportAuditEvents(page.items);
        const headers = new Headers();
        headers.set("content-type", "text/csv; charset=utf-8");
        headers.set("content-disposition", 'attachment; filename="audit-export.csv"');
        headers.set("x-request-id", ctx.traceId);
        headers.set("cache-control", "no-store");
        headers.set("x-content-type-options", "nosniff");
        if (page.nextCursor) {
          headers.set("x-next-cursor", page.nextCursor);
        }
        return new Response(csvText, { status: 200, headers });
      }

      return jsonSuccess(
        { items: page.items },
        { requestId: ctx.traceId, nextCursor: page.nextCursor }
      );
    },

    async diagnosticsTrace(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const traceId = requireParam(c, "traceId");
      const waterfall = diag.tracer.getTraceWaterfall(ctx.principal.tenantId, traceId);
      if (waterfall.spans.length === 0) {
        throw new GatewayError("NOT_FOUND", "Trace not found");
      }
      return jsonSuccess(waterfall, { requestId: ctx.traceId });
    },

    async diagnosticsUsage(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const daysRaw = c.req.query("days");
      let days = DEFAULT_USAGE_DAYS;
      if (daysRaw !== undefined && daysRaw !== "") {
        if (!/^\d+$/.test(daysRaw)) {
          throw new GatewayError("BAD_REQUEST", "days must be a positive integer");
        }
        days = Number.parseInt(daysRaw, 10);
      }
      const summary = diag.usage.getUsageSummary(ctx.principal.tenantId, days);
      return jsonSuccess(summary, { requestId: ctx.traceId });
    },

    async diagnosticsHealth(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const snapshot = await resolveHealthSnapshot(ctx, diag);
      return jsonSuccess(snapshot, { requestId: ctx.traceId });
    },

    async diagnosticsAttentionList(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const pagination = parsePaginationQuery(c);

      const statusRaw = c.req.query("status");
      if (statusRaw !== undefined && statusRaw !== "" && !VALID_ATTENTION_STATUSES.has(statusRaw)) {
        throw new GatewayError("BAD_REQUEST", "Invalid attention status filter");
      }

      const severityRaw = c.req.query("severity");
      if (
        severityRaw !== undefined &&
        severityRaw !== "" &&
        !VALID_ATTENTION_SEVERITIES.has(severityRaw)
      ) {
        throw new GatewayError("BAD_REQUEST", "Invalid attention severity filter");
      }

      const page = diag.attention.list({
        tenantId: ctx.principal.tenantId,
        status: (statusRaw || undefined) as AttentionStatus | undefined,
        severity: (severityRaw || undefined) as AttentionSeverity | undefined,
        category: c.req.query("category") || undefined,
        cursor: pagination.cursor,
        limit: pagination.limit,
      });

      return jsonSuccess(
        { items: page.items },
        { requestId: ctx.traceId, nextCursor: page.nextCursor }
      );
    },

    async diagnosticsAttentionAck(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const rawBody = parseJsonObjectBody(c);
      const parsed = attentionTransitionSchema.parse(rawBody);
      const expectedRevision = parsed.expectedRevision ?? parsed.revision!;
      const updated = diag.attention.acknowledge(
        ctx.principal.tenantId,
        requireParam(c, "id"),
        expectedRevision
      );
      return jsonSuccess(updated, { requestId: ctx.traceId });
    },

    async diagnosticsAttentionResolve(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const rawBody = parseJsonObjectBody(c);
      const parsed = attentionTransitionSchema.parse(rawBody);
      const expectedRevision = parsed.expectedRevision ?? parsed.revision!;
      const updated = diag.attention.resolve(
        ctx.principal.tenantId,
        requireParam(c, "id"),
        expectedRevision
      );
      return jsonSuccess(updated, { requestId: ctx.traceId });
    },

    async observabilityOverview(c) {
      const ctx = getRequestContext(c);
      const diag = requirePort(deps.diagnostics, "diagnostics");
      const health = await resolveHealthSnapshot(ctx, diag);
      const usage = diag.usage.getUsageSummary(ctx.principal.tenantId, DEFAULT_USAGE_DAYS);
      const openIncidents = diag.attention.list({
        tenantId: ctx.principal.tenantId,
        status: "open",
        limit: 20,
      });
      return jsonSuccess(
        {
          health,
          totals: {
            calls: usage.totalCalls,
            errors: usage.totalErrors,
            avgLatencyMs: usage.avgLatencyMs,
            auditEvents: health.audit.totalEvents,
          },
          incidents: openIncidents.items,
        },
        { requestId: ctx.traceId }
      );
    },

    // --- Shield Quota ---
    async shieldQuota(c) {
      const ctx = getRequestContext(c);
      const port = requirePort(deps.shield, "shield");
      const quota = await port.getQuotaStatus(ctx);
      return jsonSuccess(quota, { requestId: ctx.traceId });
    },
  };
}
