/**
 * Upstream MCP Federation Catalog, Sync, Dispatch, Diagnostics & 6 Meta-Tools
 * for @agentsea/mcp-gateway.
 * Spec traceability: FR-mcp-gateway-004, BR-mcp-gateway-005, E-mcp-gateway-005.
 */

import {
  GatewayError,
  SCOPES,
  type CatalogTool,
  type Deps,
  type ExposureProfile,
  type Json,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type RequestContext,
  type TenantId,
  type ToolStatus,
  type UpstreamConnection,
  type UpstreamSyncReport,
} from "../contracts.js";
import {
  createUpstreamClient,
  type SafeFetch,
  type SecretResolver,
  type UpstreamClient,
} from "./client.js";
import {
  computeToolDigest,
  createFingerprint,
  digestsEqual,
  extractReadOnlyHint,
  type FingerprintService,
} from "./fingerprint.js";
import {
  createExposureProfiles,
  FEDERATION_META_TOOL_NAMES,
  isExposureProfile,
  type ExposedToolEntry,
  type ExposureProfilesService,
  type FederationMetaToolName,
} from "./profiles.js";
import {
  createQuarantine,
  mapCatalogToolRow,
  mapUpstreamConnectionRow,
  verifyToolIntegrity,
  type CallableToolResult,
  type CatalogToolRow,
  type QuarantineService,
  type UpstreamConnectionRow,
} from "./quarantine.js";

export interface CreateConnectionInput {
  name: string;
  url: string;
  secretId?: string | null;
  exposureProfile?: ExposureProfile;
  enabled?: boolean;
}

export interface UpdateConnectionInput {
  name?: string;
  url?: string;
  secretId?: string | null;
  exposureProfile?: ExposureProfile;
  enabled?: boolean;
}

/**
 * Sanitized upstream connection projection for MCP outputs and diagnostics.
 * Never includes `secretId`, ciphertext, or plaintext credentials.
 */
export interface SanitizedConnection {
  id: string;
  name: string;
  url: string;
  exposureProfile: ExposureProfile;
  enabled: boolean;
  hasSecret: boolean;
  lastSyncAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface BeforeDispatchInput {
  ctx: RequestContext;
  tool: CatalogTool;
  connection: UpstreamConnection;
  args: JsonObject;
  approvalId?: string;
}

export type BeforeDispatchHook = (input: BeforeDispatchInput) => Promise<void> | void;

export interface InvokeToolHooks {
  beforeDispatch?: BeforeDispatchHook;
  approvalId?: string;
  timeoutMs?: number;
}

export interface FederationAuditEvent {
  tenantId: TenantId;
  action:
    | "federation.connection.create"
    | "federation.connection.update"
    | "federation.connection.delete"
    | "federation.sync"
    | "federation.tool.approve"
    | "federation.tool.block"
    | "federation.tool.quarantine"
    | "federation.tool.invoke";
  resource: string;
  outcome: "ok" | "denied" | "error";
  detail: JsonObject;
  at: number;
}

export interface FederationPorts {
  upstreamClient?: UpstreamClient;
  safeFetch?: SafeFetch;
  getSecret?: SecretResolver;
  timeoutMs?: number;
  quarantine?: QuarantineService;
  profiles?: ExposureProfilesService;
  fingerprint?: FingerprintService;
  validateUrl?: (url: string) => Promise<void> | void;
  onAudit?: (event: FederationAuditEvent) => void;
}

export interface ToolSearchMatch {
  tool: CatalogTool;
  connectionName: string;
  score: number;
}

export interface ConnectionProbeResult {
  ok: boolean;
  latencyMs: number;
  discoveredCount?: number;
  errorCode?: string;
  errorMessage?: string;
}

export interface ConnectionDiagnostic {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  exposureProfile: ExposureProfile;
  hasSecret: boolean;
  lastSyncAt: number | null;
  counts: {
    total: number;
    approved: number;
    quarantined: number;
    blocked: number;
    drifted: number;
  };
  probe?: ConnectionProbeResult;
}

export interface FederationService {
  readonly quarantine: QuarantineService;
  readonly profiles: ExposureProfilesService;
  readonly fingerprint: FingerprintService;

  createConnection(tenantId: TenantId, input: CreateConnectionInput): Promise<UpstreamConnection>;
  getConnection(tenantId: TenantId, connectionId: string): UpstreamConnection;
  listConnections(
    tenantId: TenantId,
    opts?: { includeDisabled?: boolean }
  ): UpstreamConnection[];
  updateConnection(
    tenantId: TenantId,
    connectionId: string,
    patch: UpdateConnectionInput
  ): Promise<UpstreamConnection>;
  deleteConnection(tenantId: TenantId, connectionId: string): void;

  syncConnection(
    tenantId: TenantId,
    connectionId: string,
    opts?: { signal?: AbortSignal; timeoutMs?: number }
  ): Promise<UpstreamSyncReport>;

  approveTool(tenantId: TenantId, toolId: string, expectedDigest: string): CatalogTool;
  blockTool(tenantId: TenantId, toolId: string): CatalogTool;
  quarantineTool(tenantId: TenantId, toolId: string): CatalogTool;
  assertCallable(tenantId: TenantId, toolId: string): CallableToolResult;

  getTool(tenantId: TenantId, toolId: string): CatalogTool;
  listTools(
    tenantId: TenantId,
    opts?: {
      connectionId?: string;
      status?: ToolStatus;
      approvedOnly?: boolean;
      limit?: number;
    }
  ): CatalogTool[];
  searchTools(
    tenantId: TenantId,
    opts: {
      query: string;
      connectionId?: string;
      readOnlyOnly?: boolean;
      limit?: number;
    }
  ): ToolSearchMatch[];

  listExposedTools(
    tenantId: TenantId,
    opts?: { profileOverride?: ExposureProfile }
  ): McpToolDefinition[];
  listExposedEntries(
    tenantId: TenantId,
    opts?: { profileOverride?: ExposureProfile }
  ): ExposedToolEntry[];

  invokeTool(
    ctx: RequestContext,
    toolId: string,
    args: JsonObject,
    hooks?: InvokeToolHooks
  ): Promise<McpToolCallResult>;
  invokeExposedTool(
    ctx: RequestContext,
    exposedName: string,
    args: JsonObject,
    hooks?: InvokeToolHooks & { profileOverride?: ExposureProfile }
  ): Promise<McpToolCallResult>;

  diagnose(
    tenantId: TenantId,
    opts?: { connectionId?: string; probe?: boolean; signal?: AbortSignal }
  ): Promise<ConnectionDiagnostic[]>;
}

export interface CreateFederationMcpToolsOptions {
  beforeDispatch?: BeforeDispatchHook;
}

export interface FederationMcpToolRegistry {
  readonly definitions: readonly McpToolDefinition[];
  readonly names: readonly FederationMetaToolName[];
  has(name: string): boolean;
  call(
    ctx: RequestContext,
    name: string,
    args: JsonObject,
    hooks?: InvokeToolHooks
  ): Promise<McpToolCallResult>;
}

/**
 * Strips `secretId` and internal credential references from an UpstreamConnection.
 */
export function sanitizeConnection(connection: UpstreamConnection): SanitizedConnection {
  return {
    id: connection.id,
    name: connection.name,
    url: connection.url,
    exposureProfile: connection.exposureProfile,
    enabled: connection.enabled,
    hasSecret: connection.secretId !== null,
    lastSyncAt: connection.lastSyncAt,
    createdAt: connection.createdAt,
    updatedAt: connection.updatedAt,
  };
}

function isPlainObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateConnectionName(name: unknown): string {
  if (typeof name !== "string") {
    throw new GatewayError("BAD_REQUEST", "Connection name must be a non-empty string");
  }
  const trimmed = name.trim();
  if (trimmed.length === 0 || trimmed.length > 128) {
    throw new GatewayError("BAD_REQUEST", "Connection name must be between 1 and 128 characters");
  }
  return trimmed;
}

function validateConnectionUrl(url: unknown): string {
  if (typeof url !== "string" || url.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Connection url must be a non-empty string");
  }
  let parsed: URL;
  try {
    parsed = new URL(url.trim());
  } catch {
    throw new GatewayError("BAD_REQUEST", "Connection url is not a valid URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new GatewayError("BAD_REQUEST", "Connection url must use http or https scheme");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new GatewayError(
      "BAD_REQUEST",
      "Connection url must not embed plaintext credentials; store secrets in vault instead"
    );
  }
  return parsed.toString();
}

function sanitizeDiagnosticError(err: unknown): { code: string; message: string } {
  if (err instanceof GatewayError) {
    return { code: err.code, message: err.message };
  }
  return { code: "upstream_error", message: "Upstream connectivity check failed" };
}

function tokenizeQuery(query: string): string[] {
  return query
    .toLowerCase()
    .split(/[^a-z0-9_.-]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

export function createFederation(deps: Deps & FederationPorts): FederationService {
  const { db, clock, id } = deps;
  const fingerprint = deps.fingerprint ?? createFingerprint();
  const quarantine = deps.quarantine ?? createQuarantine(deps);
  const profiles = deps.profiles ?? createExposureProfiles();

  const upstreamClient: UpstreamClient | null =
    deps.upstreamClient ??
    (deps.safeFetch
      ? createUpstreamClient({
          safeFetch: deps.safeFetch,
          getSecret: deps.getSecret,
          timeoutMs: deps.timeoutMs,
        })
      : null);

  function requireUpstreamClient(): UpstreamClient {
    if (!upstreamClient) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        "No SSRF-safe upstreamClient or safeFetch configured for federation"
      );
    }
    return upstreamClient;
  }

  function emitAudit(event: FederationAuditEvent): void {
    if (deps.onAudit) {
      deps.onAudit(event);
    }
  }

  function fetchConnectionRow(
    tenantId: TenantId,
    connectionId: string
  ): UpstreamConnectionRow | undefined {
    return db.get<UpstreamConnectionRow>(
      `SELECT tenant_id, id, name, url, secret_id, exposure_profile, enabled,
              last_sync_at, created_at, updated_at
       FROM upstream_connections
       WHERE tenant_id = ? AND id = ?`,
      [tenantId, connectionId]
    );
  }

  function getConnection(tenantId: TenantId, connectionId: string): UpstreamConnection {
    const row = fetchConnectionRow(tenantId, connectionId);
    if (!row) {
      throw new GatewayError("NOT_FOUND", `Upstream connection '${connectionId}' not found`);
    }
    return mapUpstreamConnectionRow(row);
  }

  function listConnections(
    tenantId: TenantId,
    opts?: { includeDisabled?: boolean }
  ): UpstreamConnection[] {
    const includeDisabled = opts?.includeDisabled ?? true;
    const sql = includeDisabled
      ? `SELECT tenant_id, id, name, url, secret_id, exposure_profile, enabled,
                last_sync_at, created_at, updated_at
         FROM upstream_connections
         WHERE tenant_id = ?
         ORDER BY created_at ASC, id ASC`
      : `SELECT tenant_id, id, name, url, secret_id, exposure_profile, enabled,
                last_sync_at, created_at, updated_at
         FROM upstream_connections
         WHERE tenant_id = ? AND enabled = 1
         ORDER BY created_at ASC, id ASC`;
    return db.all<UpstreamConnectionRow>(sql, [tenantId]).map(mapUpstreamConnectionRow);
  }

  async function createConnection(
    tenantId: TenantId,
    input: CreateConnectionInput
  ): Promise<UpstreamConnection> {
    const name = validateConnectionName(input.name);
    const url = validateConnectionUrl(input.url);
    const exposureProfile = input.exposureProfile ?? "on_demand";
    if (!isExposureProfile(exposureProfile)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Unsupported exposureProfile '${String(exposureProfile)}'`
      );
    }
    const enabled = input.enabled ?? true;
    const secretId = input.secretId ?? null;

    if (deps.validateUrl) {
      await deps.validateUrl(url);
    }

    const now = clock.now();
    const connectionId = id();

    db.run(
      `INSERT INTO upstream_connections (
        tenant_id, id, name, url, secret_id, exposure_profile, enabled,
        last_sync_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
      [tenantId, connectionId, name, url, secretId, exposureProfile, enabled ? 1 : 0, now, now]
    );

    const created: UpstreamConnection = {
      tenantId,
      id: connectionId,
      name,
      url,
      secretId,
      exposureProfile,
      enabled,
      lastSyncAt: null,
      createdAt: now,
      updatedAt: now,
    };

    emitAudit({
      tenantId,
      action: "federation.connection.create",
      resource: `connection:${connectionId}`,
      outcome: "ok",
      detail: { name, exposureProfile, enabled, hasSecret: secretId !== null },
      at: now,
    });

    return created;
  }

  async function updateConnection(
    tenantId: TenantId,
    connectionId: string,
    patch: UpdateConnectionInput
  ): Promise<UpstreamConnection> {
    const existing = getConnection(tenantId, connectionId);

    const nextName = patch.name !== undefined ? validateConnectionName(patch.name) : existing.name;
    const nextUrl = patch.url !== undefined ? validateConnectionUrl(patch.url) : existing.url;
    const nextProfile =
      patch.exposureProfile !== undefined ? patch.exposureProfile : existing.exposureProfile;
    if (!isExposureProfile(nextProfile)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Unsupported exposureProfile '${String(nextProfile)}'`
      );
    }
    const nextEnabled = patch.enabled !== undefined ? Boolean(patch.enabled) : existing.enabled;
    const nextSecretId = patch.secretId !== undefined ? patch.secretId : existing.secretId;

    if (patch.url !== undefined && deps.validateUrl) {
      await deps.validateUrl(nextUrl);
    }

    const now = clock.now();
    const result = db.run(
      `UPDATE upstream_connections
       SET name = ?, url = ?, secret_id = ?, exposure_profile = ?, enabled = ?, updated_at = ?
       WHERE tenant_id = ? AND id = ?`,
      [
        nextName,
        nextUrl,
        nextSecretId,
        nextProfile,
        nextEnabled ? 1 : 0,
        now,
        tenantId,
        connectionId,
      ]
    );

    if (result.changes === 0) {
      throw new GatewayError("NOT_FOUND", `Upstream connection '${connectionId}' not found`);
    }

    emitAudit({
      tenantId,
      action: "federation.connection.update",
      resource: `connection:${connectionId}`,
      outcome: "ok",
      detail: {
        name: nextName,
        exposureProfile: nextProfile,
        enabled: nextEnabled,
        hasSecret: nextSecretId !== null,
      },
      at: now,
    });

    return {
      ...existing,
      name: nextName,
      url: nextUrl,
      secretId: nextSecretId,
      exposureProfile: nextProfile,
      enabled: nextEnabled,
      updatedAt: now,
    };
  }

  function deleteConnection(tenantId: TenantId, connectionId: string): void {
    const result = db.run(
      `DELETE FROM upstream_connections WHERE tenant_id = ? AND id = ?`,
      [tenantId, connectionId]
    );
    if (result.changes === 0) {
      throw new GatewayError("NOT_FOUND", `Upstream connection '${connectionId}' not found`);
    }
  }

  async function syncConnection(
    tenantId: TenantId,
    connectionId: string,
    opts?: { signal?: AbortSignal; timeoutMs?: number }
  ): Promise<UpstreamSyncReport> {
    const connection = getConnection(tenantId, connectionId);
    const client = requireUpstreamClient();

    // Perform network I/O strictly OUTSIDE SQLite transactions.
    const upstreamTools = await client.listTools(connection, {
      signal: opts?.signal,
      timeoutMs: opts?.timeoutMs,
    });

    // Reject duplicate tool names within a single upstream response (anti-shadowing).
    const seenNames = new Set<string>();
    const prepared = upstreamTools.map((tool) => {
      if (seenNames.has(tool.name)) {
        throw new GatewayError(
          "CONFLICT",
          `Upstream connection '${connection.name}' advertised duplicate tool name '${tool.name}'`
        );
      }
      seenNames.add(tool.name);

      const digest = fingerprint.compute({
        name: tool.name,
        description: tool.description,
        inputSchema: tool.inputSchema,
        outputSchema: tool.outputSchema,
        annotations: tool.annotations,
      });

      return {
        tool,
        digest,
        readOnlyHint: extractReadOnlyHint(tool.annotations),
      };
    });

    const now = clock.now();

    const report = db.transaction((): UpstreamSyncReport => {
      // Re-verify connection still belongs to tenant before committing sync state.
      const freshConn = fetchConnectionRow(tenantId, connectionId);
      if (!freshConn) {
        throw new GatewayError("NOT_FOUND", `Upstream connection '${connectionId}' not found`);
      }

      const existingRows = db.all<CatalogToolRow>(
        `SELECT tenant_id, id, connection_id, name, description, input_schema, output_schema,
                annotations, digest, approved_digest, read_only_hint, status, updated_at
         FROM catalog_tools
         WHERE tenant_id = ? AND connection_id = ?`,
        [tenantId, connectionId]
      );
      const existingByName = new Map<string, CatalogTool>();
      for (const row of existingRows) {
        const mapped = mapCatalogToolRow(row);
        existingByName.set(mapped.name, mapped);
      }

      let unchanged = 0;
      let quarantinedCount = 0;
      const quarantinedTools: string[] = [];

      for (const entry of prepared) {
        const { tool, digest, readOnlyHint } = entry;
        const existing = existingByName.get(tool.name);

        if (!existing) {
          // Brand new upstream tool -> starts quarantined until human approves exact digest.
          const toolId = id();
          db.run(
            `INSERT INTO catalog_tools (
              tenant_id, id, connection_id, name, description, input_schema, output_schema,
              annotations, digest, approved_digest, read_only_hint, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'quarantined', ?)`,
            [
              tenantId,
              toolId,
              connectionId,
              tool.name,
              tool.description,
              JSON.stringify(tool.inputSchema),
              tool.outputSchema !== null ? JSON.stringify(tool.outputSchema) : null,
              tool.annotations !== null ? JSON.stringify(tool.annotations) : null,
              digest,
              readOnlyHint ? 1 : 0,
              now,
            ]
          );
          quarantinedCount += 1;
          quarantinedTools.push(tool.name);
        } else {
          const storedDigest = computeToolDigest({
            name: existing.name,
            description: existing.description,
            inputSchema: existing.inputSchema,
            outputSchema: existing.outputSchema ?? null,
            annotations: existing.annotations ?? null,
          });

          if (digestsEqual(existing.digest, digest) && digestsEqual(storedDigest, digest)) {
            // Unchanged digest -> preserve existing status (approved stays approved).
            db.run(
              `UPDATE catalog_tools SET updated_at = ? WHERE tenant_id = ? AND id = ?`,
              [now, tenantId, existing.id]
            );
            unchanged += 1;
          } else {
            // RUG-PULL / SCHEMA DRIFT DETECTED -> immediately re-quarantine and clear approved_digest!
            db.run(
              `UPDATE catalog_tools
               SET description = ?,
                   input_schema = ?,
                   output_schema = ?,
                   annotations = ?,
                   digest = ?,
                   approved_digest = NULL,
                   read_only_hint = ?,
                   status = 'quarantined',
                   updated_at = ?
               WHERE tenant_id = ? AND id = ?`,
              [
                tool.description,
                JSON.stringify(tool.inputSchema),
                tool.outputSchema !== null ? JSON.stringify(tool.outputSchema) : null,
                tool.annotations !== null ? JSON.stringify(tool.annotations) : null,
                digest,
                readOnlyHint ? 1 : 0,
                now,
                tenantId,
                existing.id,
              ]
            );
            quarantinedCount += 1;
            quarantinedTools.push(tool.name);
          }
        }
      }

      // Delete tools removed by upstream server.
      let removed = 0;
      for (const [existingName, existingTool] of existingByName.entries()) {
        if (!seenNames.has(existingName)) {
          db.run(`DELETE FROM catalog_tools WHERE tenant_id = ? AND id = ?`, [
            tenantId,
            existingTool.id,
          ]);
          removed += 1;
        }
      }

      db.run(
        `UPDATE upstream_connections SET last_sync_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ?`,
        [now, now, tenantId, connectionId]
      );

      return {
        connectionId,
        discovered: prepared.length,
        unchanged,
        quarantined: quarantinedCount,
        removed,
        quarantinedTools,
      };
    });

    emitAudit({
      tenantId,
      action: "federation.sync",
      resource: `connection:${connectionId}`,
      outcome: "ok",
      detail: {
        discovered: report.discovered,
        unchanged: report.unchanged,
        quarantined: report.quarantined,
        removed: report.removed,
      },
      at: now,
    });

    return report;
  }

  function approveTool(tenantId: TenantId, toolId: string, expectedDigest: string): CatalogTool {
    const approved = quarantine.approveTool(tenantId, toolId, expectedDigest);
    emitAudit({
      tenantId,
      action: "federation.tool.approve",
      resource: `tool:${toolId}`,
      outcome: "ok",
      detail: { toolName: approved.name, digest: approved.digest },
      at: approved.updatedAt,
    });
    return approved;
  }

  function blockTool(tenantId: TenantId, toolId: string): CatalogTool {
    const blocked = quarantine.blockTool(tenantId, toolId);
    emitAudit({
      tenantId,
      action: "federation.tool.block",
      resource: `tool:${toolId}`,
      outcome: "ok",
      detail: { toolName: blocked.name, digest: blocked.digest },
      at: blocked.updatedAt,
    });
    return blocked;
  }

  function quarantineTool(tenantId: TenantId, toolId: string): CatalogTool {
    const quarantined = quarantine.quarantineTool(tenantId, toolId);
    emitAudit({
      tenantId,
      action: "federation.tool.quarantine",
      resource: `tool:${toolId}`,
      outcome: "ok",
      detail: { toolName: quarantined.name, digest: quarantined.digest },
      at: quarantined.updatedAt,
    });
    return quarantined;
  }

  function assertCallable(tenantId: TenantId, toolId: string): CallableToolResult {
    return quarantine.assertCallable(tenantId, toolId);
  }

  function getTool(tenantId: TenantId, toolId: string): CatalogTool {
    const tool = quarantine.getTool(tenantId, toolId);
    if (!tool) {
      throw new GatewayError("NOT_FOUND", `Catalog tool '${toolId}' not found`);
    }
    return tool;
  }

  function listTools(
    tenantId: TenantId,
    opts?: {
      connectionId?: string;
      status?: ToolStatus;
      approvedOnly?: boolean;
      limit?: number;
    }
  ): CatalogTool[] {
    if (opts?.connectionId !== undefined) {
      // Enforce tenant ownership check for connectionId filter.
      getConnection(tenantId, opts.connectionId);
    }

    const statusFilter = opts?.approvedOnly ? "approved" : opts?.status;
    let tools = quarantine.listTools(tenantId, {
      connectionId: opts?.connectionId,
      status: statusFilter,
    });

    if (opts?.approvedOnly) {
      const enabledIds = new Set(
        listConnections(tenantId, { includeDisabled: false }).map((c) => c.id)
      );
      tools = tools.filter((tool) => {
        if (!enabledIds.has(tool.connectionId)) {
          return false;
        }
        const integrity = verifyToolIntegrity(tool);
        return integrity.storedMatchesComputed && integrity.approvedMatchesComputed;
      });
    }

    if (opts?.limit !== undefined) {
      const limit = Math.max(1, Math.min(200, Math.floor(opts.limit)));
      tools = tools.slice(0, limit);
    }

    return tools;
  }

  function searchTools(
    tenantId: TenantId,
    opts: {
      query: string;
      connectionId?: string;
      readOnlyOnly?: boolean;
      limit?: number;
    }
  ): ToolSearchMatch[] {
    const tokens = tokenizeQuery(opts.query);
    if (tokens.length === 0) {
      return [];
    }

    const enabledConnections = listConnections(tenantId, { includeDisabled: false });
    const connById = new Map<string, UpstreamConnection>();
    for (const conn of enabledConnections) {
      connById.set(conn.id, conn);
    }

    if (opts.connectionId !== undefined && !connById.has(opts.connectionId)) {
      // Verify connection existence for tenant (404 if cross-tenant/missing; empty if disabled).
      getConnection(tenantId, opts.connectionId);
      return [];
    }

    const approvedTools = quarantine.listTools(tenantId, {
      connectionId: opts.connectionId,
      status: "approved",
    });

    const matches: ToolSearchMatch[] = [];
    const normalizedQuery = opts.query.trim().toLowerCase();

    for (const tool of approvedTools) {
      const conn = connById.get(tool.connectionId);
      if (!conn) {
        continue;
      }
      // Fail closed: never return drifted or unverified tools in search results.
      const integrity = verifyToolIntegrity(tool);
      if (!integrity.storedMatchesComputed || !integrity.approvedMatchesComputed) {
        continue;
      }
      if (
        opts.readOnlyOnly &&
        (!tool.readOnlyHint ||
          tool.annotations?.readOnlyHint === false ||
          tool.annotations?.destructiveHint === true)
      ) {
        continue;
      }

      const nameLower = tool.name.toLowerCase();
      const descLower = tool.description.toLowerCase();
      const connLower = conn.name.toLowerCase();

      let score = 0;
      if (nameLower === normalizedQuery) {
        score += 10;
      } else if (nameLower.includes(normalizedQuery)) {
        score += 5;
      }
      if (descLower.includes(normalizedQuery)) {
        score += 2;
      }

      for (const token of tokens) {
        if (nameLower.includes(token)) {
          score += 3;
        }
        if (descLower.includes(token)) {
          score += 1.5;
        }
        if (connLower.includes(token)) {
          score += 1;
        }
      }

      if (score > 0) {
        matches.push({ tool, connectionName: conn.name, score });
      }
    }

    matches.sort((a, b) => {
      if (b.score !== a.score) {
        return b.score - a.score;
      }
      const nameCmp = a.tool.name.localeCompare(b.tool.name);
      return nameCmp !== 0 ? nameCmp : a.tool.id.localeCompare(b.tool.id);
    });

    const limit = Math.max(1, Math.min(100, Math.floor(opts.limit ?? 20)));
    return matches.slice(0, limit);
  }

  function listExposedEntries(
    tenantId: TenantId,
    opts?: { profileOverride?: ExposureProfile }
  ): ExposedToolEntry[] {
    const connections = listConnections(tenantId, { includeDisabled: true });
    const tools = quarantine.listTools(tenantId);
    return profiles.listExposedEntries({
      connections,
      tools,
      profileOverride: opts?.profileOverride,
    });
  }

  function listExposedTools(
    tenantId: TenantId,
    opts?: { profileOverride?: ExposureProfile }
  ): McpToolDefinition[] {
    const connections = listConnections(tenantId, { includeDisabled: true });
    const tools = quarantine.listTools(tenantId);
    return profiles.buildToolList({
      connections,
      tools,
      profileOverride: opts?.profileOverride,
    });
  }

  async function invokeTool(
    ctx: RequestContext,
    toolId: string,
    args: JsonObject,
    hooks?: InvokeToolHooks
  ): Promise<McpToolCallResult> {
    if (!isPlainObject(args)) {
      throw new GatewayError("BAD_REQUEST", "Tool invocation arguments must be a JSON object");
    }

    const tenantId = ctx.principal.tenantId;

    // 1. Fail-closed Quarantine & Integrity Guard IMMEDIATELY before governance or dispatch.
    const callable = quarantine.assertCallable(tenantId, toolId);

    // 2. Optional Governance Hook (Policy / Approval / Schema Validation / Rate Limiting).
    if (hooks?.beforeDispatch) {
      await hooks.beforeDispatch({
        ctx,
        tool: callable.tool,
        connection: callable.connection,
        args,
        approvalId: hooks.approvalId,
      });

      // 3. Post-hook TOCTOU re-verification: guarantee zero upstream dispatch if a concurrent
      //    sync quarantined or drifted the tool while beforeDispatch awaited.
      const rechecked = quarantine.assertCallable(tenantId, toolId);
      if (!digestsEqual(rechecked.tool.digest, callable.tool.digest)) {
        throw new GatewayError(
          "FINGERPRINT_MISMATCH",
          `Tool '${callable.tool.name}' fingerprint changed prior to upstream dispatch`,
          {
            details: {
              toolId: callable.tool.id,
              previousDigest: callable.tool.digest,
              currentDigest: rechecked.tool.digest,
              reason: "dispatch_toctou_drift",
            },
          }
        );
      }
    }

    // 4. Dispatch to upstream MCP server via SSRF-safe client (never forwarding caller tokens).
    const client = requireUpstreamClient();
    const result = await client.callTool(callable.connection, callable.tool.name, args, {
      signal: ctx.signal,
      timeoutMs: hooks?.timeoutMs,
    });

    emitAudit({
      tenantId,
      action: "federation.tool.invoke",
      resource: `tool:${callable.tool.id}`,
      outcome: result.isError ? "error" : "ok",
      detail: {
        connectionId: callable.connection.id,
        toolName: callable.tool.name,
        digest: callable.tool.digest,
        traceId: ctx.traceId,
        isError: Boolean(result.isError),
      },
      at: clock.now(),
    });

    return result;
  }

  async function invokeExposedTool(
    ctx: RequestContext,
    exposedName: string,
    args: JsonObject,
    hooks?: InvokeToolHooks & { profileOverride?: ExposureProfile }
  ): Promise<McpToolCallResult> {
    const entries = listExposedEntries(ctx.principal.tenantId, {
      profileOverride: hooks?.profileOverride,
    });
    const match = entries.find((e) => e.exposedName === exposedName);
    if (!match) {
      throw new GatewayError(
        "NOT_FOUND",
        `Exposed federated tool '${exposedName}' is not available`
      );
    }
    return invokeTool(ctx, match.tool.id, args, hooks);
  }

  async function diagnose(
    tenantId: TenantId,
    opts?: { connectionId?: string; probe?: boolean; signal?: AbortSignal }
  ): Promise<ConnectionDiagnostic[]> {
    const connections =
      opts?.connectionId !== undefined
        ? [getConnection(tenantId, opts.connectionId)]
        : listConnections(tenantId, { includeDisabled: true });

    const diagnostics: ConnectionDiagnostic[] = [];

    for (const conn of connections) {
      const tools = quarantine.listTools(tenantId, { connectionId: conn.id });
      let approved = 0;
      let quarantined = 0;
      let blocked = 0;
      let drifted = 0;

      for (const tool of tools) {
        if (tool.status === "approved") {
          approved += 1;
        } else if (tool.status === "quarantined") {
          quarantined += 1;
        } else if (tool.status === "blocked") {
          blocked += 1;
        }

        const integrity = verifyToolIntegrity(tool);
        if (
          !integrity.storedMatchesComputed ||
          (tool.status === "approved" && !integrity.approvedMatchesComputed)
        ) {
          drifted += 1;
        }
      }

      const diag: ConnectionDiagnostic = {
        id: conn.id,
        name: conn.name,
        url: conn.url,
        enabled: conn.enabled,
        exposureProfile: conn.exposureProfile,
        hasSecret: conn.secretId !== null,
        lastSyncAt: conn.lastSyncAt,
        counts: {
          total: tools.length,
          approved,
          quarantined,
          blocked,
          drifted,
        },
      };

      if (opts?.probe) {
        const startedAt = clock.now();
        try {
          const client = requireUpstreamClient();
          const upstreamTools = await client.listTools(conn, { signal: opts.signal });
          diag.probe = {
            ok: true,
            latencyMs: Math.max(0, clock.now() - startedAt),
            discoveredCount: upstreamTools.length,
          };
        } catch (err) {
          const sanitized = sanitizeDiagnosticError(err);
          diag.probe = {
            ok: false,
            latencyMs: Math.max(0, clock.now() - startedAt),
            errorCode: sanitized.code,
            errorMessage: sanitized.message,
          };
        }
      }

      diagnostics.push(diag);
    }

    return diagnostics;
  }

  return {
    quarantine,
    profiles,
    fingerprint,
    createConnection,
    getConnection,
    listConnections,
    updateConnection,
    deleteConnection,
    syncConnection,
    approveTool,
    blockTool,
    quarantineTool,
    assertCallable,
    getTool,
    listTools,
    searchTools,
    listExposedTools,
    listExposedEntries,
    invokeTool,
    invokeExposedTool,
    diagnose,
  };
}

function assertAllowedKeys(
  args: JsonObject,
  allowedKeys: readonly string[],
  toolName: string
): void {
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(args)) {
    if (!allowed.has(key)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `Unknown parameter '${key}' for meta-tool '${toolName}'`
      );
    }
  }
}

function toToolResult(payload: Json): McpToolCallResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

function canInspectNonApproved(ctx: RequestContext): boolean {
  return (
    ctx.principal.scopes.includes(SCOPES.MCP_MANAGE) ||
    ctx.principal.roles.includes("admin")
  );
}

/**
 * Creates the 6 canonical MCP-over-MCP meta-tools with strict input validation,
 * tenant isolation, sanitized outputs (never exposing secretId or credentials),
 * and full quarantine/governance enforcement.
 */
export function createFederationMcpTools(
  federation: FederationService,
  opts?: CreateFederationMcpToolsOptions
): FederationMcpToolRegistry {
  const definitions = federation.profiles.getMetaToolDefinitions();
  const nameSet = new Set<string>(FEDERATION_META_TOOL_NAMES);

  async function call(
    ctx: RequestContext,
    name: string,
    args: JsonObject = {},
    hooks?: InvokeToolHooks
  ): Promise<McpToolCallResult> {
    if (!isPlainObject(args)) {
      throw new GatewayError("BAD_REQUEST", `Arguments for '${name}' must be a JSON object`);
    }

    const tenantId = ctx.principal.tenantId;

    switch (name) {
      case "mcp_list_servers": {
        assertAllowedKeys(args, ["includeDisabled"], name);
        if (args.includeDisabled !== undefined && typeof args.includeDisabled !== "boolean") {
          throw new GatewayError("BAD_REQUEST", "includeDisabled must be a boolean");
        }
        const includeDisabled = args.includeDisabled === true;
        const connections = federation.listConnections(tenantId, { includeDisabled });
        const allTools = federation.listTools(tenantId);

        const servers = connections.map((conn) => {
          const sanitized = sanitizeConnection(conn);
          const connTools = allTools.filter((t) => t.connectionId === conn.id);
          return {
            ...sanitized,
            toolCounts: {
              total: connTools.length,
              approved: connTools.filter((t) => t.status === "approved").length,
              quarantined: connTools.filter((t) => t.status === "quarantined").length,
              blocked: connTools.filter((t) => t.status === "blocked").length,
            },
          };
        });

        return toToolResult({ servers });
      }

      case "mcp_search_tools": {
        assertAllowedKeys(args, ["query", "connectionId", "readOnlyOnly", "limit"], name);
        if (typeof args.query !== "string" || args.query.trim().length === 0) {
          throw new GatewayError("BAD_REQUEST", "query must be a non-empty string");
        }
        if (args.connectionId !== undefined && typeof args.connectionId !== "string") {
          throw new GatewayError("BAD_REQUEST", "connectionId must be a string");
        }
        if (args.readOnlyOnly !== undefined && typeof args.readOnlyOnly !== "boolean") {
          throw new GatewayError("BAD_REQUEST", "readOnlyOnly must be a boolean");
        }
        if (
          args.limit !== undefined &&
          (typeof args.limit !== "number" || !Number.isInteger(args.limit) || args.limit < 1)
        ) {
          throw new GatewayError("BAD_REQUEST", "limit must be a positive integer");
        }

        const matches = federation.searchTools(tenantId, {
          query: args.query,
          connectionId: args.connectionId,
          readOnlyOnly: args.readOnlyOnly,
          limit: args.limit,
        });

        return toToolResult({
          tools: matches.map((m) => ({
            id: m.tool.id,
            connectionId: m.tool.connectionId,
            connectionName: m.connectionName,
            name: m.tool.name,
            description: m.tool.description,
            digest: m.tool.digest,
            readOnlyHint: m.tool.readOnlyHint,
            score: m.score,
          })),
        });
      }

      case "mcp_list_tools": {
        assertAllowedKeys(args, ["connectionId", "includeNonApproved", "limit"], name);
        if (args.connectionId !== undefined && typeof args.connectionId !== "string") {
          throw new GatewayError("BAD_REQUEST", "connectionId must be a string");
        }
        if (args.includeNonApproved !== undefined && typeof args.includeNonApproved !== "boolean") {
          throw new GatewayError("BAD_REQUEST", "includeNonApproved must be a boolean");
        }
        if (
          args.limit !== undefined &&
          (typeof args.limit !== "number" || !Number.isInteger(args.limit) || args.limit < 1)
        ) {
          throw new GatewayError("BAD_REQUEST", "limit must be a positive integer");
        }

        const allowNonApproved = args.includeNonApproved === true && canInspectNonApproved(ctx);
        const tools = federation.listTools(tenantId, {
          connectionId: args.connectionId,
          approvedOnly: !allowNonApproved,
          limit: args.limit ?? 50,
        });

        return toToolResult({
          tools: tools.map((t) => ({
            id: t.id,
            connectionId: t.connectionId,
            name: t.name,
            description: t.description,
            digest: t.digest,
            status: t.status,
            readOnlyHint: t.readOnlyHint,
            updatedAt: t.updatedAt,
          })),
        });
      }

      case "mcp_get_tool": {
        assertAllowedKeys(args, ["toolId"], name);
        if (typeof args.toolId !== "string" || args.toolId.trim().length === 0) {
          throw new GatewayError("BAD_REQUEST", "toolId must be a non-empty string");
        }
        const tool = federation.getTool(tenantId, args.toolId);
        const conn = federation.getConnection(tenantId, tool.connectionId);
        const callable = federation.quarantine.isCallable(tenantId, tool.id);

        return toToolResult({
          tool: {
            id: tool.id,
            connectionId: tool.connectionId,
            connectionName: conn.name,
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
            outputSchema: tool.outputSchema ?? null,
            annotations: tool.annotations ?? null,
            digest: tool.digest,
            approvedDigest: tool.approvedDigest,
            status: tool.status,
            readOnlyHint: tool.readOnlyHint,
            callable,
            updatedAt: tool.updatedAt,
          },
        });
      }

      case "mcp_diagnose": {
        assertAllowedKeys(args, ["connectionId", "probe"], name);
        if (args.connectionId !== undefined && typeof args.connectionId !== "string") {
          throw new GatewayError("BAD_REQUEST", "connectionId must be a string");
        }
        if (args.probe !== undefined && typeof args.probe !== "boolean") {
          throw new GatewayError("BAD_REQUEST", "probe must be a boolean");
        }

        const diagnostics = await federation.diagnose(tenantId, {
          connectionId: args.connectionId,
          probe: args.probe === true,
          signal: ctx.signal,
        });

        return toToolResult({
          servers: diagnostics.map((d) => ({
            id: d.id,
            name: d.name,
            url: d.url,
            enabled: d.enabled,
            exposureProfile: d.exposureProfile,
            hasSecret: d.hasSecret,
            lastSyncAt: d.lastSyncAt,
            counts: d.counts,
            ...(d.probe ? { probe: { ...d.probe } } : {}),
          })),
        });
      }

      case "mcp_call_tool": {
        assertAllowedKeys(args, ["toolId", "arguments", "approvalId"], name);
        if (typeof args.toolId !== "string" || args.toolId.trim().length === 0) {
          throw new GatewayError("BAD_REQUEST", "toolId must be a non-empty string");
        }
        const rawToolArgs = args.arguments ?? {};
        if (!isPlainObject(rawToolArgs)) {
          throw new GatewayError("BAD_REQUEST", "arguments must be a JSON object");
        }
        if (args.approvalId !== undefined && typeof args.approvalId !== "string") {
          throw new GatewayError("BAD_REQUEST", "approvalId must be a string");
        }

        const combinedBeforeDispatch: BeforeDispatchHook | undefined =
          opts?.beforeDispatch || hooks?.beforeDispatch
            ? async (input) => {
                if (opts?.beforeDispatch) {
                  await opts.beforeDispatch(input);
                }
                if (hooks?.beforeDispatch) {
                  await hooks.beforeDispatch(input);
                }
              }
            : undefined;

        return federation.invokeTool(ctx, args.toolId, rawToolArgs, {
          beforeDispatch: combinedBeforeDispatch,
          approvalId: args.approvalId ?? hooks?.approvalId,
          timeoutMs: hooks?.timeoutMs,
        });
      }

      default:
        throw new GatewayError("NOT_FOUND", `Unknown federation meta-tool '${name}'`);
    }
  }

  return {
    definitions,
    names: FEDERATION_META_TOOL_NAMES,
    has(name: string): boolean {
      return nameSet.has(name);
    },
    call,
  };
}
