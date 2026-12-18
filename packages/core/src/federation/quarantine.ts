/**
 * Tool Quarantine state machine & dispatch-time integrity enforcement for @agentsea/mcp-gateway.
 * Spec traceability: FR-mcp-gateway-004, BR-mcp-gateway-005 (@policy federation.quarantine),
 * E-mcp-gateway-005 (409 fingerprint_mismatch).
 */

import {
  GatewayError,
  type CatalogTool,
  type Deps,
  type ExposureProfile,
  type JsonObject,
  type TenantId,
  type ToolStatus,
  type UpstreamConnection,
} from "../contracts.js";
import {
  computeToolDigest,
  digestsEqual,
  isValidSha256Hex,
} from "./fingerprint.js";

export interface CatalogToolRow {
  tenant_id: string;
  id: string;
  connection_id: string;
  name: string;
  description: string;
  input_schema: string;
  output_schema: string | null;
  annotations: string | null;
  digest: string;
  approved_digest: string | null;
  read_only_hint: number;
  status: ToolStatus;
  updated_at: number;
}

export interface UpstreamConnectionRow {
  tenant_id: string;
  id: string;
  name: string;
  url: string;
  secret_id: string | null;
  exposure_profile: ExposureProfile;
  enabled: number;
  last_sync_at: number | null;
  created_at: number;
  updated_at: number;
}

export interface CallableToolResult {
  tool: CatalogTool;
  connection: UpstreamConnection;
}

export interface QuarantineTransitionEvent {
  tenantId: TenantId;
  toolId: string;
  connectionId: string;
  toolName: string;
  previousStatus: ToolStatus;
  nextStatus: ToolStatus;
  digest: string;
  at: number;
}

export interface QuarantinePorts {
  onTransition?: (event: QuarantineTransitionEvent) => void;
}

export interface QuarantineService {
  /** Approves a tool ONLY if expectedDigest matches both stored and freshly computed SHA-256 digest. */
  approveTool(tenantId: TenantId, toolId: string, expectedDigest: string): CatalogTool;
  /** Blocks a tool and clears any previous approved_digest. */
  blockTool(tenantId: TenantId, toolId: string): CatalogTool;
  /** Transitions a tool back to quarantined state and clears approved_digest. */
  quarantineTool(tenantId: TenantId, toolId: string): CatalogTool;
  /**
   * Dispatch-time fail-closed guard.
   * Verifies:
   * 1. Tool exists within tenantId (else 404 NOT_FOUND).
   * 2. Parent upstream connection exists within tenantId and is enabled (else 409 FINGERPRINT_MISMATCH).
   * 3. Tool status === 'approved' (else 409 FINGERPRINT_MISMATCH).
   * 4. tool.approvedDigest === tool.digest AND matches freshly computed digest from stored schema
   *    (else 409 FINGERPRINT_MISMATCH).
   */
  assertCallable(tenantId: TenantId, toolId: string): CallableToolResult;
  /** Checks whether a tool is currently callable without throwing. */
  isCallable(tenantId: TenantId, toolId: string): boolean;
  /** Retrieves a single tenant-scoped catalog tool, or undefined if not found. */
  getTool(tenantId: TenantId, toolId: string): CatalogTool | undefined;
  /** Lists catalog tools for a tenant, optionally filtered by status and/or connectionId. */
  listTools(
    tenantId: TenantId,
    filter?: { status?: ToolStatus; connectionId?: string }
  ): CatalogTool[];
}

function parseJsonObjectColumn(raw: string | null, columnName: string): JsonObject | null {
  if (raw === null) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new GatewayError("INTERNAL_ERROR", `Corrupt JSON in catalog_tools.${columnName}`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new GatewayError("INTERNAL_ERROR", `Expected JSON object in catalog_tools.${columnName}`);
  }
  return parsed as JsonObject;
}

/**
 * Explicit mapper for node:sqlite rows (which have a null prototype in Node 22).
 */
export function mapCatalogToolRow(row: CatalogToolRow): CatalogTool {
  const inputSchema = parseJsonObjectColumn(row.input_schema, "input_schema");
  if (!inputSchema) {
    throw new GatewayError("INTERNAL_ERROR", "Missing input_schema in catalog_tools row");
  }
  return {
    tenantId: row.tenant_id,
    id: row.id,
    connectionId: row.connection_id,
    name: row.name,
    description: row.description,
    inputSchema,
    outputSchema: parseJsonObjectColumn(row.output_schema, "output_schema"),
    annotations: parseJsonObjectColumn(row.annotations, "annotations"),
    digest: row.digest,
    status: row.status,
    readOnlyHint: row.read_only_hint === 1,
    approvedDigest: row.approved_digest,
    updatedAt: row.updated_at,
  };
}

/**
 * Explicit mapper for node:sqlite upstream_connections rows (null prototype safe).
 */
export function mapUpstreamConnectionRow(row: UpstreamConnectionRow): UpstreamConnection {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    name: row.name,
    url: row.url,
    secretId: row.secret_id,
    exposureProfile: row.exposure_profile,
    enabled: row.enabled === 1,
    lastSyncAt: row.last_sync_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Verifies a CatalogTool's stored digest and approvedDigest against its freshly recomputed digest.
 */
export function verifyToolIntegrity(tool: CatalogTool): {
  computedDigest: string;
  storedMatchesComputed: boolean;
  approvedMatchesComputed: boolean;
} {
  const computedDigest = computeToolDigest({
    name: tool.name,
    description: tool.description,
    inputSchema: tool.inputSchema,
    outputSchema: tool.outputSchema ?? null,
    annotations: tool.annotations ?? null,
  });
  const storedMatchesComputed = digestsEqual(tool.digest, computedDigest);
  const approvedMatchesComputed =
    tool.approvedDigest !== null && digestsEqual(tool.approvedDigest, computedDigest);
  return {
    computedDigest,
    storedMatchesComputed,
    approvedMatchesComputed,
  };
}

export function createQuarantine(deps: Deps & QuarantinePorts): QuarantineService {
  const { db, clock, onTransition } = deps;

  function fetchToolRow(tenantId: TenantId, toolId: string): CatalogToolRow | undefined {
    return db.get<CatalogToolRow>(
      `SELECT tenant_id, id, connection_id, name, description, input_schema, output_schema,
              annotations, digest, approved_digest, read_only_hint, status, updated_at
       FROM catalog_tools
       WHERE tenant_id = ? AND id = ?`,
      [tenantId, toolId]
    );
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

  function approveTool(
    tenantId: TenantId,
    toolId: string,
    expectedDigest: string
  ): CatalogTool {
    const now = clock.now();
    let transitionEvent: QuarantineTransitionEvent | null = null;

    let driftError: GatewayError | null = null;

    const updated = db.transaction((): CatalogTool | null => {
      const row = fetchToolRow(tenantId, toolId);
      if (!row) {
        throw new GatewayError("NOT_FOUND", `Catalog tool '${toolId}' not found`);
      }
      const tool = mapCatalogToolRow(row);
      const integrity = verifyToolIntegrity(tool);

      if (!integrity.storedMatchesComputed) {
        db.run(
          `UPDATE catalog_tools
           SET digest = ?, approved_digest = NULL, status = 'quarantined', updated_at = ?
           WHERE tenant_id = ? AND id = ?`,
          [integrity.computedDigest, now, tenantId, toolId]
        );
        transitionEvent = {
          tenantId,
          toolId: tool.id,
          connectionId: tool.connectionId,
          toolName: tool.name,
          previousStatus: tool.status,
          nextStatus: "quarantined",
          digest: integrity.computedDigest,
          at: now,
        };
        driftError = new GatewayError(
          "FINGERPRINT_MISMATCH",
          "Stored tool definition drifted from recorded digest; tool has been re-quarantined",
          {
            details: {
              toolId: tool.id,
              toolName: tool.name,
              expectedDigest,
              actualDigest: integrity.computedDigest,
              reason: "stored_digest_drift",
            },
          }
        );
        // Commit the quarantine transition before throwing outside the transaction
        return null;
      }

      if (!isValidSha256Hex(expectedDigest) || !digestsEqual(expectedDigest, tool.digest)) {
        throw new GatewayError(
          "FINGERPRINT_MISMATCH",
          "Expected tool fingerprint does not match current catalog digest",
          {
            details: {
              toolId: tool.id,
              toolName: tool.name,
              expectedDigest,
              actualDigest: tool.digest,
              reason: "approval_digest_mismatch",
            },
          }
        );
      }

      db.run(
        `UPDATE catalog_tools
         SET status = 'approved', approved_digest = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ?`,
        [tool.digest, now, tenantId, toolId]
      );

      transitionEvent = {
        tenantId,
        toolId: tool.id,
        connectionId: tool.connectionId,
        toolName: tool.name,
        previousStatus: tool.status,
        nextStatus: "approved",
        digest: tool.digest,
        at: now,
      };

      return {
        ...tool,
        status: "approved" as const,
        approvedDigest: tool.digest,
        updatedAt: now,
      };
    });

    if (transitionEvent && onTransition) {
      try {
        onTransition(transitionEvent);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(`[agentsea-mcp-gateway] quarantine transition listener error: ${msg}\n`);
      }
    }
    if (driftError) {
      throw driftError;
    }
    if (!updated) {
      throw new GatewayError("INTERNAL_ERROR", "Unexpected empty tool update result");
    }
    return updated;
  }

  function setStatus(
    tenantId: TenantId,
    toolId: string,
    nextStatus: "blocked" | "quarantined"
  ): CatalogTool {
    const now = clock.now();
    let transitionEvent: QuarantineTransitionEvent | null = null;

    const updated = db.transaction(() => {
      const row = fetchToolRow(tenantId, toolId);
      if (!row) {
        throw new GatewayError("NOT_FOUND", `Catalog tool '${toolId}' not found`);
      }
      const tool = mapCatalogToolRow(row);

      db.run(
        `UPDATE catalog_tools
         SET status = ?, approved_digest = NULL, updated_at = ?
         WHERE tenant_id = ? AND id = ?`,
        [nextStatus, now, tenantId, toolId]
      );

      transitionEvent = {
        tenantId,
        toolId: tool.id,
        connectionId: tool.connectionId,
        toolName: tool.name,
        previousStatus: tool.status,
        nextStatus,
        digest: tool.digest,
        at: now,
      };

      return {
        ...tool,
        status: nextStatus,
        approvedDigest: null,
        updatedAt: now,
      };
    });

    if (transitionEvent && onTransition) {
      onTransition(transitionEvent);
    }
    return updated;
  }

  function blockTool(tenantId: TenantId, toolId: string): CatalogTool {
    return setStatus(tenantId, toolId, "blocked");
  }

  function quarantineTool(tenantId: TenantId, toolId: string): CatalogTool {
    return setStatus(tenantId, toolId, "quarantined");
  }

  function assertCallable(tenantId: TenantId, toolId: string): CallableToolResult {
    const row = fetchToolRow(tenantId, toolId);
    if (!row) {
      throw new GatewayError("NOT_FOUND", `Catalog tool '${toolId}' not found`);
    }
    const tool = mapCatalogToolRow(row);

    const connRow = fetchConnectionRow(tenantId, tool.connectionId);
    if (!connRow) {
      throw new GatewayError("NOT_FOUND", `Upstream connection '${tool.connectionId}' not found`);
    }
    const connection = mapUpstreamConnectionRow(connRow);

    if (!connection.enabled) {
      throw new GatewayError(
        "FINGERPRINT_MISMATCH",
        `Upstream connection '${connection.name}' is disabled; tool '${tool.name}' cannot be invoked`,
        {
          details: {
            toolId: tool.id,
            connectionId: connection.id,
            status: tool.status,
            reason: "connection_disabled",
          },
        }
      );
    }

    if (tool.status !== "approved") {
      throw new GatewayError(
        "FINGERPRINT_MISMATCH",
        `Tool '${tool.name}' is '${tool.status}' and must be explicitly approved before invocation`,
        {
          details: {
            toolId: tool.id,
            connectionId: connection.id,
            status: tool.status,
            digest: tool.digest,
            reason: tool.status === "blocked" ? "tool_blocked" : "tool_quarantined",
          },
        }
      );
    }

    const integrity = verifyToolIntegrity(tool);

    if (!integrity.storedMatchesComputed) {
      throw new GatewayError(
        "FINGERPRINT_MISMATCH",
        `Tool '${tool.name}' schema drifted from stored digest and cannot be invoked`,
        {
          details: {
            toolId: tool.id,
            connectionId: connection.id,
            storedDigest: tool.digest,
            computedDigest: integrity.computedDigest,
            reason: "schema_drift",
          },
        }
      );
    }

    if (!integrity.approvedMatchesComputed || !digestsEqual(tool.approvedDigest, tool.digest)) {
      throw new GatewayError(
        "FINGERPRINT_MISMATCH",
        `Tool '${tool.name}' approved digest does not match current fingerprint`,
        {
          details: {
            toolId: tool.id,
            connectionId: connection.id,
            approvedDigest: tool.approvedDigest,
            currentDigest: tool.digest,
            reason: "approved_digest_mismatch",
          },
        }
      );
    }

    return { tool, connection };
  }

  function isCallable(tenantId: TenantId, toolId: string): boolean {
    try {
      assertCallable(tenantId, toolId);
      return true;
    } catch (err) {
      if (err instanceof GatewayError) {
        return false;
      }
      throw err;
    }
  }

  function getTool(tenantId: TenantId, toolId: string): CatalogTool | undefined {
    const row = fetchToolRow(tenantId, toolId);
    return row ? mapCatalogToolRow(row) : undefined;
  }

  function listTools(
    tenantId: TenantId,
    filter?: { status?: ToolStatus; connectionId?: string }
  ): CatalogTool[] {
    const clauses: string[] = ["tenant_id = ?"];
    const params: Array<string> = [tenantId];

    if (filter?.connectionId !== undefined) {
      clauses.push("connection_id = ?");
      params.push(filter.connectionId);
    }
    if (filter?.status !== undefined) {
      clauses.push("status = ?");
      params.push(filter.status);
    }

    const rows = db.all<CatalogToolRow>(
      `SELECT tenant_id, id, connection_id, name, description, input_schema, output_schema,
              annotations, digest, approved_digest, read_only_hint, status, updated_at
       FROM catalog_tools
       WHERE ${clauses.join(" AND ")}
       ORDER BY name ASC, id ASC`,
      params
    );

    return rows.map(mapCatalogToolRow);
  }

  return {
    approveTool,
    blockTool,
    quarantineTool,
    assertCallable,
    isCallable,
    getTool,
    listTools,
  };
}
