/**
 * Cryptographically bound single-use human approval store for @agentsea/mcp-gateway.
 * Enforces BR-mcp-gateway-006 (single-use atomic consumption bound to exact request hash & toolDigest)
 * and BR-mcp-gateway-002 (SoD self-approval & dual-scope prohibition).
 */

import {
  canonicalJson,
  createUuidV7,
  defaultClock,
  GatewayError,
  SCOPES,
  sha256Hex,
  type ApprovalRecord,
  type ApprovalStatus,
  type Clock,
  type Db,
  type IdGenerator,
  type Json,
  type TenantId,
} from "../contracts.js";
import { ensureTenant } from "../store/sqlite.js";
import { hasDualManageAndInvokeScopes } from "./sod.js";

export const DEFAULT_APPROVAL_TTL_MS = 15 * 60 * 1000; // 15 minutes

export interface ApprovalRequestHashInput {
  tenantId: TenantId;
  subject: string;
  toolId: string;
  toolDigest: string;
  arguments: Json;
}

export interface CreatePendingApprovalInput {
  tenantId: TenantId;
  subject: string;
  toolId: string;
  toolDigest: string;
  arguments: Json;
  ttlMs?: number;
  id?: string;
}

export interface DecideApprovalOptions {
  /** Override Mode A personal self-approval waiver for this decision call. */
  allowSelfApproveInPersonalMode?: boolean;
}

export interface ConsumeApprovalInput {
  tenantId: TenantId;
  approvalId: string;
  subject: string;
  toolId: string;
  toolDigest: string;
  arguments: Json;
}

export interface ListApprovalsOptions {
  status?: ApprovalStatus;
  subject?: string;
  limit?: number;
  offset?: number;
}

export interface ApprovalStoreOptions {
  db: Db;
  clock?: Clock;
  id?: IdGenerator;
  /** Default approval TTL in milliseconds. Defaults to 15 minutes (900,000 ms). */
  defaultTtlMs?: number;
  /**
   * Explicit Mode A single-owner personal mode waiver allowing self-approval.
   * Defaults to false (strict SoD).
   */
  allowSelfApproveInPersonalMode?: boolean;
}

export interface ApprovalStore {
  createPendingApproval(input: CreatePendingApprovalInput): ApprovalRecord;
  getApproval(tenantId: TenantId, approvalId: string): ApprovalRecord | null;
  listApprovals(
    tenantId: TenantId,
    opts?: ListApprovalsOptions
  ): ApprovalRecord[];
  decideApproval(
    tenantId: TenantId,
    approvalId: string,
    approverSubject: string,
    decision: "approved" | "denied",
    approverScopes: readonly string[],
    opts?: DecideApprovalOptions
  ): ApprovalRecord;
  consumeApproval(input: ConsumeApprovalInput): ApprovalRecord;
}

interface ApprovalRow {
  tenant_id: string;
  id: string;
  subject: string;
  tool_id: string;
  tool_digest: string;
  request_hash: string;
  expires_at: number;
  status: ApprovalStatus;
  decided_by: string | null;
  consumed_at: number | null;
  created_at: number;
}

/**
 * Deterministic SHA-256 hex binding over RFC 8785 canonical JSON of
 * `{ tenantId, subject, toolId, toolDigest, arguments }`.
 */
export function computeApprovalRequestHash(
  input: ApprovalRequestHashInput
): string {
  const normalizedArgs: Json =
    input.arguments === undefined ? null : input.arguments;
  return sha256Hex(
    canonicalJson({
      tenantId: input.tenantId,
      subject: input.subject,
      toolId: input.toolId,
      toolDigest: input.toolDigest,
      arguments: normalizedArgs,
    })
  );
}

function mapApprovalRow(row: ApprovalRow): ApprovalRecord {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    subject: row.subject,
    toolId: row.tool_id,
    toolDigest: row.tool_digest,
    requestHash: row.request_hash,
    expiresAt: row.expires_at,
    status: row.status,
    decidedBy: row.decided_by,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function assertNonEmptyString(value: unknown, field: string): void {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new GatewayError(
      "BAD_REQUEST",
      `Field '${field}' must be a non-empty string`
    );
  }
}

export function createApprovalStore(
  options: ApprovalStoreOptions
): ApprovalStore {
  const { db } = options;
  const clock = options.clock ?? defaultClock;
  const idGen = options.id ?? (() => createUuidV7(clock.now()));
  const defaultTtlMs = options.defaultTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
  const storeAllowSelfApprove = options.allowSelfApproveInPersonalMode === true;

  if (!Number.isInteger(defaultTtlMs) || defaultTtlMs <= 0) {
    throw new GatewayError(
      "BAD_REQUEST",
      "defaultTtlMs must be a positive integer"
    );
  }

  return {
    createPendingApproval(input: CreatePendingApprovalInput): ApprovalRecord {
      assertNonEmptyString(input.tenantId, "tenantId");
      assertNonEmptyString(input.subject, "subject");
      assertNonEmptyString(input.toolId, "toolId");
      assertNonEmptyString(input.toolDigest, "toolDigest");

      const ttlMs = input.ttlMs ?? defaultTtlMs;
      if (!Number.isInteger(ttlMs) || ttlMs <= 0) {
        throw new GatewayError(
          "BAD_REQUEST",
          "ttlMs must be a positive integer"
        );
      }

      const now = clock.now();
      const expiresAt = now + ttlMs;
      const approvalId = input.id ?? idGen();
      const requestHash = computeApprovalRequestHash({
        tenantId: input.tenantId,
        subject: input.subject,
        toolId: input.toolId,
        toolDigest: input.toolDigest,
        arguments: input.arguments,
      });

      return db.transaction(() => {
        ensureTenant(db, input.tenantId, "free", now);

        const existing = db.get<{ id: string }>(
          `SELECT id FROM approvals WHERE tenant_id = ? AND id = ?`,
          [input.tenantId, approvalId]
        );
        if (existing) {
          throw new GatewayError(
            "CONFLICT",
            `Approval '${approvalId}' already exists`
          );
        }

        db.run(
          `INSERT INTO approvals (
             tenant_id, id, subject, tool_id, tool_digest, request_hash,
             expires_at, status, decided_by, consumed_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?)`,
          [
            input.tenantId,
            approvalId,
            input.subject,
            input.toolId,
            input.toolDigest,
            requestHash,
            expiresAt,
            now,
          ]
        );

        return {
          tenantId: input.tenantId,
          id: approvalId,
          subject: input.subject,
          toolId: input.toolId,
          toolDigest: input.toolDigest,
          requestHash,
          expiresAt,
          status: "pending",
          decidedBy: null,
          consumedAt: null,
          createdAt: now,
        };
      });
    },

    getApproval(tenantId: TenantId, approvalId: string): ApprovalRecord | null {
      const row = db.get<ApprovalRow>(
        `SELECT tenant_id, id, subject, tool_id, tool_digest, request_hash,
                expires_at, status, decided_by, consumed_at, created_at
         FROM approvals
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, approvalId]
      );
      return row ? mapApprovalRow(row) : null;
    },

    listApprovals(
      tenantId: TenantId,
      opts?: ListApprovalsOptions
    ): ApprovalRecord[] {
      const conditions: string[] = ["tenant_id = ?"];
      const params: Array<string | number> = [tenantId];

      if (opts?.status !== undefined) {
        conditions.push("status = ?");
        params.push(opts.status);
      }
      if (opts?.subject !== undefined) {
        conditions.push("subject = ?");
        params.push(opts.subject);
      }

      let paginationSql = "";
      if (opts?.limit !== undefined) {
        if (
          !Number.isInteger(opts.limit) ||
          opts.limit < 1 ||
          opts.limit > 200
        ) {
          throw new GatewayError(
            "BAD_REQUEST",
            "limit must be an integer between 1 and 200"
          );
        }
        const offset = opts.offset ?? 0;
        if (!Number.isInteger(offset) || offset < 0) {
          throw new GatewayError(
            "BAD_REQUEST",
            "offset must be a non-negative integer"
          );
        }
        paginationSql = "LIMIT ? OFFSET ?";
        params.push(opts.limit, offset);
      }

      const rows = db.all<ApprovalRow>(
        `SELECT tenant_id, id, subject, tool_id, tool_digest, request_hash,
                expires_at, status, decided_by, consumed_at, created_at
         FROM approvals
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at DESC, id DESC
         ${paginationSql}`,
        params
      );
      return rows.map(mapApprovalRow);
    },

    decideApproval(
      tenantId: TenantId,
      approvalId: string,
      approverSubject: string,
      decision: "approved" | "denied",
      approverScopes: readonly string[],
      opts?: DecideApprovalOptions
    ): ApprovalRecord {
      assertNonEmptyString(tenantId, "tenantId");
      assertNonEmptyString(approvalId, "approvalId");
      assertNonEmptyString(approverSubject, "approverSubject");

      if (decision !== "approved" && decision !== "denied") {
        throw new GatewayError(
          "BAD_REQUEST",
          "Approval decision must be 'approved' or 'denied'"
        );
      }

      // BR-mcp-gateway-002: Dual mcp:manage + mcp:invoke tokens can NEVER decide approvals.
      if (hasDualManageAndInvokeScopes(approverScopes)) {
        throw new GatewayError(
          "SEPARATION_OF_DUTIES",
          "Separation of Duties violation: token carrying both mcp:manage and mcp:invoke cannot decide approvals",
          {
            details: {
              approvalId,
              conflictingScopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
            },
          }
        );
      }

      const allowSelfApprove =
        opts?.allowSelfApproveInPersonalMode ?? storeAllowSelfApprove;
      const now = clock.now();

      return db.transaction(() => {
        const row = db.get<ApprovalRow>(
          `SELECT tenant_id, id, subject, tool_id, tool_digest, request_hash,
                  expires_at, status, decided_by, consumed_at, created_at
           FROM approvals
           WHERE tenant_id = ? AND id = ?`,
          [tenantId, approvalId]
        );

        if (!row) {
          throw new GatewayError(
            "NOT_FOUND",
            `Approval '${approvalId}' not found`
          );
        }

        // SoD self-approval check (waived only when explicitly configured for Mode A personal owner).
        if (approverSubject === row.subject && !allowSelfApprove) {
          throw new GatewayError(
            "SEPARATION_OF_DUTIES",
            "Separation of Duties violation: requester cannot approve or deny their own request",
            {
              details: {
                approvalId,
                subject: row.subject,
                approverSubject,
              },
            }
          );
        }

        // Approver must carry mcp:manage scope.
        if (!approverScopes.includes(SCOPES.MCP_MANAGE)) {
          throw new GatewayError(
            "INSUFFICIENT_SCOPE",
            `Approver requires '${SCOPES.MCP_MANAGE}' scope to decide approvals`,
            {
              details: {
                requiredScopes: [SCOPES.MCP_MANAGE],
                missingScopes: [SCOPES.MCP_MANAGE],
              },
            }
          );
        }

        if (row.status !== "pending") {
          throw new GatewayError(
            "CONFLICT",
            `Approval '${approvalId}' cannot be decided because status is '${row.status}'`
          );
        }

        if (row.expires_at <= now) {
          throw new GatewayError(
            "CONFLICT",
            `Approval '${approvalId}' has expired`
          );
        }

        const updateRes = db.run(
          `UPDATE approvals
           SET status = ?, decided_by = ?
           WHERE tenant_id = ? AND id = ? AND status = 'pending' AND expires_at > ?`,
          [decision, approverSubject, tenantId, approvalId, now]
        );

        if (updateRes.changes !== 1) {
          throw new GatewayError(
            "CONFLICT",
            `Approval '${approvalId}' could not be updated concurrently`
          );
        }

        return {
          tenantId: row.tenant_id,
          id: row.id,
          subject: row.subject,
          toolId: row.tool_id,
          toolDigest: row.tool_digest,
          requestHash: row.request_hash,
          expiresAt: row.expires_at,
          status: decision,
          decidedBy: approverSubject,
          consumedAt: null,
          createdAt: row.created_at,
        };
      });
    },

    consumeApproval(input: ConsumeApprovalInput): ApprovalRecord {
      assertNonEmptyString(input.tenantId, "tenantId");
      assertNonEmptyString(input.approvalId, "approvalId");
      assertNonEmptyString(input.subject, "subject");
      assertNonEmptyString(input.toolId, "toolId");
      assertNonEmptyString(input.toolDigest, "toolDigest");

      const now = clock.now();
      const requestHash = computeApprovalRequestHash({
        tenantId: input.tenantId,
        subject: input.subject,
        toolId: input.toolId,
        toolDigest: input.toolDigest,
        arguments: input.arguments,
      });

      return db.transaction(() => {
        // Atomic conditional UPDATE inside BEGIN IMMEDIATE guaranteeing single-use consumption.
        const updateRes = db.run(
          `UPDATE approvals
           SET status = 'consumed', consumed_at = ?
           WHERE tenant_id = ? AND id = ? AND subject = ? AND tool_id = ?
             AND tool_digest = ? AND request_hash = ?
             AND status = 'approved' AND consumed_at IS NULL AND expires_at > ?`,
          [
            now,
            input.tenantId,
            input.approvalId,
            input.subject,
            input.toolId,
            input.toolDigest,
            requestHash,
            now,
          ]
        );

        if (updateRes.changes === 1) {
          const consumedRow = db.get<ApprovalRow>(
            `SELECT tenant_id, id, subject, tool_id, tool_digest, request_hash,
                    expires_at, status, decided_by, consumed_at, created_at
             FROM approvals
             WHERE tenant_id = ? AND id = ?`,
            [input.tenantId, input.approvalId]
          );
          if (!consumedRow) {
            throw new GatewayError(
              "INTERNAL_ERROR",
              "Consumed approval row unexpectedly missing"
            );
          }
          return mapApprovalRow(consumedRow);
        }

        // Inspect within the caller's tenant scope only to classify the failure cleanly.
        const existingRow = db.get<ApprovalRow>(
          `SELECT tenant_id, id, subject, tool_id, tool_digest, request_hash,
                  expires_at, status, decided_by, consumed_at, created_at
           FROM approvals
           WHERE tenant_id = ? AND id = ?`,
          [input.tenantId, input.approvalId]
        );

        if (!existingRow) {
          throw new GatewayError(
            "APPROVAL_REQUIRED",
            `Valid approval '${input.approvalId}' is required for this request`,
            { details: { approvalId: input.approvalId, reason: "not_found" } }
          );
        }

        if (existingRow.status === "consumed" || existingRow.consumed_at !== null) {
          throw new GatewayError(
            "CONFLICT",
            `Approval '${input.approvalId}' has already been consumed`,
            { details: { approvalId: input.approvalId, reason: "already_consumed" } }
          );
        }

        if (existingRow.expires_at <= now) {
          throw new GatewayError(
            "APPROVAL_REQUIRED",
            `Approval '${input.approvalId}' has expired`,
            { details: { approvalId: input.approvalId, reason: "expired" } }
          );
        }

        if (existingRow.status !== "approved") {
          throw new GatewayError(
            "APPROVAL_REQUIRED",
            `Approval '${input.approvalId}' is '${existingRow.status}' and not approved`,
            {
              details: {
                approvalId: input.approvalId,
                status: existingRow.status,
                reason: "not_approved",
              },
            }
          );
        }

        throw new GatewayError(
          "CONFLICT",
          `Approval '${input.approvalId}' does not match subject, tool digest, or canonical arguments`,
          {
            details: {
              approvalId: input.approvalId,
              reason: "binding_mismatch",
            },
          }
        );
      });
    },
  };
}
