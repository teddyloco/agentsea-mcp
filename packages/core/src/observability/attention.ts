/**
 * Tenant-scoped Attention Inbox backed by SQLite `attention_items` with
 * optimistic concurrency control (`expectedRevision` -> HTTP 409 CONFLICT).
 *
 * Canonical specs: FR-mcp-gateway-008, TECH-SPEC.md §5.
 */

import {
  GatewayError,
  type AttentionItem,
  type AttentionSeverity,
  type AttentionStatus,
  type Deps,
  type JsonObject,
  type SqlBinding,
  type TenantId,
} from "../contracts.js";
import { DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, redactSecrets } from "./audit.js";

const VALID_SEVERITIES: ReadonlySet<string> = new Set<AttentionSeverity>([
  "info",
  "warning",
  "critical",
]);

const VALID_STATUSES: ReadonlySet<string> = new Set<AttentionStatus>([
  "open",
  "acknowledged",
  "resolved",
]);

export interface RaiseAttentionInput {
  tenantId: TenantId;
  category: string;
  severity: AttentionSeverity;
  title: string;
  detail?: Record<string, unknown>;
}

export interface AttentionListQuery {
  tenantId: TenantId;
  status?: AttentionStatus;
  severity?: AttentionSeverity;
  category?: string;
  cursor?: string;
  limit?: number;
}

export interface AttentionPage {
  items: AttentionItem[];
  nextCursor?: string;
}

export interface AttentionCounts {
  open: number;
  acknowledged: number;
  resolved: number;
  criticalOpen: number;
}

export interface AttentionInbox {
  raise(input: RaiseAttentionInput): AttentionItem;
  get(tenantId: TenantId, id: string): AttentionItem | undefined;
  list(query: AttentionListQuery): AttentionPage;
  acknowledge(tenantId: TenantId, id: string, expectedRevision: number): AttentionItem;
  resolve(tenantId: TenantId, id: string, expectedRevision: number): AttentionItem;
  counts(tenantId: TenantId): AttentionCounts;
}

interface AttentionRow {
  tenant_id: string;
  id: string;
  category: string;
  severity: AttentionSeverity;
  title: string;
  detail: string;
  status: AttentionStatus;
  revision: number;
  created_at: number;
  updated_at: number;
}

interface AttentionCursor {
  updatedAt: number;
  id: string;
}

function encodeCursor(updatedAt: number, id: string): string {
  return Buffer.from(JSON.stringify({ updatedAt, id }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string): AttentionCursor {
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (
        typeof obj.updatedAt === "number" &&
        Number.isSafeInteger(obj.updatedAt) &&
        typeof obj.id === "string" &&
        obj.id.length > 0
      ) {
        return { updatedAt: obj.updatedAt, id: obj.id };
      }
    }
  } catch {
    // Fall through to structured error.
  }
  throw new GatewayError("BAD_REQUEST", "Invalid pagination cursor");
}

function normalizeLimit(limit?: number): number {
  if (limit === undefined) {
    return DEFAULT_PAGE_LIMIT;
  }
  if (typeof limit !== "number" || !Number.isFinite(limit) || limit < 1) {
    throw new GatewayError("BAD_REQUEST", "Pagination limit must be a positive integer");
  }
  return Math.min(Math.trunc(limit), MAX_PAGE_LIMIT);
}

function parseDetail(raw: string): JsonObject {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as JsonObject;
    }
  } catch {
    // Fallback for corrupt rows.
  }
  return {};
}

function mapAttentionRow(row: AttentionRow): AttentionItem {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    category: row.category,
    severity: row.severity,
    title: row.title,
    detail: parseDetail(row.detail),
    status: row.status,
    revision: row.revision,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function assertPositiveRevision(expectedRevision: number): void {
  if (
    typeof expectedRevision !== "number" ||
    !Number.isInteger(expectedRevision) ||
    expectedRevision < 1
  ) {
    throw new GatewayError("BAD_REQUEST", "expectedRevision must be a positive integer");
  }
}

/**
 * Creates a tenant-scoped AttentionInbox backed by SQLite `attention_items`.
 */
export function createAttentionInbox(deps: Deps): AttentionInbox {
  const { db, clock, id: generateId } = deps;

  const transition = (
    tenantId: TenantId,
    id: string,
    expectedRevision: number,
    targetStatus: "acknowledged" | "resolved"
  ): AttentionItem => {
    assertPositiveRevision(expectedRevision);

    return db.transaction(() => {
      const now = Math.trunc(clock.now());
      const res = db.run(
        `UPDATE attention_items
         SET status = ?, revision = revision + 1, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND revision = ? AND status != 'resolved'`,
        [targetStatus, now, tenantId, id, expectedRevision]
      );

      if (res.changes === 0) {
        const existing = db.get<AttentionRow>(
          `SELECT tenant_id, id, category, severity, title, detail, status, revision, created_at, updated_at
           FROM attention_items
           WHERE tenant_id = ? AND id = ?`,
          [tenantId, id]
        );
        if (!existing) {
          throw new GatewayError("NOT_FOUND", "Attention item not found");
        }
        if (existing.revision !== expectedRevision) {
          throw new GatewayError("CONFLICT", "Attention item revision mismatch", {
            details: {
              expectedRevision,
              currentRevision: existing.revision,
              currentStatus: existing.status,
            },
          });
        }
        throw new GatewayError(
          "CONFLICT",
          `Cannot transition attention item from '${existing.status}' to '${targetStatus}'`,
          {
            details: {
              currentRevision: existing.revision,
              currentStatus: existing.status,
            },
          }
        );
      }

      const updated = db.get<AttentionRow>(
        `SELECT tenant_id, id, category, severity, title, detail, status, revision, created_at, updated_at
         FROM attention_items
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, id]
      );
      if (!updated) {
        throw new GatewayError("INTERNAL_ERROR", "Failed to load updated attention item");
      }
      return mapAttentionRow(updated);
    });
  };

  return {
    raise(input: RaiseAttentionInput): AttentionItem {
      if (!input.tenantId || !input.category || !input.title) {
        throw new GatewayError("BAD_REQUEST", "Attention item requires tenantId, category, and title");
      }
      if (!VALID_SEVERITIES.has(input.severity)) {
        throw new GatewayError("BAD_REQUEST", "Invalid attention severity");
      }

      const itemId = generateId();
      const now = Math.trunc(clock.now());
      const redactedDetail = redactSecrets(input.detail ?? {});
      const title = redactSecrets(input.title);
      const category = redactSecrets(input.category);

      db.run(
        `INSERT INTO attention_items (tenant_id, id, category, severity, title, detail, status, revision, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'open', 1, ?, ?)`,
        [
          input.tenantId,
          itemId,
          category,
          input.severity,
          title,
          JSON.stringify(redactedDetail),
          now,
          now,
        ]
      );

      return {
        tenantId: input.tenantId,
        id: itemId,
        category,
        severity: input.severity,
        title,
        detail: redactedDetail,
        status: "open",
        revision: 1,
        createdAt: now,
        updatedAt: now,
      };
    },

    get(tenantId: TenantId, id: string): AttentionItem | undefined {
      const row = db.get<AttentionRow>(
        `SELECT tenant_id, id, category, severity, title, detail, status, revision, created_at, updated_at
         FROM attention_items
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, id]
      );
      return row ? mapAttentionRow(row) : undefined;
    },

    list(query: AttentionListQuery): AttentionPage {
      const effectiveLimit = normalizeLimit(query.limit);
      const conditions: string[] = ["tenant_id = ?"];
      const params: SqlBinding[] = [query.tenantId];

      if (query.status !== undefined) {
        if (!VALID_STATUSES.has(query.status)) {
          throw new GatewayError("BAD_REQUEST", "Invalid attention status filter");
        }
        conditions.push("status = ?");
        params.push(query.status);
      }
      if (query.severity !== undefined) {
        if (!VALID_SEVERITIES.has(query.severity)) {
          throw new GatewayError("BAD_REQUEST", "Invalid attention severity filter");
        }
        conditions.push("severity = ?");
        params.push(query.severity);
      }
      if (query.category !== undefined && query.category.length > 0) {
        conditions.push("category = ?");
        params.push(query.category);
      }
      if (query.cursor !== undefined && query.cursor.length > 0) {
        const decoded = decodeCursor(query.cursor);
        conditions.push("(updated_at < ? OR (updated_at = ? AND id < ?))");
        params.push(decoded.updatedAt, decoded.updatedAt, decoded.id);
      }

      params.push(effectiveLimit + 1);

      const rows = db.all<AttentionRow>(
        `SELECT tenant_id, id, category, severity, title, detail, status, revision, created_at, updated_at
         FROM attention_items
         WHERE ${conditions.join(" AND ")}
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`,
        params
      );

      const hasMore = rows.length > effectiveLimit;
      const sliced = hasMore ? rows.slice(0, effectiveLimit) : rows;
      const items = sliced.map(mapAttentionRow);
      const lastItem = items[items.length - 1];

      return {
        items,
        ...(hasMore && lastItem
          ? { nextCursor: encodeCursor(lastItem.updatedAt, lastItem.id) }
          : {}),
      };
    },

    acknowledge(tenantId: TenantId, id: string, expectedRevision: number): AttentionItem {
      return transition(tenantId, id, expectedRevision, "acknowledged");
    },

    resolve(tenantId: TenantId, id: string, expectedRevision: number): AttentionItem {
      return transition(tenantId, id, expectedRevision, "resolved");
    },

    counts(tenantId: TenantId): AttentionCounts {
      const rows = db.all<{ status: AttentionStatus; severity: AttentionSeverity; cnt: number }>(
        `SELECT status, severity, COUNT(*) AS cnt
         FROM attention_items
         WHERE tenant_id = ?
         GROUP BY status, severity`,
        [tenantId]
      );

      let open = 0;
      let acknowledged = 0;
      let resolved = 0;
      let criticalOpen = 0;

      for (const row of rows) {
        const count = Number(row.cnt);
        if (row.status === "open") {
          open += count;
          if (row.severity === "critical") {
            criticalOpen += count;
          }
        } else if (row.status === "acknowledged") {
          acknowledged += count;
        } else if (row.status === "resolved") {
          resolved += count;
        }
      }

      return { open, acknowledged, resolved, criticalOpen };
    },
  };
}
