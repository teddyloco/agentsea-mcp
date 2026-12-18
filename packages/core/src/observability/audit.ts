/**
 * Append-only Audit Explorer with deep secret redaction, tenant-scoped cursor pagination,
 * filtering, and retention purge (default 90 days).
 *
 * Canonical specs: FR-mcp-gateway-008, TECH-SPEC.md §5 & §7.9.
 */

import {
  GatewayError,
  type AuditEvent,
  type Deps,
  type Json,
  type JsonObject,
  type SqlBinding,
  type TenantId,
} from "../contracts.js";

export const REDACTED_VALUE = "[REDACTED]" as const;
export const DEFAULT_AUDIT_RETENTION_DAYS = 90;
export const DEFAULT_PAGE_LIMIT = 50;
export const MAX_PAGE_LIMIT = 200;

export const SENSITIVE_KEY_REGEX =
  /token|secret|password|authorization|cookie|apikey|api_key|keymaterial|private/i;

const BEARER_TOKEN_REGEX = /\bBearer[ \t]+\S+/gi;

const MS_PER_DAY = 86_400_000;

function redactStringValue(input: string): string {
  if (!BEARER_TOKEN_REGEX.test(input)) {
    BEARER_TOKEN_REGEX.lastIndex = 0;
    return input;
  }
  BEARER_TOKEN_REGEX.lastIndex = 0;
  return input.replace(BEARER_TOKEN_REGEX, REDACTED_VALUE);
}

function redactRecursive(value: unknown, seen: WeakSet<object>): Json {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === "string") {
    return redactStringValue(value);
  }
  if (typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (typeof value !== "object") {
    return String(value);
  }

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (value instanceof Uint8Array || ArrayBuffer.isView(value)) {
    return REDACTED_VALUE;
  }
  if (value instanceof Error) {
    return {
      name: redactStringValue(value.name),
      message: redactStringValue(value.message),
    };
  }

  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      const result: Json[] = [];
      for (let i = 0; i < value.length; i += 1) {
        result.push(redactRecursive(value[i], seen));
      }
      return result;
    }

    const out: JsonObject = {};
    const entries = Object.entries(value as Record<string, unknown>);
    for (let i = 0; i < entries.length; i += 1) {
      const [key, val] = entries[i];
      if (val === undefined) {
        continue;
      }
      if (SENSITIVE_KEY_REGEX.test(key)) {
        out[key] = REDACTED_VALUE;
      } else {
        out[key] = redactRecursive(val, seen);
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Recursively masks sensitive object keys and Bearer credential strings with `"[REDACTED]"`.
 * Safe against circular references and null-prototype objects.
 */
export function redactSecrets(value: string): string;
export function redactSecrets(value: readonly unknown[]): Json[];
export function redactSecrets(value: Record<string, unknown>): JsonObject;
export function redactSecrets(value: unknown): Json;
export function redactSecrets(value: unknown): Json {
  return redactRecursive(value, new WeakSet<object>());
}

export interface AuditAppendInput {
  tenantId: TenantId;
  subject: string;
  action: string;
  resource: string;
  outcome: string;
  traceId: string;
  at?: number;
  detail?: Record<string, unknown>;
}

export interface AuditQuery {
  tenantId: TenantId;
  cursor?: string;
  limit?: number;
  action?: string;
  outcome?: string;
  subject?: string;
  resource?: string;
  traceId?: string;
  fromAt?: number;
  toAt?: number;
}

export interface AuditPage {
  items: AuditEvent[];
  nextCursor?: string;
}

export interface AuditCountFilter {
  action?: string;
  outcome?: string;
  fromAt?: number;
  toAt?: number;
}

export interface AuditLog {
  append(input: AuditAppendInput): AuditEvent;
  list(query: AuditQuery): AuditPage;
  getById(tenantId: TenantId, id: string): AuditEvent | undefined;
  count(tenantId: TenantId, filter?: AuditCountFilter): number;
  purgeOlderThan(retentionDays?: number, tenantId?: TenantId): number;
}

interface AuditEventRow {
  tenant_id: string;
  id: string;
  subject: string;
  action: string;
  resource: string;
  outcome: string;
  trace_id: string;
  at: number;
  detail: string;
}

interface CursorPayload {
  at: number;
  id: string;
}

function encodeCursor(at: number, id: string): string {
  return Buffer.from(JSON.stringify({ at, id }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string): CursorPayload {
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed)
    ) {
      const obj = parsed as Record<string, unknown>;
      if (
        typeof obj.at === "number" &&
        Number.isSafeInteger(obj.at) &&
        typeof obj.id === "string" &&
        obj.id.length > 0
      ) {
        return { at: obj.at, id: obj.id };
      }
    }
  } catch {
    // Fall through to structured BAD_REQUEST error.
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

function parseDetailJson(raw: string): JsonObject {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as JsonObject;
    }
  } catch {
    // Fall back to empty object if legacy/corrupt string encountered.
  }
  return {};
}

function mapAuditRow(row: AuditEventRow): AuditEvent {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    subject: row.subject,
    action: row.action,
    resource: row.resource,
    outcome: row.outcome,
    traceId: row.trace_id,
    at: row.at,
    detail: parseDetailJson(row.detail),
  };
}

/**
 * Creates an append-only tenant-scoped AuditLog backed by SQLite `audit_events`.
 */
export function createAuditLog(deps: Deps): AuditLog {
  const { db, clock, id: generateId } = deps;

  return {
    append(input: AuditAppendInput): AuditEvent {
      if (!input.tenantId || !input.subject || !input.action || !input.resource || !input.outcome) {
        throw new GatewayError(
          "BAD_REQUEST",
          "Audit event requires tenantId, subject, action, resource, and outcome"
        );
      }
      const eventId = generateId();
      const at = input.at !== undefined ? Math.trunc(input.at) : Math.trunc(clock.now());
      const redactedDetail = redactSecrets(input.detail ?? {});
      const subject = redactSecrets(input.subject);
      const action = redactSecrets(input.action);
      const resource = redactSecrets(input.resource);
      const outcome = redactSecrets(input.outcome);
      const traceId = redactSecrets(input.traceId);

      db.run(
        `INSERT INTO audit_events (tenant_id, id, subject, action, resource, outcome, trace_id, at, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          input.tenantId,
          eventId,
          subject,
          action,
          resource,
          outcome,
          traceId,
          at,
          JSON.stringify(redactedDetail),
        ]
      );

      return {
        tenantId: input.tenantId,
        id: eventId,
        subject,
        action,
        resource,
        outcome,
        traceId,
        at,
        detail: redactedDetail,
      };
    },

    list(query: AuditQuery): AuditPage {
      const effectiveLimit = normalizeLimit(query.limit);
      const conditions: string[] = ["tenant_id = ?"];
      const params: SqlBinding[] = [query.tenantId];

      if (query.action !== undefined && query.action.length > 0) {
        conditions.push("action = ?");
        params.push(query.action);
      }
      if (query.outcome !== undefined && query.outcome.length > 0) {
        conditions.push("outcome = ?");
        params.push(query.outcome);
      }
      if (query.subject !== undefined && query.subject.length > 0) {
        conditions.push("subject = ?");
        params.push(query.subject);
      }
      if (query.resource !== undefined && query.resource.length > 0) {
        conditions.push("resource = ?");
        params.push(query.resource);
      }
      if (query.traceId !== undefined && query.traceId.length > 0) {
        conditions.push("trace_id = ?");
        params.push(query.traceId);
      }
      if (query.fromAt !== undefined) {
        if (!Number.isFinite(query.fromAt)) {
          throw new GatewayError("BAD_REQUEST", "fromAt must be a finite timestamp");
        }
        conditions.push("at >= ?");
        params.push(Math.trunc(query.fromAt));
      }
      if (query.toAt !== undefined) {
        if (!Number.isFinite(query.toAt)) {
          throw new GatewayError("BAD_REQUEST", "toAt must be a finite timestamp");
        }
        conditions.push("at <= ?");
        params.push(Math.trunc(query.toAt));
      }
      if (query.cursor !== undefined && query.cursor.length > 0) {
        const decoded = decodeCursor(query.cursor);
        conditions.push("(at < ? OR (at = ? AND id < ?))");
        params.push(decoded.at, decoded.at, decoded.id);
      }

      const fetchLimit = effectiveLimit + 1;
      params.push(fetchLimit);

      const rows = db.all<AuditEventRow>(
        `SELECT tenant_id, id, subject, action, resource, outcome, trace_id, at, detail
         FROM audit_events
         WHERE ${conditions.join(" AND ")}
         ORDER BY at DESC, id DESC
         LIMIT ?`,
        params
      );

      const hasMore = rows.length > effectiveLimit;
      const sliced = hasMore ? rows.slice(0, effectiveLimit) : rows;
      const items = sliced.map(mapAuditRow);
      const lastItem = items[items.length - 1];

      return {
        items,
        ...(hasMore && lastItem ? { nextCursor: encodeCursor(lastItem.at, lastItem.id) } : {}),
      };
    },

    getById(tenantId: TenantId, id: string): AuditEvent | undefined {
      const row = db.get<AuditEventRow>(
        `SELECT tenant_id, id, subject, action, resource, outcome, trace_id, at, detail
         FROM audit_events
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, id]
      );
      return row ? mapAuditRow(row) : undefined;
    },

    count(tenantId: TenantId, filter?: AuditCountFilter): number {
      const conditions: string[] = ["tenant_id = ?"];
      const params: SqlBinding[] = [tenantId];

      if (filter?.action) {
        conditions.push("action = ?");
        params.push(filter.action);
      }
      if (filter?.outcome) {
        conditions.push("outcome = ?");
        params.push(filter.outcome);
      }
      if (filter?.fromAt !== undefined) {
        conditions.push("at >= ?");
        params.push(Math.trunc(filter.fromAt));
      }
      if (filter?.toAt !== undefined) {
        conditions.push("at <= ?");
        params.push(Math.trunc(filter.toAt));
      }

      const row = db.get<{ cnt: number }>(
        `SELECT COUNT(*) AS cnt FROM audit_events WHERE ${conditions.join(" AND ")}`,
        params
      );
      return row ? Number(row.cnt) : 0;
    },

    purgeOlderThan(
      retentionDays: number = DEFAULT_AUDIT_RETENTION_DAYS,
      tenantId?: TenantId
    ): number {
      if (typeof retentionDays !== "number" || !Number.isFinite(retentionDays) || retentionDays < 0) {
        throw new GatewayError("BAD_REQUEST", "retentionDays must be a non-negative number");
      }
      const cutoff = Math.trunc(clock.now() - retentionDays * MS_PER_DAY);
      if (tenantId !== undefined) {
        const res = db.run(
          `DELETE FROM audit_events WHERE tenant_id = ? AND at < ?`,
          [tenantId, cutoff]
        );
        return res.changes;
      }
      const res = db.run(`DELETE FROM audit_events WHERE at < ?`, [cutoff]);
      return res.changes;
    },
  };
}
