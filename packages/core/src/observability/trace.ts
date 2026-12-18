/**
 * Distributed Trace Waterfall store backed by SQLite `trace_spans` (7-day retention).
 * Redacts all span attributes prior to persistence and builds deterministic parent/child
 * waterfall ordering.
 *
 * Canonical specs: FR-mcp-gateway-008, TECH-SPEC.md §5.
 */

import {
  GatewayError,
  type Deps,
  type JsonObject,
  type TenantId,
  type TraceSpan,
} from "../contracts.js";
import { redactSecrets } from "./audit.js";

export const DEFAULT_TRACE_RETENTION_DAYS = 7;

const MS_PER_DAY = 86_400_000;

export interface StartSpanInput {
  tenantId: TenantId;
  traceId: string;
  parentId?: string | null;
  name: string;
  startAt?: number;
  status?: string;
  attributes?: Record<string, unknown>;
}

export interface EndSpanOptions {
  status?: string;
  endAt?: number;
  attributes?: Record<string, unknown>;
}

export interface WaterfallSpan extends TraceSpan {
  depth: number;
  offsetMs: number;
  durationMs: number | null;
  childrenIds: string[];
}

export interface TraceWaterfall {
  tenantId: TenantId;
  traceId: string;
  startedAt: number | null;
  endedAt: number | null;
  totalDurationMs: number | null;
  spans: WaterfallSpan[];
}

export interface Tracer {
  startSpan(input: StartSpanInput): TraceSpan;
  endSpan(tenantId: TenantId, spanId: string, opts?: EndSpanOptions): TraceSpan;
  getSpan(tenantId: TenantId, spanId: string): TraceSpan | undefined;
  getTraceWaterfall(tenantId: TenantId, traceId: string): TraceWaterfall;
  purgeOlderThan(retentionDays?: number, tenantId?: TenantId): number;
}

interface TraceSpanRow {
  tenant_id: string;
  id: string;
  trace_id: string;
  parent_id: string | null;
  name: string;
  start_at: number;
  end_at: number | null;
  status: string;
  attributes: string;
}

function parseAttributes(raw: string): JsonObject {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as JsonObject;
    }
  } catch {
    // Fallback for malformed rows.
  }
  return {};
}

function mapSpanRow(row: TraceSpanRow): TraceSpan {
  return {
    tenantId: row.tenant_id,
    id: row.id,
    traceId: row.trace_id,
    parentId: row.parent_id ?? null,
    name: row.name,
    startAt: row.start_at,
    endAt: row.end_at ?? null,
    status: row.status,
    attributes: parseAttributes(row.attributes),
  };
}

function compareSpans(a: TraceSpan, b: TraceSpan): number {
  if (a.startAt !== b.startAt) {
    return a.startAt - b.startAt;
  }
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Creates a tenant-scoped Tracer storing redacted spans in SQLite `trace_spans`.
 */
export function createTracer(deps: Deps): Tracer {
  const { db, clock, id: generateId } = deps;

  return {
    startSpan(input: StartSpanInput): TraceSpan {
      if (!input.tenantId || !input.traceId || !input.name) {
        throw new GatewayError("BAD_REQUEST", "Span requires tenantId, traceId, and name");
      }

      const spanId = generateId();
      const startAt = input.startAt !== undefined ? Math.trunc(input.startAt) : Math.trunc(clock.now());
      const status = input.status ? redactSecrets(input.status) : "in_progress";
      const name = redactSecrets(input.name);
      const parentId = input.parentId ?? null;
      const redactedAttributes = redactSecrets(input.attributes ?? {});

      db.run(
        `INSERT INTO trace_spans (tenant_id, id, trace_id, parent_id, name, start_at, end_at, status, attributes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          input.tenantId,
          spanId,
          input.traceId,
          parentId,
          name,
          startAt,
          null,
          status,
          JSON.stringify(redactedAttributes),
        ]
      );

      return {
        tenantId: input.tenantId,
        id: spanId,
        traceId: input.traceId,
        parentId,
        name,
        startAt,
        endAt: null,
        status,
        attributes: redactedAttributes,
      };
    },

    endSpan(tenantId: TenantId, spanId: string, opts?: EndSpanOptions): TraceSpan {
      const existingRow = db.get<TraceSpanRow>(
        `SELECT tenant_id, id, trace_id, parent_id, name, start_at, end_at, status, attributes
         FROM trace_spans
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, spanId]
      );
      if (!existingRow) {
        throw new GatewayError("NOT_FOUND", "Trace span not found");
      }

      const existing = mapSpanRow(existingRow);
      const endAt = opts?.endAt !== undefined ? Math.trunc(opts.endAt) : Math.trunc(clock.now());
      const status = opts?.status ? redactSecrets(opts.status) : "ok";

      const mergedAttributes: JsonObject = opts?.attributes
        ? redactSecrets({
            ...existing.attributes,
            ...opts.attributes,
          })
        : existing.attributes;

      db.run(
        `UPDATE trace_spans
         SET end_at = ?, status = ?, attributes = ?
         WHERE tenant_id = ? AND id = ?`,
        [endAt, status, JSON.stringify(mergedAttributes), tenantId, spanId]
      );

      return {
        ...existing,
        endAt,
        status,
        attributes: mergedAttributes,
      };
    },

    getSpan(tenantId: TenantId, spanId: string): TraceSpan | undefined {
      const row = db.get<TraceSpanRow>(
        `SELECT tenant_id, id, trace_id, parent_id, name, start_at, end_at, status, attributes
         FROM trace_spans
         WHERE tenant_id = ? AND id = ?`,
        [tenantId, spanId]
      );
      return row ? mapSpanRow(row) : undefined;
    },

    getTraceWaterfall(tenantId: TenantId, traceId: string): TraceWaterfall {
      const rows = db.all<TraceSpanRow>(
        `SELECT tenant_id, id, trace_id, parent_id, name, start_at, end_at, status, attributes
         FROM trace_spans
         WHERE tenant_id = ? AND trace_id = ?
         ORDER BY start_at ASC, id ASC`,
        [tenantId, traceId]
      );

      if (rows.length === 0) {
        return {
          tenantId,
          traceId,
          startedAt: null,
          endedAt: null,
          totalDurationMs: null,
          spans: [],
        };
      }

      const rawSpans = rows.map(mapSpanRow).sort(compareSpans);
      const spanMap = new Map<string, TraceSpan>();
      for (const span of rawSpans) {
        spanMap.set(span.id, span);
      }

      const childrenMap = new Map<string, TraceSpan[]>();
      const roots: TraceSpan[] = [];
      for (const span of rawSpans) {
        if (span.parentId && span.parentId !== span.id && spanMap.has(span.parentId)) {
          const list = childrenMap.get(span.parentId);
          if (list) {
            list.push(span);
          } else {
            childrenMap.set(span.parentId, [span]);
          }
        } else {
          roots.push(span);
        }
      }

      roots.sort(compareSpans);
      for (const list of childrenMap.values()) {
        list.sort(compareSpans);
      }

      let traceStartAt = rawSpans[0].startAt;
      let maxEndAt: number | null = null;
      for (const span of rawSpans) {
        if (span.startAt < traceStartAt) {
          traceStartAt = span.startAt;
        }
        if (span.endAt !== null) {
          if (maxEndAt === null || span.endAt > maxEndAt) {
            maxEndAt = span.endAt;
          }
        }
      }

      const ordered: WaterfallSpan[] = [];
      const visited = new Set<string>();

      const visit = (span: TraceSpan, depth: number): void => {
        if (visited.has(span.id)) {
          return;
        }
        visited.add(span.id);
        const children = childrenMap.get(span.id) ?? [];
        ordered.push({
          ...span,
          depth,
          offsetMs: Math.max(0, span.startAt - traceStartAt),
          durationMs: span.endAt !== null ? Math.max(0, span.endAt - span.startAt) : null,
          childrenIds: children.map((c) => c.id),
        });
        for (const child of children) {
          visit(child, depth + 1);
        }
      };

      for (const root of roots) {
        visit(root, 0);
      }

      // Defensive sweep for cyclic parent graphs so no span is silently dropped.
      for (const span of rawSpans) {
        if (!visited.has(span.id)) {
          visit(span, 0);
        }
      }

      return {
        tenantId,
        traceId,
        startedAt: traceStartAt,
        endedAt: maxEndAt,
        totalDurationMs: maxEndAt !== null ? Math.max(0, maxEndAt - traceStartAt) : null,
        spans: ordered,
      };
    },

    purgeOlderThan(
      retentionDays: number = DEFAULT_TRACE_RETENTION_DAYS,
      tenantId?: TenantId
    ): number {
      if (typeof retentionDays !== "number" || !Number.isFinite(retentionDays) || retentionDays < 0) {
        throw new GatewayError("BAD_REQUEST", "retentionDays must be a non-negative number");
      }
      const cutoff = Math.trunc(clock.now() - retentionDays * MS_PER_DAY);
      if (tenantId !== undefined) {
        const res = db.run(
          `DELETE FROM trace_spans WHERE tenant_id = ? AND start_at < ?`,
          [tenantId, cutoff]
        );
        return res.changes;
      }
      const res = db.run(`DELETE FROM trace_spans WHERE start_at < ?`, [cutoff]);
      return res.changes;
    },
  };
}
