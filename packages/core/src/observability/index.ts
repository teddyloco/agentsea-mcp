/**
 * Hybrid Observability (`diagnostics/v1`) barrel export.
 * Exports audit log, secret redaction, trace waterfall, usage analytics,
 * attention inbox, health snapshot helper, and formula-safe CSV exporter.
 */

export {
  DEFAULT_AUDIT_RETENTION_DAYS,
  DEFAULT_PAGE_LIMIT,
  MAX_PAGE_LIMIT,
  REDACTED_VALUE,
  SENSITIVE_KEY_REGEX,
  createAuditLog,
  redactSecrets,
  type AuditAppendInput,
  type AuditCountFilter,
  type AuditLog,
  type AuditPage,
  type AuditQuery,
} from "./audit.js";

export {
  DEFAULT_TRACE_RETENTION_DAYS,
  createTracer,
  type EndSpanOptions,
  type StartSpanInput,
  type TraceWaterfall,
  type Tracer,
  type WaterfallSpan,
} from "./trace.js";

export {
  DEFAULT_USAGE_DAYS,
  MAX_USAGE_DAYS,
  createUsageMeter,
  formatUtcDay,
  type RecordCallOptions,
  type UsageMeter,
  type UsageSummary,
} from "./usage.js";

export {
  createAttentionInbox,
  type AttentionCounts,
  type AttentionInbox,
  type AttentionListQuery,
  type AttentionPage,
  type RaiseAttentionInput,
} from "./attention.js";

export {
  createCsvExporter,
  formatCsvCell,
  neutralizeCsvCell,
  type CsvColumn,
  type CsvExporter,
} from "./csv.js";

import type { Clock, Db, TenantId } from "../contracts.js";
import type { AttentionCounts, AttentionInbox } from "./attention.js";
import type { AuditLog } from "./audit.js";
import type { UsageMeter } from "./usage.js";

export interface HealthSnapshot {
  status: "ok" | "degraded";
  checkedAt: number;
  database: {
    ok: boolean;
    latencyMs: number;
  };
  attention: AttentionCounts;
  audit: {
    totalEvents: number;
  };
  usage: {
    todayCalls: number | null;
    todayErrors: number | null;
    todayAvgLatencyMs: number | null;
  };
}

export function buildHealthSnapshot(input: {
  tenantId: TenantId;
  clock: Clock;
  db?: Db;
  audit: AuditLog;
  usage: UsageMeter;
  attention: AttentionInbox;
}): HealthSnapshot {
  const checkedAt = Math.trunc(input.clock.now());
  let dbOk = true;
  let dbLatencyMs = 0;

  if (input.db) {
    const start = performance.now();
    try {
      input.db.get<{ ok: number }>("SELECT 1 AS ok");
      dbLatencyMs = Math.round((performance.now() - start) * 100) / 100;
    } catch {
      dbOk = false;
      dbLatencyMs = Math.round((performance.now() - start) * 100) / 100;
    }
  }

  const attentionCounts = input.attention.counts(input.tenantId);
  const totalEvents = input.audit.count(input.tenantId);
  const todaySeries = input.usage.getUsageSeries(input.tenantId, 1);
  const todayBucket = todaySeries[0];

  const status: "ok" | "degraded" =
    !dbOk || attentionCounts.criticalOpen > 0 ? "degraded" : "ok";

  return {
    status,
    checkedAt,
    database: {
      ok: dbOk,
      latencyMs: dbLatencyMs,
    },
    attention: attentionCounts,
    audit: {
      totalEvents,
    },
    usage: {
      todayCalls: todayBucket?.calls ?? null,
      todayErrors: todayBucket?.errors ?? null,
      todayAvgLatencyMs: todayBucket?.avgLatencyMs ?? null,
    },
  };
}
