/**
 * RFC 4180 CSV exporter with spreadsheet formula-injection protection.
 * Any cell beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` is prefixed with a
 * single quote `'` before RFC 4180 quoting.
 *
 * Canonical specs: FR-mcp-gateway-008.
 */

import type { AuditEvent } from "../contracts.js";
import { redactSecrets } from "./audit.js";

const FORMULA_TRIGGER_REGEX = /^[=+\-@\t\r]/;
const RFC4180_NEEDS_QUOTING_REGEX = /[",\r\n]/;

export interface CsvColumn<T> {
  key: string;
  header: string;
  value?: (row: T) => unknown;
}

export interface CsvExporter {
  neutralizeCell(value: unknown): string;
  formatCell(value: unknown): string;
  exportRows<T>(rows: readonly T[], columns: readonly CsvColumn<T>[]): string;
  exportAuditEvents(events: readonly AuditEvent[]): string;
}

function stringifyCellValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return JSON.stringify(value);
}

/**
 * Neutralizes spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`)
 * by prepending a single quote `'`.
 */
export function neutralizeCsvCell(value: unknown): string {
  const raw = stringifyCellValue(value);
  if (raw.length > 0 && FORMULA_TRIGGER_REGEX.test(raw)) {
    return `'${raw}`;
  }
  return raw;
}

/**
 * Neutralizes formula triggers and applies RFC 4180 quoting/escaping.
 */
export function formatCsvCell(value: unknown): string {
  const safe = neutralizeCsvCell(value);
  if (RFC4180_NEEDS_QUOTING_REGEX.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

const AUDIT_CSV_COLUMNS: readonly CsvColumn<AuditEvent>[] = [
  { key: "id", header: "id", value: (e) => e.id },
  { key: "at", header: "at", value: (e) => new Date(e.at).toISOString() },
  { key: "tenantId", header: "tenant_id", value: (e) => e.tenantId },
  { key: "subject", header: "subject", value: (e) => e.subject },
  { key: "action", header: "action", value: (e) => e.action },
  { key: "resource", header: "resource", value: (e) => e.resource },
  { key: "outcome", header: "outcome", value: (e) => e.outcome },
  { key: "traceId", header: "trace_id", value: (e) => e.traceId },
  { key: "detail", header: "detail", value: (e) => JSON.stringify(redactSecrets(e.detail)) },
];

/**
 * Creates a pure RFC 4180 formula-safe CSV exporter.
 */
export function createCsvExporter(): CsvExporter {
  const exportRows = <T>(rows: readonly T[], columns: readonly CsvColumn<T>[]): string => {
    const lines: string[] = [];
    lines.push(columns.map((col) => formatCsvCell(col.header)).join(","));

    for (const row of rows) {
      const cells = columns.map((col) => {
        const rawValue = col.value
          ? col.value(row)
          : row !== null && typeof row === "object"
            ? (row as Record<string, unknown>)[col.key]
            : undefined;
        return formatCsvCell(rawValue);
      });
      lines.push(cells.join(","));
    }

    return lines.join("\r\n");
  };

  return {
    neutralizeCell: neutralizeCsvCell,
    formatCell: formatCsvCell,
    exportRows,
    exportAuditEvents(events: readonly AuditEvent[]): string {
      return exportRows(events, AUDIT_CSV_COLUMNS);
    },
  };
}
