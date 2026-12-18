import { describe, expect, it } from "vitest";
import type { AuditEvent } from "../src/contracts.js";
import {
  REDACTED_VALUE,
  createCsvExporter,
  formatCsvCell,
  neutralizeCsvCell,
} from "../src/observability/index.js";

describe("W09 Observability — Formula-Safe RFC 4180 CSV Exporter", () => {
  it("neutralizes spreadsheet formula triggers (=, +, -, @, \\t, \\r) with leading single quote", () => {
    expect(neutralizeCsvCell("=CMD()")).toBe("'=CMD()");
    expect(neutralizeCsvCell("+1+1")).toBe("'+1+1");
    expect(neutralizeCsvCell("-2")).toBe("'-2");
    expect(neutralizeCsvCell(-2)).toBe("'-2");
    expect(neutralizeCsvCell("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(neutralizeCsvCell("\t=1+1")).toBe("'\t=1+1");
    expect(neutralizeCsvCell("\r=1+1")).toBe("'\r=1+1");

    // Normal values stay unmodified
    expect(neutralizeCsvCell("safe-value")).toBe("safe-value");
    expect(neutralizeCsvCell(42)).toBe("42");
    expect(neutralizeCsvCell(null)).toBe("");
    expect(neutralizeCsvCell(undefined)).toBe("");
  });

  it("applies formula neutralization BEFORE RFC 4180 quoting and double-quote escaping", () => {
    expect(formatCsvCell('=CMD("calc",1)')).toBe('"\'=CMD(""calc"",1)"');
    expect(formatCsvCell("hello, world")).toBe('"hello, world"');
    expect(formatCsvCell('say "hi"')).toBe('"say ""hi"""');
    expect(formatCsvCell("line1\nline2")).toBe('"line1\nline2"');
    expect(formatCsvCell("\r=EVIL()")).toBe('"\'\r=EVIL()"');
  });

  it("exports generic rows and AuditEvents using CRLF with defense-in-depth secret redaction", () => {
    const exporter = createCsvExporter();

    const csv = exporter.exportRows(
      [
        { name: "=CMD()", formula: "+1+1", num: -2, at: "@SUM(1,2)", normal: 'ok, "yes"' },
      ],
      [
        { key: "name", header: "name" },
        { key: "formula", header: "formula" },
        { key: "num", header: "num" },
        { key: "at", header: "at" },
        { key: "normal", header: "normal" },
      ]
    );

    const lines = csv.split("\r\n");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe("name,formula,num,at,normal");
    expect(lines[1]).toBe(`'=CMD(),'+1+1,'-2,"'@SUM(1,2)","ok, ""yes"""`);

    const events: AuditEvent[] = [
      {
        tenantId: "tenant-a",
        id: "aud-1",
        subject: "=HYPERLINK()",
        action: "+tool.call",
        resource: "-2",
        outcome: "@SUM(A1:A10)",
        traceId: "tr-1",
        at: Date.UTC(2026, 11, 18, 0, 0, 0),
        detail: { secret: "should-redact", msg: "Bearer tok-xyz" },
      },
    ];

    const auditCsv = exporter.exportAuditEvents(events);
    expect(auditCsv).toContain("'=HYPERLINK()");
    expect(auditCsv).toContain("'+tool.call");
    expect(auditCsv).toContain("'-2");
    expect(auditCsv).toContain("'@SUM(A1:A10)");
    expect(auditCsv).not.toContain("should-redact");
    expect(auditCsv).not.toContain("tok-xyz");
    expect(auditCsv).toContain(REDACTED_VALUE);
  });
});
