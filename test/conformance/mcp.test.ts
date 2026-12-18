import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  createSqliteDb,
  createUuidV7,
  DEFAULT_JOB_LEASE_MS,
  DEFAULT_PLAN_LIMITS,
  ensureTenant,
  ERROR_CODES,
  GatewayError,
  KIT_SKILLS_DEFAULT_LEASE_SECONDS,
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
  sha256Hex,
  SUPPORTED_MCP_PROTOCOLS,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpToolCallResult,
} from "@agentsea/mcp-gateway";

const EXPECTED_CORE_TABLES = [
  "tenants",
  "vault_secrets",
  "skills",
  "skill_versions",
  "skill_leases",
  "upstream_connections",
  "catalog_tools",
  "policy_rules",
  "approvals",
  "decision_configs",
  "jobs",
  "webhook_subscriptions",
  "webhook_outbox",
  "artifacts",
  "audit_events",
  "trace_spans",
  "quota_usage",
  "attention_items",
  "idempotency_keys",
] as const;

describe("Conformance: MCP Protocol Contracts & SQLite Baseline", () => {
  it("enforces frozen MCP protocol versions, limits, and plan tier boundaries", () => {
    expect(SUPPORTED_MCP_PROTOCOLS).toEqual(["2026-07-28", "2025-11-25"]);
    expect(MCP_MAX_BODY_BYTES).toBe(4 * 1024 * 1024);
    expect(REST_MAX_BODY_BYTES).toBe(64 * 1024);
    expect(KIT_SKILLS_DEFAULT_LEASE_SECONDS).toBe(900);
    expect(DEFAULT_JOB_LEASE_MS).toBe(120_000);

    expect(DEFAULT_PLAN_LIMITS.free).toMatchObject({
      connections: 10,
      callsPerDay: 1_000,
      auditRetentionDays: 30,
    });
    expect(DEFAULT_PLAN_LIMITS.pro).toMatchObject({
      connections: 50,
      callsPerDay: 10_000,
      auditRetentionDays: 90,
    });
    expect(DEFAULT_PLAN_LIMITS.team).toMatchObject({
      connections: 200,
      callsPerDay: 50_000,
      auditRetentionDays: 180,
    });
  });

  it("maps E-mcp-gateway-001..008 error codes to exact HTTP statuses and GatewayError envelopes", () => {
    const specMatrix: Array<[keyof typeof ERROR_CODES, string, number]> = [
      ["INVALID_TOKEN", "E-mcp-gateway-001", 401],
      ["SEPARATION_OF_DUTIES", "E-mcp-gateway-002", 403],
      ["INSUFFICIENT_SCOPE", "E-mcp-gateway-003", 403],
      ["SSRF_BLOCKED", "E-mcp-gateway-004", 400],
      ["FINGERPRINT_MISMATCH", "E-mcp-gateway-005", 409],
      ["PAYLOAD_TOO_LARGE", "E-mcp-gateway-006", 413],
      ["RATE_LIMITED", "E-mcp-gateway-007", 429],
      ["SCHEMA_UNSUPPORTED", "E-mcp-gateway-008", 400],
    ];

    for (const [key, expectedSpecId, expectedHttp] of specMatrix) {
      const err = new GatewayError(key, `Synthetic check for ${expectedSpecId}`, {
        details: { field: "test" },
      });
      expect(err.httpStatus).toBe(expectedHttp);
      expect(err.specId).toBe(expectedSpecId);

      const env = err.toEnvelope("trace-conformance-1");
      expect(env.error.code).toBe(ERROR_CODES[key].code);
      expect(env.error.specId).toBe(expectedSpecId);
      expect(env.error.traceId).toBe("trace-conformance-1");
      expect(env.error.details).toEqual({ field: "test" });
    }
  });

  it("conforms to JSON-RPC 2.0 request/response envelopes and deterministic canonical hashing", () => {
    const req: JsonRpcRequest = {
      jsonrpc: "2.0",
      id: "req-1",
      method: "tools/call",
      params: { name: "skills_list", arguments: { cursor: null } },
    };
    const toolResult: McpToolCallResult = {
      content: [{ type: "text", text: "Validation failed" }],
      isError: true,
    };
    const okResp: JsonRpcResponse = {
      jsonrpc: "2.0",
      id: req.id ?? null,
      result: {
        content: toolResult.content,
        isError: toolResult.isError ?? false,
      },
    };
    const errResp: JsonRpcResponse = {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };

    expect(okResp.jsonrpc).toBe("2.0");
    expect(okResp.id).toBe("req-1");
    expect(errResp.error?.code).toBe(-32600);

    // RFC 8785 deterministic canonicalJson + SHA-256 hex
    const c1 = canonicalJson({ b: 2, a: { d: 4, c: 3 } });
    const c2 = canonicalJson({ a: { c: 3, d: 4 }, b: 2 });
    expect(c1).toBe(c2);
    expect(sha256Hex(c1)).toBe(sha256Hex(c2));
    expect(sha256Hex(c1)).toMatch(/^[a-f0-9]{64}$/);

    // Monotonic UUIDv7
    const id1 = createUuidV7(1_700_000_000_000);
    const id2 = createUuidV7(1_700_000_000_005);
    expect(id1).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(id2 > id1).toBe(true);
  });

  it("bootstraps real in-memory SQLite schema with foreign keys, atomic transactions, and null-proto safety", () => {
    const db = createSqliteDb(":memory:");
    try {
      const fkRow = db.get<{ foreign_keys: number }>("PRAGMA foreign_keys;");
      expect(fkRow?.foreign_keys).toBe(1);

      const tableRows = db.all<{ name: string }>(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
      );
      const tableNames = new Set(tableRows.map((row) => row.name));
      for (const expectedTable of EXPECTED_CORE_TABLES) {
        expect(tableNames.has(expectedTable)).toBe(true);
      }

      // Idempotent ensureTenant
      ensureTenant(db, "tenant-conformance", "pro", 1_700_000_000_000);
      ensureTenant(db, "tenant-conformance", "pro", 1_700_000_000_100);
      const tenant = db.get<{ id: string; plan: string }>(
        "SELECT id, plan FROM tenants WHERE id = ?",
        ["tenant-conformance"]
      );
      expect(tenant?.id).toBe("tenant-conformance");
      expect(tenant?.plan).toBe("pro");
      expect(Object.prototype.hasOwnProperty.call(tenant, "id")).toBe(true);

      // Atomic rollback on nested transaction failure
      expect(() =>
        db.transaction(() => {
          db.run(
            `INSERT INTO tenants (id, plan, created_at, updated_at) VALUES (?, ?, ?, ?)`,
            ["tenant-rolled-back", "free", 100, 100]
          );
          throw new Error("force rollback");
        })
      ).toThrow("force rollback");

      const rolledBack = db.get<{ id: string }>(
        "SELECT id FROM tenants WHERE id = ?",
        ["tenant-rolled-back"]
      );
      expect(rolledBack).toBeUndefined();
    } finally {
      db.close();
    }
  });
});
