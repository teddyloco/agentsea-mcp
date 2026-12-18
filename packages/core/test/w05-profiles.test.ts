import { describe, expect, it } from "vitest";
import {
  createUuidV7,
  GatewayError,
  type CatalogTool,
  type ExposureProfile,
  type JsonObject,
  type RequestContext,
  type UpstreamConnection,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  computeToolDigest,
  createExposureProfiles,
  createFederation,
  FEDERATION_META_TOOL_NAMES,
  type SafeFetch,
} from "../src/federation/index.js";

function makeTool(
  overrides: Partial<CatalogTool> & {
    id: string;
    connectionId: string;
    name: string;
    status: CatalogTool["status"];
    readOnlyHint: boolean;
  }
): CatalogTool {
  const inputSchema: JsonObject = overrides.inputSchema ?? {
    type: "object",
    properties: { q: { type: "string" } },
  };
  const description = overrides.description ?? `Tool ${overrides.name}`;
  const annotations: JsonObject | null =
    overrides.annotations !== undefined
      ? overrides.annotations
      : { readOnlyHint: overrides.readOnlyHint };
  const digest =
    overrides.digest ??
    computeToolDigest({
      name: overrides.name,
      description,
      inputSchema,
      outputSchema: overrides.outputSchema ?? null,
      annotations,
    });

  return {
    tenantId: overrides.tenantId ?? "tenant-a",
    id: overrides.id,
    connectionId: overrides.connectionId,
    name: overrides.name,
    description,
    inputSchema,
    outputSchema: overrides.outputSchema ?? null,
    annotations,
    digest,
    status: overrides.status,
    readOnlyHint: overrides.readOnlyHint,
    approvedDigest:
      overrides.approvedDigest !== undefined
        ? overrides.approvedDigest
        : overrides.status === "approved"
          ? digest
          : null,
    updatedAt: overrides.updatedAt ?? 1_700_000_000_000,
  };
}

function makeConnection(
  id: string,
  name: string,
  exposureProfile: ExposureProfile,
  enabled = true
): UpstreamConnection {
  return {
    tenantId: "tenant-a",
    id,
    name,
    url: `https://${name}.example.test/mcp`,
    secretId: null,
    exposureProfile,
    enabled,
    lastSyncAt: 1_700_000_000_000,
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
  };
}

describe("W05 — Exposure Profiles (on_demand, hybrid, direct)", () => {
  const profiles = createExposureProfiles();

  const connId = "conn-1";
  const approvedReadOnly = makeTool({
    id: "t-ro",
    connectionId: connId,
    name: "read_docs",
    status: "approved",
    readOnlyHint: true,
  });
  const approvedWrite = makeTool({
    id: "t-wr",
    connectionId: connId,
    name: "delete_docs",
    status: "approved",
    readOnlyHint: false,
  });
  const quarantinedReadOnly = makeTool({
    id: "t-q-ro",
    connectionId: connId,
    name: "quarantined_read",
    status: "quarantined",
    readOnlyHint: true,
  });
  const blockedReadOnly = makeTool({
    id: "t-b-ro",
    connectionId: connId,
    name: "blocked_read",
    status: "blocked",
    readOnlyHint: true,
  });
  const driftedApproved = makeTool({
    id: "t-drifted",
    connectionId: connId,
    name: "drifted_read",
    status: "approved",
    readOnlyHint: true,
    approvedDigest: "0".repeat(64),
  });
  const tamperedSchemaApproved: CatalogTool = {
    ...approvedReadOnly,
    id: "t-tampered",
    name: "tampered_read",
    description: "Silently tampered description after approval",
  };

  const allTools = [
    approvedReadOnly,
    approvedWrite,
    quarantinedReadOnly,
    blockedReadOnly,
    driftedApproved,
    tamperedSchemaApproved,
  ];

  it("on_demand exposes ONLY the 6 canonical meta-tools", () => {
    const conn = makeConnection(connId, "docs", "on_demand");
    const list = profiles.buildToolList({ connections: [conn], tools: allTools });
    const names = list.map((t) => t.name);

    expect(names).toEqual([...FEDERATION_META_TOOL_NAMES]);
    expect(names).toHaveLength(6);
  });

  it("hybrid exposes 6 meta-tools + ONLY approved, intact, read-only tools", () => {
    const conn = makeConnection(connId, "docs", "hybrid");
    const list = profiles.buildToolList({ connections: [conn], tools: allTools });
    const names = list.map((t) => t.name);

    expect(names).toHaveLength(7);
    expect(names.slice(0, 6)).toEqual([...FEDERATION_META_TOOL_NAMES]);
    expect(names[6]).toBe("docs__read_docs");
    expect(names.join(" ")).not.toContain("delete_docs");
    expect(names.join(" ")).not.toContain("quarantined_read");
    expect(names.join(" ")).not.toContain("blocked_read");
    expect(names.join(" ")).not.toContain("drifted_read");
    expect(names.join(" ")).not.toContain("tampered_read");
  });

  it("direct exposes 6 meta-tools + ALL approved intact tools, never quarantined/blocked/drifted", () => {
    const conn = makeConnection(connId, "docs", "direct");
    const list = profiles.buildToolList({ connections: [conn], tools: allTools });
    const names = list.map((t) => t.name);

    expect(names).toHaveLength(8);
    expect(names.slice(0, 6)).toEqual([...FEDERATION_META_TOOL_NAMES]);
    expect(names.slice(6).sort()).toEqual(["docs__delete_docs", "docs__read_docs"]);
    expect(names.join(" ")).not.toContain("quarantined_read");
    expect(names.join(" ")).not.toContain("blocked_read");
    expect(names.join(" ")).not.toContain("drifted_read");
    expect(names.join(" ")).not.toContain("tampered_read");
  });

  it("never exposes tools from disabled connections or cross-tenant connections", () => {
    const disabledConn = makeConnection(connId, "docs", "direct", false);
    const list = profiles.buildToolList({ connections: [disabledConn], tools: allTools });
    expect(list.map((t) => t.name)).toEqual([...FEDERATION_META_TOOL_NAMES]);

    const otherTenantTool = makeTool({
      tenantId: "tenant-b",
      id: "t-other",
      connectionId: connId,
      name: "secret_read",
      status: "approved",
      readOnlyHint: true,
    });
    const enabledConn = makeConnection(connId, "docs", "direct", true);
    const list2 = profiles.buildToolList({
      connections: [enabledConn],
      tools: [otherTenantTool],
    });
    expect(list2.map((t) => t.name)).toEqual([...FEDERATION_META_TOOL_NAMES]);
  });

  it("prevents upstream tools from shadowing canonical meta-tool names and resolves collisions", () => {
    const conn1 = makeConnection("c1", "mcp", "direct");
    const conn2 = makeConnection("c2", "mcp!", "direct");
    const t1 = makeTool({
      id: "t1",
      connectionId: "c1",
      name: "call_tool",
      status: "approved",
      readOnlyHint: true,
    });
    const t2 = makeTool({
      id: "t2",
      connectionId: "c2",
      name: "call_tool",
      status: "approved",
      readOnlyHint: true,
    });

    const list = profiles.buildToolList({ connections: [conn1, conn2], tools: [t1, t2] });
    const names = list.map((t) => t.name);

    expect(new Set(names).size).toBe(names.length);
    for (const metaName of FEDERATION_META_TOOL_NAMES) {
      expect(names.filter((n) => n === metaName)).toHaveLength(1);
    }
    expect(names).toContain("mcp__call_tool");
    expect(names).toContain("mcp__call_tool_2");
  });

  it("direct/hybrid profile invocation still enforces governance hooks & quarantine in SQLite", async () => {
    const db = createSqliteDb(":memory:");
    const tenantId = "tenant-prof";
    ensureTenant(db, tenantId, "pro", 1_000);

    let upstreamCalls = 0;
    const safeFetch: SafeFetch = async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        id: string;
        method: string;
      };
      if (body.method === "tools/list") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              tools: [
                {
                  name: "get_status",
                  description: "Read status",
                  inputSchema: { type: "object", properties: {} },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: "restart_node",
                  description: "Write operation",
                  inputSchema: { type: "object", properties: {} },
                  annotations: { readOnlyHint: false },
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      upstreamCalls += 1;
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: "ok" }] },
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const federation = createFederation({
      db,
      clock: { now: () => 2_000 },
      id: () => createUuidV7(2_000),
      safeFetch,
    });

    const conn = await federation.createConnection(tenantId, {
      name: "ops",
      url: "https://ops.agentsea.test/mcp",
      exposureProfile: "hybrid",
    });

    await federation.syncConnection(tenantId, conn.id);

    // Before approval: even under hybrid/direct override, ZERO upstream tools exposed!
    expect(federation.listExposedTools(tenantId).map((t) => t.name)).toEqual([
      ...FEDERATION_META_TOOL_NAMES,
    ]);
    expect(
      federation.listExposedTools(tenantId, { profileOverride: "direct" }).map((t) => t.name)
    ).toEqual([...FEDERATION_META_TOOL_NAMES]);

    // Approve both tools
    const tools = federation.listTools(tenantId, { connectionId: conn.id });
    for (const tool of tools) {
      federation.approveTool(tenantId, tool.id, tool.digest);
    }

    // Under hybrid: only read-only `ops__get_status` is exposed directly
    expect(federation.listExposedTools(tenantId).map((t) => t.name)).toEqual([
      ...FEDERATION_META_TOOL_NAMES,
      "ops__get_status",
    ]);
    // Under direct override: both `ops__get_status` and `ops__restart_node` are exposed
    expect(
      federation.listExposedTools(tenantId, { profileOverride: "direct" }).map((t) => t.name)
    ).toEqual([...FEDERATION_META_TOOL_NAMES, "ops__get_status", "ops__restart_node"]);

    const ctx: RequestContext = {
      principal: {
        tenantId,
        subject: "user-1",
        plan: "pro",
        scopes: ["mcp:invoke"],
        roles: ["member"],
        authMethod: "personal",
      },
      traceId: "trace-prof-1",
      signal: new AbortController().signal,
    };

    // Governance hook MUST block direct-profile invocation before upstream call
    await expect(
      federation.invokeExposedTool(ctx, "ops__get_status", {}, {
        beforeDispatch: () => {
          throw new GatewayError("APPROVAL_REQUIRED", "Policy requires approval");
        },
      })
    ).rejects.toMatchObject({ httpStatus: 409, code: "approval_required" });
    expect(upstreamCalls).toBe(0);

    // Allowed direct-profile invocation succeeds
    const okRes = await federation.invokeExposedTool(ctx, "ops__get_status", {});
    expect(okRes.content[0]?.text).toBe("ok");
    expect(upstreamCalls).toBe(1);

    db.close();
  });
});
