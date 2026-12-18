import { describe, expect, it } from "vitest";
import {
  MCP_MAX_BODY_BYTES,
  SCOPES,
  SUPPORTED_MCP_PROTOCOLS,
  type JsonRpcResponse,
  type Principal,
} from "../src/contracts.js";
import {
  JSONRPC_ERROR_CODES,
  createMcpHandler,
  createMcpSessionStore,
  parseJsonRpcRequest,
} from "../src/protocol/index.js";

const PRINCIPAL_A: Principal = {
  tenantId: "tenant-alpha",
  subject: "user-alice",
  plan: "pro",
  scopes: [SCOPES.MCP_INVOKE, SCOPES.SKILLS_READ],
  roles: ["member"],
  authMethod: "oauth",
};

const PRINCIPAL_A_OTHER_SUBJECT: Principal = {
  ...PRINCIPAL_A,
  subject: "user-bob",
};

const PRINCIPAL_B: Principal = {
  tenantId: "tenant-beta",
  subject: "user-charlie",
  plan: "free",
  scopes: [SCOPES.MCP_INVOKE, SCOPES.SKILLS_READ],
  roles: ["member"],
  authMethod: "oauth",
};

function makePrincipalResolver() {
  const tokenMap = new Map<string, Principal>([
    ["Bearer token-a", PRINCIPAL_A],
    ["Bearer token-a2", PRINCIPAL_A_OTHER_SUBJECT],
    ["Bearer token-b", PRINCIPAL_B],
  ]);
  return (req: Request): Principal | null => {
    const auth = req.headers.get("authorization");
    return auth ? (tokenMap.get(auth) ?? null) : null;
  };
}

function mcpPost(
  body: unknown,
  headers: Record<string, string> = {}
): Request {
  return new Request("https://mcp.agentsea.space/mcp", {
    method: "POST",
    headers: {
      Host: "mcp.agentsea.space",
      "Content-Type": "application/json",
      Authorization: "Bearer token-a",
      "MCP-Protocol-Version": SUPPORTED_MCP_PROTOCOLS[0],
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("W03 MCP Streamable HTTP Transport (/mcp)", () => {
  it("parses JSON-RPC 2.0 envelopes and rejects malformed JSON/version/batches", () => {
    const valid = parseJsonRpcRequest(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })
    );
    expect(valid.ok).toBe(true);

    const parseErr = parseJsonRpcRequest("{bad json");
    expect(parseErr.ok).toBe(false);
    if (!parseErr.ok) {
      expect(parseErr.error.code).toBe(JSONRPC_ERROR_CODES.PARSE_ERROR);
    }

    const batchErr = parseJsonRpcRequest(
      JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "ping" }])
    );
    expect(batchErr.ok).toBe(false);
    if (!batchErr.ok) {
      expect(batchErr.error.code).toBe(JSONRPC_ERROR_CODES.INVALID_REQUEST);
    }

    const badParams = parseJsonRpcRequest(
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: ["x"] })
    );
    expect(badParams.ok).toBe(false);
    if (!badParams.ok) {
      expect(badParams.error.code).toBe(JSONRPC_ERROR_CODES.INVALID_PARAMS);
    }
  });

  it("handles initialize, notifications/initialized (202 empty), ping, tools/list, tools/call (ok + isError: true), skills, resources, and prompts", async () => {
    let initializedNotified = false;

    const handler = createMcpHandler({
      resolvePrincipal: makePrincipalResolver(),
      allowedHosts: ["mcp.agentsea.space"],
      allowedOrigins: ["https://mcp.agentsea.space"],
      ports: {
        onInitialized() {
          initializedNotified = true;
        },
        toolsList() {
          return {
            tools: [
              {
                name: "skills_list",
                description: "List available skills",
                inputSchema: { type: "object", properties: {} },
              },
              {
                name: "unstable_tool",
                description: "Returns a tool execution error",
                inputSchema: { type: "object", properties: {} },
              },
            ],
          };
        },
        toolsCall({ name, arguments: args }) {
          if (name === "skills_list") {
            return {
              content: [{ type: "text", text: JSON.stringify({ ok: true, args: args ?? {} }) }],
              structuredContent: { count: 1 },
            };
          }
          if (name === "unstable_tool") {
            return {
              content: [{ type: "text", text: "Upstream validation failed" }],
              isError: true,
            };
          }
          throw new Error(`Tool '${name}' crashed during execution`);
        },
        skillsList() {
          return { skills: [{ slug: "audit-helper", version: 1 }] };
        },
        skillsGet(params) {
          return { skill: { slug: params.slug ?? "unknown", sha256: "abc123" } };
        },
        resourcesList() {
          return { resources: [{ uri: "skill://audit-helper", name: "Audit Helper" }] };
        },
        resourcesRead(params) {
          return { contents: [{ uri: params.uri, text: "# Skill content" }] };
        },
        promptsList() {
          return { prompts: [{ name: "security-review", description: "Review changes" }] };
        },
      },
    });

    // 1. initialize (negotiates 2025-11-25)
    const initRes = await handler(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-11-25",
            clientInfo: { name: "test-client", version: "1.0.0" },
          },
        },
        { "MCP-Protocol-Version": "2025-11-25" }
      )
    );
    expect(initRes.status).toBe(200);
    expect(initRes.headers.get("mcp-protocol-version")).toBe("2025-11-25");
    const sessionId = initRes.headers.get("mcp-session-id");
    expect(sessionId).toBeTruthy();
    const initJson = (await initRes.json()) as JsonRpcResponse;
    expect(initJson.id).toBe(1);
    expect(initJson.result).toMatchObject({
      protocolVersion: "2025-11-25",
      serverInfo: { name: "agentsea-mcp-gateway" },
    });

    // 2. notifications/initialized -> 202 Accepted with empty body
    const notifRes = await handler(
      mcpPost(
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { "Mcp-Session-Id": sessionId!, "MCP-Protocol-Version": "2025-11-25" }
      )
    );
    expect(notifRes.status).toBe(202);
    expect(await notifRes.text()).toBe("");
    expect(initializedNotified).toBe(true);

    // 3. ping
    const pingRes = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: "p-1", method: "ping" },
        { "Mcp-Session-Id": sessionId! }
      )
    );
    expect(pingRes.status).toBe(200);
    expect((await pingRes.json()) as JsonRpcResponse).toEqual({
      jsonrpc: "2.0",
      id: "p-1",
      result: {},
    });

    // 4. tools/list
    const listRes = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { "Mcp-Session-Id": sessionId!, "Mcp-Method": "tools/list" }
      )
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as JsonRpcResponse;
    expect(
      (listJson.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name)
    ).toEqual(["skills_list", "unstable_tool"]);

    // 5. tools/call success with matching Mcp-Method & Mcp-Name headers
    const callOkRes = await handler(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "skills_list", arguments: { limit: 5 } },
        },
        {
          "Mcp-Session-Id": sessionId!,
          "Mcp-Method": "tools/call",
          "Mcp-Name": "skills_list",
        }
      )
    );
    expect(callOkRes.status).toBe(200);
    const callOkJson = (await callOkRes.json()) as JsonRpcResponse;
    expect(callOkJson.result).toMatchObject({
      structuredContent: { count: 1 },
    });

    // 6. tools/call returned isError: true -> HTTP 200 JSON-RPC result
    const callErrRes = await handler(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "unstable_tool" },
        },
        { "Mcp-Session-Id": sessionId! }
      )
    );
    expect(callErrRes.status).toBe(200);
    const callErrJson = (await callErrRes.json()) as JsonRpcResponse;
    expect(callErrJson.error).toBeUndefined();
    expect(callErrJson.result).toMatchObject({
      isError: true,
      content: [{ type: "text", text: "Upstream validation failed" }],
    });

    // 7. tools/call thrown execution error -> HTTP 200 JSON-RPC result with isError: true
    const callCrashRes = await handler(
      mcpPost(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "unknown_crash" },
        },
        { "Mcp-Session-Id": sessionId! }
      )
    );
    expect(callCrashRes.status).toBe(200);
    const callCrashJson = (await callCrashRes.json()) as JsonRpcResponse;
    expect(callCrashJson.result).toMatchObject({
      isError: true,
      content: [{ type: "text", text: "Tool 'unknown_crash' crashed during execution" }],
    });

    // 8. skills/list, skills/get, resources/list, resources/read, prompts/list
    const skillsListRes = await handler(
      mcpPost({ jsonrpc: "2.0", id: 6, method: "skills/list" })
    );
    expect(skillsListRes.status).toBe(200);
    expect((await skillsListRes.json()) as JsonRpcResponse).toMatchObject({
      result: { skills: [{ slug: "audit-helper", version: 1 }] },
    });

    const skillsGetRes = await handler(
      mcpPost({
        jsonrpc: "2.0",
        id: 7,
        method: "skills/get",
        params: { slug: "audit-helper" },
      })
    );
    expect(skillsGetRes.status).toBe(200);
    expect((await skillsGetRes.json()) as JsonRpcResponse).toMatchObject({
      result: { skill: { slug: "audit-helper", sha256: "abc123" } },
    });

    const resourcesListRes = await handler(
      mcpPost({ jsonrpc: "2.0", id: 8, method: "resources/list" })
    );
    expect(resourcesListRes.status).toBe(200);

    const resourcesReadRes = await handler(
      mcpPost({
        jsonrpc: "2.0",
        id: 9,
        method: "resources/read",
        params: { uri: "skill://audit-helper" },
      })
    );
    expect(resourcesReadRes.status).toBe(200);
    expect((await resourcesReadRes.json()) as JsonRpcResponse).toMatchObject({
      result: { contents: [{ uri: "skill://audit-helper" }] },
    });

    const promptsListRes = await handler(
      mcpPost({ jsonrpc: "2.0", id: 10, method: "prompts/list" })
    );
    expect(promptsListRes.status).toBe(200);
    expect((await promptsListRes.json()) as JsonRpcResponse).toMatchObject({
      result: { prompts: [{ name: "security-review" }] },
    });
  });

  it("enforces routing header consistency (Mcp-Method / Mcp-Name mismatch -> HTTP 400 -32020)", async () => {
    const handler = createMcpHandler({
      defaultPrincipal: PRINCIPAL_A,
      ports: {
        toolsCall: ({ name }) => ({ content: [{ type: "text", text: name }] }),
      },
    });

    const methodMismatch = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "a" } },
        { "Mcp-Method": "tools/list" }
      )
    );
    expect(methodMismatch.status).toBe(400);
    const methodJson = (await methodMismatch.json()) as JsonRpcResponse;
    expect(methodJson.error?.code).toBe(-32020);

    const nameMismatch = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "real_tool" } },
        { "Mcp-Method": "tools/call", "Mcp-Name": "spoofed_tool" }
      )
    );
    expect(nameMismatch.status).toBe(400);
    const nameJson = (await nameMismatch.json()) as JsonRpcResponse;
    expect(nameJson.error?.code).toBe(-32020);

    const nameOnMethodWithoutName = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 12, method: "ping" },
        { "Mcp-Name": "unexpected" }
      )
    );
    expect(nameOnMethodWithoutName.status).toBe(400);
    expect(((await nameOnMethodWithoutName.json()) as JsonRpcResponse).error?.code).toBe(
      -32020
    );
  });

  it("returns proper protocol errors (-32700, -32600, -32601, -32602), unsupported MCP-Protocol-Version 400, 401 auth failure, and 413 payload limit", async () => {
    const handler = createMcpHandler({
      resolvePrincipal: makePrincipalResolver(),
      ports: {
        toolsCall: () => ({ content: [{ type: "text", text: "ok" }] }),
      },
    });

    // Missing token -> 401 E-mcp-gateway-001
    const unauth = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      })
    );
    expect(unauth.status).toBe(401);
    const unauthBody = (await unauth.json()) as {
      error: { code: string; specId?: string };
    };
    expect(unauthBody.error.code).toBe("invalid_token");
    expect(unauthBody.error.specId).toBe("E-mcp-gateway-001");

    // Unsupported MCP-Protocol-Version -> 400 -32600
    const badProto = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { "MCP-Protocol-Version": "2020-01-01" }
      )
    );
    expect(badProto.status).toBe(400);
    expect(((await badProto.json()) as JsonRpcResponse).error?.code).toBe(-32600);

    // Invalid JSON -> 400 -32700
    const parseErr = await handler(mcpPost("{not-json"));
    expect(parseErr.status).toBe(400);
    expect(((await parseErr.json()) as JsonRpcResponse).error?.code).toBe(-32700);

    // Unknown method -> -32601
    const unknownMethod = await handler(
      mcpPost({ jsonrpc: "2.0", id: 2, method: "nonexistent/method" })
    );
    expect(unknownMethod.status).toBe(200);
    expect(((await unknownMethod.json()) as JsonRpcResponse).error?.code).toBe(-32601);

    // Invalid tools/call params -> -32602
    const invalidParams = await handler(
      mcpPost({ jsonrpc: "2.0", id: 3, method: "tools/call", params: {} })
    );
    expect(invalidParams.status).toBe(200);
    expect(((await invalidParams.json()) as JsonRpcResponse).error?.code).toBe(-32602);

    // >4 MiB payload -> 413 E-mcp-gateway-006
    const hugeBody = "x".repeat(MCP_MAX_BODY_BYTES + 64);
    const tooLarge = await handler(mcpPost(hugeBody));
    expect(tooLarge.status).toBe(413);
    const tooLargeJson = (await tooLarge.json()) as {
      error: { code: string; specId?: string };
    };
    expect(tooLargeJson.error.code).toBe("payload_too_large");
    expect(tooLargeJson.error.specId).toBe("E-mcp-gateway-006");
  });

  it("enforces session binding, cross-tenant isolation, TTL expiry, DELETE /mcp (204), and GET /mcp SSE/405", async () => {
    let now = 1_700_000_000_000;
    const clock = { now: () => now };
    const sessions = createMcpSessionStore({ clock, ttlMs: 10_000 });

    const handler = createMcpHandler({
      resolvePrincipal: makePrincipalResolver(),
      sessions,
      clock,
      allowedHosts: ["mcp.agentsea.space"],
      allowedOrigins: ["https://mcp.agentsea.space"],
      ports: {},
    });

    // Initialize as Tenant A (Alice)
    const initRes = await handler(
      mcpPost({ jsonrpc: "2.0", id: 1, method: "initialize" })
    );
    expect(initRes.status).toBe(200);
    const sessionId = initRes.headers.get("mcp-session-id")!;
    expect(sessionId).toBeTruthy();

    // Cross-tenant hijack attempt by Tenant B -> 404 (no existence leak)
    const crossTenant = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 2, method: "ping" },
        { Authorization: "Bearer token-b", "Mcp-Session-Id": sessionId }
      )
    );
    expect(crossTenant.status).toBe(404);

    // Same-tenant cross-subject hijack attempt by Bob -> 403
    const crossSubject = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 3, method: "ping" },
        { Authorization: "Bearer token-a2", "Mcp-Session-Id": sessionId }
      )
    );
    expect(crossSubject.status).toBe(403);

    // Tenant B cannot DELETE Tenant A's session
    const crossDelete = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "DELETE",
        headers: {
          Host: "mcp.agentsea.space",
          Authorization: "Bearer token-b",
          "Mcp-Session-Id": sessionId,
        },
      })
    );
    expect(crossDelete.status).toBe(404);

    // GET /mcp without Accept: text/event-stream -> 405
    const getNoSse = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "GET",
        headers: {
          Host: "mcp.agentsea.space",
          Authorization: "Bearer token-a",
          Accept: "application/json",
        },
      })
    );
    expect(getNoSse.status).toBe(405);
    expect(getNoSse.headers.get("allow")).toContain("POST");

    // GET /mcp with Accept: text/event-stream -> 200 SSE keepalive
    const getSse = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "GET",
        headers: {
          Host: "mcp.agentsea.space",
          Authorization: "Bearer token-a",
          Accept: "text/event-stream",
          "Mcp-Session-Id": sessionId,
        },
      })
    );
    expect(getSse.status).toBe(200);
    expect(getSse.headers.get("content-type")).toBe("text/event-stream; charset=utf-8");
    expect(getSse.headers.get("cache-control")).toContain("no-cache");
    expect(await getSse.text()).toContain(": keepalive");

    // Owner Alice terminates session with DELETE /mcp -> 204
    const delRes = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "DELETE",
        headers: {
          Host: "mcp.agentsea.space",
          Authorization: "Bearer token-a",
          "Mcp-Session-Id": sessionId,
        },
      })
    );
    expect(delRes.status).toBe(204);

    // Session is no longer valid after DELETE
    const afterDel = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 4, method: "ping" },
        { "Mcp-Session-Id": sessionId }
      )
    );
    expect(afterDel.status).toBe(404);

    // TTL expiry test
    const init2 = await handler(
      mcpPost({ jsonrpc: "2.0", id: 5, method: "initialize" })
    );
    const session2 = init2.headers.get("mcp-session-id")!;
    now += 10_001;
    const expiredRes = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 6, method: "ping" },
        { "Mcp-Session-Id": session2 }
      )
    );
    expect(expiredRes.status).toBe(404);
  });

  it("blocks hostile Host and Origin directly at /mcp transport", async () => {
    const handler = createMcpHandler({
      defaultPrincipal: PRINCIPAL_A,
      allowedHosts: ["mcp.agentsea.space"],
      allowedOrigins: ["https://mcp.agentsea.space"],
      ports: {},
    });

    const badHost = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { Host: "rebind.evil.example" }
      )
    );
    expect(badHost.status).toBe(421);

    const badOrigin = await handler(
      mcpPost(
        { jsonrpc: "2.0", id: 2, method: "ping" },
        { Origin: "https://evil.example" }
      )
    );
    expect(badOrigin.status).toBe(403);

    // Valid CORS preflight OPTIONS /mcp succeeds with exact allowed methods
    const goodPreflight = await handler(
      new Request("https://mcp.agentsea.space/mcp", {
        method: "OPTIONS",
        headers: {
          Host: "mcp.agentsea.space",
          Origin: "https://mcp.agentsea.space",
          "Access-Control-Request-Method": "POST",
        },
      })
    );
    expect(goodPreflight.status).toBe(204);
    expect(goodPreflight.headers.get("access-control-allow-origin")).toBe(
      "https://mcp.agentsea.space"
    );
    expect(goodPreflight.headers.get("access-control-allow-methods")).toBe(
      "POST, GET, DELETE, OPTIONS"
    );
  });
});
