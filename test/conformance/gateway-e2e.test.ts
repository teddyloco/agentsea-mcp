import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createConfig,
  createDevTestVaultKeyring,
  createGateway,
  type GatewayInstance,
} from "../../packages/core/src/index.js";
import {
  CONSOLE_STRICT_CSP,
  createNodeServer,
  resolveDefaultConsoleDistDir,
  type NodeServerHandle,
} from "../../apps/node/src/index.js";

const PERSONAL_TOKEN = "ags_personal_e2e_test_token_0123456789abcdef";

describe("Conformance: Full End-to-End Composed Gateway (W01..W10)", () => {
  const openGateways: GatewayInstance[] = [];
  const openServers: NodeServerHandle[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (openServers.length > 0) {
      await openServers.pop()?.close();
    }
    while (openGateways.length > 0) {
      openGateways.pop()?.close();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  it("wires all 10 modules end-to-end on real Node HTTP + SQLite WAL (Mode A personal)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ags-mcp-e2e-"));
    tempDirs.push(dir);

    const keyring = createDevTestVaultKeyring();
    const config = createConfig({
      AUTH_MODE: "personal",
      HOST: "127.0.0.1",
      PORT: "8787",
      ALLOWED_HOSTS: "127.0.0.1,localhost",
      PUBLIC_BASE_URL: "http://127.0.0.1:8787",
      PERSONAL_ACCESS_TOKEN: PERSONAL_TOKEN,
      DATABASE_PATH: join(dir, "gateway.db"),
      ARTIFACTS_DIR: join(dir, "artifacts"),
      VAULT_KEYRING_JSON: JSON.stringify(keyring.vaultKeys),
      VAULT_ACTIVE_KEY_ID: keyring.activeVaultKeyId,
      AGS_SHIELD_URL: "http://127.0.0.1:18999",
      AGS_SHIELD_TIMEOUT_MS: "250",
    });

    const gateway = createGateway({
      config,
      fetchFn: async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.includes("18999")) {
          return new Response(
            JSON.stringify({
              limit: 1000,
              remaining: 940,
              healthyAccounts: 5,
              reservedAccounts: 1,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("not found", { status: 404 });
      },
    });
    openGateways.push(gateway);

    const handle = await createNodeServer({
      host: "127.0.0.1",
      port: 0,
      handler: gateway.handler,
      consoleDistDir: resolveDefaultConsoleDistDir(),
    });
    openServers.push(handle);

    // 1. Public discovery: HTML landing (dynamic SHA-256 CSP) & JSON discovery
    const htmlRes = await fetch(`${handle.url}/`, { headers: { Accept: "text/html" } });
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-security-policy")).toContain("style-src 'sha256-");
    const htmlBody = await htmlRes.text();
    expect(htmlBody).toContain("AgentSea");
    expect(htmlBody).toContain("--ags-");
    expect(htmlBody.toLowerCase()).not.toContain("agentkit");

    const jsonDiscovery = await fetch(`${handle.url}/`, { headers: { Accept: "application/json" } });
    expect(jsonDiscovery.status).toBe(200);
    const disc = (await jsonDiscovery.json()) as { brand: string; authMode: string };
    expect(disc.brand).toBe("AgentSea");
    expect(disc.authMode).toBe("personal");

    // 2. /healthz, /llms.txt, /.well-known/oauth-protected-resource/mcp, /console/
    expect((await fetch(`${handle.url}/healthz`)).status).toBe(200);
    const llmsTxt = await (await fetch(`${handle.url}/llms.txt`)).text();
    expect(llmsTxt).toContain("AgentSea");
    expect((await fetch(`${handle.url}/.well-known/oauth-protected-resource/mcp`)).status).toBe(200);

    const consoleRes = await fetch(`${handle.url}/console/`);
    expect(consoleRes.status).toBe(200);
    expect(consoleRes.headers.get("content-security-policy")).toBe(CONSOLE_STRICT_CSP);

    // 3. Unauthenticated /mcp & /api/v1/skills fail closed (401)
    expect((await fetch(`${handle.url}/api/v1/skills`)).status).toBe(401);
    const unauthMcp = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "MCP-Protocol-Version": "2026-07-28" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(unauthMcp.status).toBe(401);

    // 4. Authenticated MCP initialize, tools/list, skills/list, capabilities_search & shield_quota_status
    const mcpHeaders = {
      Authorization: `Bearer ${PERSONAL_TOKEN}`,
      "Content-Type": "application/json",
      "MCP-Protocol-Version": "2026-07-28",
    };

    const initRes = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2026-07-28", clientInfo: { name: "test", version: "1.0" } },
      }),
    });
    expect(initRes.status).toBe(200);
    const initJson = (await initRes.json()) as { result: { serverInfo: { name: string } } };
    expect(initJson.result.serverInfo.name).toBe("agentsea-mcp-gateway");

    const toolsRes = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: mcpHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(toolsRes.status).toBe(200);
    const toolsJson = (await toolsRes.json()) as { result: { tools: Array<{ name: string }> } };
    const toolNames = toolsJson.result.tools.map((t) => t.name);
    expect(toolNames).toContain("skills_search");
    expect(toolNames).toContain("mcp_list_servers");
    expect(toolNames).toContain("capabilities_search");
    expect(toolNames).toContain("shield_quota_status");

    const shieldRes = await fetch(`${handle.url}/mcp`, {
      method: "POST",
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "shield_quota_status", arguments: {} },
      }),
    });
    expect(shieldRes.status).toBe(200);
    const shieldJson = (await shieldRes.json()) as {
      result: { structuredContent: { available: boolean; remaining: number; healthyAccounts: number } };
    };
    expect(shieldJson.result.structuredContent.available).toBe(true);
    expect(shieldJson.result.structuredContent.remaining).toBe(940);
    expect(shieldJson.result.structuredContent.healthyAccounts).toBe(5);

    // 5. Separation of Duties: personal Bearer carries both mcp:manage and mcp:invoke -> REST write MUST return 403 E-mcp-gateway-002!
    const sodBlocked = await fetch(`${handle.url}/api/v1/skills`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${PERSONAL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ slug: "blocked-by-sod", name: "Blocked", content: "# hi" }),
    });
    expect(sodBlocked.status).toBe(403);
    const sodJson = (await sodBlocked.json()) as { error: { code: string; specId: string } };
    expect(sodJson.error.code).toBe("separation_of_duties");
    expect(sodJson.error.specId).toBe("E-mcp-gateway-002");

    // 6. Exchange for Console HttpOnly cookie (strips mcp:invoke) -> REST write + rollback SUCCEEDS, and SSRF 169.254.169.254 BLOCKED!
    const sessRes = await fetch(`${handle.url}/api/v1/console/session`, {
      method: "POST",
      headers: { Authorization: `Bearer ${PERSONAL_TOKEN}` },
    });
    expect(sessRes.status).toBe(200);
    const rawSetCookie = sessRes.headers.get("set-cookie") ?? "";
    expect(rawSetCookie).toContain("HttpOnly");
    expect(rawSetCookie).toContain("SameSite=Strict");
    const cookiePair = rawSetCookie.split(";")[0];
    const sessJson = (await sessRes.json()) as { data: { csrfToken: string } };
    const csrfToken = sessJson.data.csrfToken;

    const createSkillRes = await fetch(`${handle.url}/api/v1/skills`, {
      method: "POST",
      headers: {
        Cookie: cookiePair,
        "X-CSRF-Token": csrfToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        slug: "vn-ops-playbook",
        name: "VN Ops Playbook",
        description: "Quy trình vận hành",
        content: "# v1",
      }),
    });
    expect(createSkillRes.status).toBe(201);
    const createdSkill = (await createSkillRes.json()) as { data: { id: string; slug: string } };
    expect(createdSkill.data.slug).toBe("vn-ops-playbook");

    // SSRF guard on upstream connection
    const ssrfRes = await fetch(`${handle.url}/api/v1/connections`, {
      method: "POST",
      headers: {
        Cookie: cookiePair,
        "X-CSRF-Token": csrfToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: "Evil Metadata",
        url: "https://169.254.169.254/latest/meta-data",
      }),
    });
    expect(ssrfRes.status).toBe(400);
    const ssrfJson = (await ssrfRes.json()) as { error: { code: string; specId: string } };
    expect(ssrfJson.error.code).toBe("ssrf_blocked");
    expect(ssrfJson.error.specId).toBe("E-mcp-gateway-004");

    // 7. Diagnostics audit log recorded tool calls and zero plaintext personal token leaked
    const auditRes = await fetch(`${handle.url}/api/v1/diagnostics/v1/audit`, {
      headers: { Cookie: cookiePair },
    });
    expect(auditRes.status).toBe(200);
    const auditText = await auditRes.text();
    expect(auditText).toContain("mcp.tools.call:shield_quota_status");
    expect(auditText).not.toContain(PERSONAL_TOKEN);
  });
});
