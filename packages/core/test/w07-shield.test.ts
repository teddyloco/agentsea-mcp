import { describe, expect, it } from "vitest";
import type { RequestContext } from "../src/contracts.js";
import {
  SHIELD_QUOTA_TOOL_DEFINITION,
  createShieldBridge,
  parseShieldStatusResponse,
  type ShieldFetchFn,
} from "../src/shield/index.js";

function makeCtx(tenantId = "tenant-a"): RequestContext {
  return {
    principal: {
      tenantId,
      subject: "owner",
      plan: "pro",
      scopes: ["observability:read"],
      roles: ["admin"],
      authMethod: "oauth",
    },
    traceId: "trace-shield-1",
    signal: new AbortController().signal,
  };
}

describe("W07 ags-gateway-shield Quota Parser & Bridge", () => {
  it("parses normalized /api/v1/quota/status 200 payload accurately", async () => {
    const fixedNow = 1_766_010_000_000;
    const seenRequests: Array<{ url: string; headers: HeadersInit | undefined; redirect: RequestRedirect | undefined }> = [];

    const fetchFn: ShieldFetchFn = async (input, init) => {
      seenRequests.push({
        url: String(input),
        headers: init?.headers,
        redirect: init?.redirect,
      });
      return new Response(
        JSON.stringify({
          limit: 50_000,
          remaining: 42_150,
          resetAt: 1_766_096_400_000,
          healthyAccounts: 5,
          reservedAccounts: 1,
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const bridge = createShieldBridge({
      url: "https://shield.agentsea.space/",
      token: "ags-secret-service-token-999",
      timeoutMs: 3000,
      clock: { now: () => fixedNow },
      fetchFn,
    });

    expect(bridge.configured).toBe(true);
    const status = await bridge.getQuotaStatus({ tenantId: "tenant-alpha" });

    expect(status).toEqual({
      available: true,
      source: "ags-gateway-shield",
      checkedAt: fixedNow,
      limit: 50_000,
      remaining: 42_150,
      resetAt: 1_766_096_400_000,
      healthyAccounts: 5,
      reservedAccounts: 1,
    });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0].url).toBe("https://shield.agentsea.space/api/v1/quota/status");
    expect(seenRequests[0].redirect).toBe("manual");
    const headers = seenRequests[0].headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer ags-secret-service-token-999");
    expect(headers["X-AgentSea-Tenant-Id"]).toBe("tenant-alpha");
  });

  it("supports real AgentSea ags-gateway-shield /api/v1/status payload shape and 404 fallback without fabricating missing quota numbers", async () => {
    const fixedNow = 1_766_020_000_000;
    const requestedUrls: string[] = [];

    const fetchFn: ShieldFetchFn = async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith("/api/v1/quota/status")) {
        return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
      }
      // Authentic ags-gateway-shield /api/v1/status shape with providers, connections, and reservations.
      return new Response(
        JSON.stringify({
          status: "HEALTHY",
          version: "2.4.0",
          uptimeSeconds: 86_400,
          max_slots: 16,
          metrics: { inflight: 1, waiting: 0 },
          providers: [
            { provider: "cx", status: "ok", activeCredentials: 4, coolingCredentials: 1 },
            { provider: "ocgo", status: "ok", activeCredentials: 4, coolingCredentials: 0 },
          ],
          connections: [
            { id: "cx-1", provider: "cx", enabled: true, state: "READY" },
            { id: "cx-2", provider: "cx", enabled: true, state: "COOLING" },
          ],
          accountReservations: [
            { id: "cx-ai-agent-min-1-standing", minReserved: 1, active: true },
            { id: "ocgo-agents-only-20261215", accounts: ["ocgo-1", "ocgo-2"], active: true },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };

    const bridge = createShieldBridge({
      url: "https://shield.agentsea.space",
      clock: { now: () => fixedNow },
      fetchFn,
    });

    const status = await bridge.getQuotaStatus();
    expect(requestedUrls).toEqual([
      "https://shield.agentsea.space/api/v1/quota/status",
      "https://shield.agentsea.space/api/v1/status",
    ]);

    expect(status).toEqual({
      available: true,
      source: "ags-gateway-shield",
      checkedAt: fixedNow,
      limit: null,
      remaining: null,
      resetAt: null,
      healthyAccounts: 8,
      reservedAccounts: 3,
    });
  });

  it("parses pools-based ags-gateway-shield summary payload", () => {
    const parsed = parseShieldStatusResponse(
      {
        data: {
          status: "ok",
          pools: [
            {
              provider: "cx",
              readyCount: 4,
              reserved: 1,
              limit: 10_000,
              remaining: 8_500,
              resetAt: 1_766_100_000, // unix seconds -> normalized to ms
            },
            {
              provider: "ocgo",
              readyCount: 3,
              reserved: 0,
              limit: 20_000,
              remaining: 15_000,
              resetAt: "2026-12-20T00:00:00.000Z",
            },
          ],
        },
      },
      1_766_030_000_000
    );

    expect(parsed.available).toBe(true);
    expect(parsed.source).toBe("ags-gateway-shield");
    expect(parsed.healthyAccounts).toBe(7);
    expect(parsed.reservedAccounts).toBe(1);
    expect(parsed.limit).toBe(30_000);
    expect(parsed.remaining).toBe(23_500);
    expect(parsed.resetAt).toBe(1_766_100_000_000);
  });

  it("returns available: false with null counters when Shield is unconfigured or has invalid URL (0 network calls)", async () => {
    let fetchCalled = false;
    const fetchFn: ShieldFetchFn = async () => {
      fetchCalled = true;
      return new Response("{}");
    };

    const unconfigured = createShieldBridge({
      clock: { now: () => 1_766_040_000_000 },
      fetchFn,
    });
    expect(unconfigured.configured).toBe(false);
    const res1 = await unconfigured.getQuotaStatus();
    expect(res1).toEqual({
      available: false,
      source: "ags-gateway-shield",
      checkedAt: 1_766_040_000_000,
      limit: null,
      remaining: null,
      resetAt: null,
      healthyAccounts: null,
      reservedAccounts: null,
      reason: "shield_unconfigured",
    });

    // URL with embedded credentials must be rejected without calling fetch or leaking credentials.
    const embeddedCreds = createShieldBridge({
      url: "https://admin:top-secret-pass@shield.agentsea.space",
      clock: { now: () => 1_766_040_000_000 },
      fetchFn,
    });
    expect(embeddedCreds.configured).toBe(false);
    const res2 = await embeddedCreds.getQuotaStatus();
    expect(res2.available).toBe(false);
    expect(res2.limit).toBeNull();
    expect(JSON.stringify(res2)).not.toContain("top-secret-pass");
    expect(fetchCalled).toBe(false);
  });

  it("returns available: false with null counters on HTTP 500, 302 redirect, timeout, invalid JSON, and unrecognized payloads with zero secret leakage", async () => {
    const secretToken = "ags-ultra-secret-token-xyz789";

    // 1. HTTP 500
    const bridge500 = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: secretToken,
      clock: { now: () => 1_766_050_000_000 },
      fetchFn: async () => new Response("Internal Server Error", { status: 500 }),
    });
    const res500 = await bridge500.getQuotaStatus();
    expect(res500).toEqual({
      available: false,
      source: "ags-gateway-shield",
      checkedAt: 1_766_050_000_000,
      limit: null,
      remaining: null,
      resetAt: null,
      healthyAccounts: null,
      reservedAccounts: null,
      reason: "http_500",
    });
    expect(JSON.stringify(res500)).not.toContain(secretToken);

    // 2. HTTP 302 redirect blocked
    const bridge302 = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: secretToken,
      clock: { now: () => 1_766_050_000_000 },
      fetchFn: async () =>
        new Response(null, { status: 302, headers: { location: "https://evil.example/steal" } }),
    });
    const res302 = await bridge302.getQuotaStatus();
    expect(res302.available).toBe(false);
    expect(res302.reason).toBe("http_redirect_302");
    expect(res302.limit).toBeNull();
    expect(res302.remaining).toBeNull();

    // 3. Real AbortSignal.timeout trigger
    const bridgeTimeout = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: secretToken,
      timeoutMs: 25,
      clock: { now: () => 1_766_050_000_000 },
      fetchFn: async (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const err = new Error(`Aborted request with Bearer ${secretToken}`);
            err.name = "TimeoutError";
            reject(err);
          });
        }),
    });
    const resTimeout = await bridgeTimeout.getQuotaStatus();
    expect(resTimeout.available).toBe(false);
    expect(resTimeout.reason).toBe("request_timeout");
    expect(resTimeout.limit).toBeNull();
    expect(resTimeout.remaining).toBeNull();
    expect(resTimeout.resetAt).toBeNull();
    expect(resTimeout.healthyAccounts).toBeNull();
    expect(resTimeout.reservedAccounts).toBeNull();
    expect(JSON.stringify(resTimeout)).not.toContain(secretToken);

    // 4. Invalid JSON body
    const bridgeInvalidJson = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: secretToken,
      clock: { now: () => 1_766_050_000_000 },
      fetchFn: async () => new Response("<html>502 Bad Gateway</html>", { status: 200 }),
    });
    const resInvalidJson = await bridgeInvalidJson.getQuotaStatus();
    expect(resInvalidJson.available).toBe(false);
    expect(resInvalidJson.reason).toBe("invalid_json");
    expect(resInvalidJson.healthyAccounts).toBeNull();

    // 5. Upstream echoes token in unavailable reason -> MUST be redacted!
    const bridgeLeakyUpstream = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: secretToken,
      clock: { now: () => 1_766_050_000_000 },
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            available: false,
            reason: `Rejected Bearer ${secretToken} and raw ${secretToken}`,
          }),
          { status: 200 }
        ),
    });
    const resRedacted = await bridgeLeakyUpstream.getQuotaStatus();
    expect(resRedacted.available).toBe(false);
    expect(resRedacted.limit).toBeNull();
    expect(resRedacted.reason).not.toContain(secretToken);
    expect(resRedacted.reason).toContain("[REDACTED]");

    // 6. Unrecognized JSON payload must never pretend available: true
    const unrecognized = parseShieldStatusResponse({ hello: "world" }, 1_766_050_000_000);
    expect(unrecognized.available).toBe(false);
    expect(unrecognized.limit).toBeNull();
    expect(unrecognized.healthyAccounts).toBeNull();

    // 7. Real Shield DEGRADED status reports available: true with exact 0 healthyAccounts and null unprovided quota fields.
    const degraded = parseShieldStatusResponse(
      {
        status: "DEGRADED",
        providers: [{ provider: "cx", status: "cooldown", activeCredentials: 0, coolingCredentials: 5 }],
        reservations: [{ id: "cx-ai-agent-min-1-standing", minReserved: 1, active: true }],
      },
      1_766_050_000_000
    );
    expect(degraded).toEqual({
      available: true,
      source: "ags-gateway-shield",
      checkedAt: 1_766_050_000_000,
      limit: null,
      remaining: null,
      resetAt: null,
      healthyAccounts: 0,
      reservedAccounts: 1,
      reason: "shield_degraded",
    });
  });

  it("exposes shield_quota_status MCP tool with strict input validation", async () => {
    const bridge = createShieldBridge({
      url: "https://shield.agentsea.space",
      token: "secret-should-never-appear",
      clock: { now: () => 1_766_060_000_000 },
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            limit: 1000,
            remaining: 900,
            resetAt: 1_766_146_400_000,
            healthyAccounts: 3,
            reservedAccounts: 1,
          }),
          { status: 200 }
        ),
    });

    expect(bridge.mcpTool.definition).toEqual(SHIELD_QUOTA_TOOL_DEFINITION);
    expect(bridge.mcpTool.definition.name).toBe("shield_quota_status");
    expect(bridge.mcpTool.definition.inputSchema.additionalProperties).toBe(false);

    const ctx = makeCtx("tenant-mcp");
    const result = await bridge.mcpTool.handler(ctx, {});
    expect(result.isError).toBeUndefined();
    expect(result.content).toHaveLength(1);
    expect(result.structuredContent).toEqual({
      available: true,
      source: "ags-gateway-shield",
      checkedAt: 1_766_060_000_000,
      limit: 1000,
      remaining: 900,
      resetAt: 1_766_146_400_000,
      healthyAccounts: 3,
      reservedAccounts: 1,
    });
    expect(result.content[0].text).not.toContain("secret-should-never-appear");

    // Reject unknown arguments strictly.
    await expect(
      bridge.mcpTool.handler(ctx, { url: "http://169.254.169.254" })
    ).rejects.toMatchObject({ code: "bad_request", httpStatus: 400 });
  });
});
