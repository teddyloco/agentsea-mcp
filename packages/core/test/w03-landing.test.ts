import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
  SUPPORTED_MCP_PROTOCOLS,
} from "../src/contracts.js";
import {
  AGENTSEA_LOGO_SVG,
  LANDING_CSS,
  createLandingHandler,
  renderLandingHtml,
  renderLlmsTxt,
} from "../src/landing/index.js";
import { createSqliteDb } from "../src/store/sqlite.js";

describe("W03 AgentSea Public Landing Page & Discovery Endpoints", () => {
  it("negotiates GET / between HTML (with dynamic SHA-256 CSP) and JSON discovery metadata", async () => {
    const handler = createLandingHandler({
      version: "1.0.0",
      publicBaseUrl: "https://mcp.agentsea.space",
      authMode: "required",
      planTier: "pro",
      kitSkillsEnabled: true,
      shieldConfigured: true,
    });

    // Browser Accept -> text/html with strict SHA-256 CSP
    const htmlRes = await handler(
      new Request("https://mcp.agentsea.space/", {
        headers: {
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      })
    );
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(htmlRes.headers.get("vary")).toContain("Accept");
    expect(htmlRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
    expect(htmlRes.headers.get("referrer-policy")).toBe("no-referrer");

    const html = await htmlRes.text();
    const csp = htmlRes.headers.get("content-security-policy") ?? "";

    // Verify single <style> block matches dynamic SHA-256 CSP hash byte-for-byte
    const styleMatches = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)];
    expect(styleMatches.length).toBe(1);
    const embeddedCss = styleMatches[0][1];
    const computedHash = `sha256-${createHash("sha256")
      .update(embeddedCss, "utf8")
      .digest("base64")}`;

    expect(csp).toBe(
      `default-src 'none'; style-src '${computedHash}'; img-src 'self' data:; frame-ancestors 'none'`
    );
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");

    // Zero scripts and zero inline style="..." attributes
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/\sstyle\s*=/i);

    // Bilingual highlights & key links
    expect(html).toContain("AgentSea MCP Gateway");
    expect(html).toContain("mcp.agentsea.space");
    expect(html).toContain("Dual-Mode");
    expect(html).toContain("Skills over MCP");
    expect(html).toContain("Tool Quarantine");
    expect(html).toContain("/console");
    expect(html).toContain("/mcp");
    expect(html).toContain("/llms.txt");
    expect(html).toContain('<meta name="color-scheme" content="light dark">');

    // Machine / API Accept -> JSON service discovery
    const jsonRes = await handler(
      new Request("https://mcp.agentsea.space/", {
        headers: { Accept: "application/json" },
      })
    );
    expect(jsonRes.status).toBe(200);
    expect(jsonRes.headers.get("content-type")).toBe(
      "application/json; charset=utf-8"
    );
    const meta = (await jsonRes.json()) as Record<string, unknown>;
    expect(meta).toMatchObject({
      name: "AgentSea MCP Gateway",
      brand: "AgentSea",
      version: "1.0.0",
      mcpEndpoint: "https://mcp.agentsea.space/mcp",
      consoleUrl: "https://mcp.agentsea.space/console",
      llmsTxtUrl: "https://mcp.agentsea.space/llms.txt",
      authMode: "required",
      supportedProtocols: [...SUPPORTED_MCP_PROTOCOLS],
    });

    // Wildcard */* defaults to JSON discovery
    const wildcardRes = await handler(
      new Request("https://mcp.agentsea.space/", {
        headers: { Accept: "*/*" },
      })
    );
    expect(wildcardRes.headers.get("content-type")).toBe(
      "application/json; charset=utf-8"
    );

    // Quality-weighted preference favoring JSON over HTML returns JSON
    const weightedJsonRes = await handler(
      new Request("https://mcp.agentsea.space/", {
        headers: { Accept: "text/html;q=0.5, application/json;q=0.9" },
      })
    );
    expect(weightedJsonRes.headers.get("content-type")).toBe(
      "application/json; charset=utf-8"
    );
  });

  it("serves /llms.txt and /api/v1/capabilities cleanly", async () => {
    const handler = createLandingHandler({
      version: "1.2.3",
      publicBaseUrl: "https://mcp.agentsea.space",
      authMode: "personal",
      planTier: "free",
    });

    const llmsRes = await handler(
      new Request("https://mcp.agentsea.space/llms.txt")
    );
    expect(llmsRes.status).toBe(200);
    expect(llmsRes.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const llmsTxt = await llmsRes.text();
    expect(llmsTxt).toContain("# AgentSea MCP Gateway");
    expect(llmsTxt).toContain("https://mcp.agentsea.space/mcp");
    expect(llmsTxt).toContain("Mcp-Method");
    expect(llmsTxt).toContain("Mcp-Name");
    expect(llmsTxt).toContain("-32020");

    const capRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/capabilities")
    );
    expect(capRes.status).toBe(200);
    expect(capRes.headers.get("content-type")).toBe(
      "application/json; charset=utf-8"
    );
    const capEnvelope = (await capRes.json()) as {
      data: {
        brand: string;
        version: string;
        auth: { mode: string };
        plan: { tier: string };
        authMode: string;
        transports: string[];
        supportedProtocols: string[];
        limits: { mcpMaxBodyBytes: number; restMaxBodyBytes: number };
        features: Record<string, boolean>;
      };
      meta: { requestId: string };
    };
    expect(capEnvelope.data.brand).toBe("AgentSea");
    expect(capEnvelope.data.version).toBe("1.2.3");
    expect(capEnvelope.data.auth.mode).toBe("personal");
    expect(capEnvelope.data.plan.tier).toBe("free");
    expect(capEnvelope.data.transports).toContain("streamable-http");
    expect(capEnvelope.data.supportedProtocols).toEqual([...SUPPORTED_MCP_PROTOCOLS]);
    expect(capEnvelope.data.limits).toEqual({
      mcpMaxBodyBytes: MCP_MAX_BODY_BYTES,
      restMaxBodyBytes: REST_MAX_BODY_BYTES,
    });
    expect(capEnvelope.data.features.toolQuarantine).toBe(true);
    expect(capEnvelope.meta.requestId).toBeTruthy();
  });

  it("handles /healthz 200 healthy and 503 degraded against real SQLite probe", async () => {
    const db = createSqliteDb(":memory:");
    const handler = createLandingHandler({
      healthCheck: () => {
        const row = db.get<{ ok: number }>("SELECT 1 AS ok");
        return row?.ok === 1
          ? { ok: true, checks: { sqlite: { ok: true } } }
          : { ok: false, reason: "sqlite probe returned unexpected value" };
      },
    });

    const okRes = await handler(new Request("https://mcp.agentsea.space/healthz"));
    expect(okRes.status).toBe(200);
    const okBody = (await okRes.json()) as { status: string };
    expect(okBody.status).toBe("ok");

    // Closing the SQLite DB makes the real probe throw -> 503 degraded
    db.close();
    const failRes = await handler(new Request("https://mcp.agentsea.space/healthz"));
    expect(failRes.status).toBe(503);
    const failBody = (await failRes.json()) as { status: string; error: string };
    expect(failBody.status).toBe("degraded");
    expect(failBody.error).toBeTruthy();

    // Explicit unhealthy probe result -> 503
    const explicitFailHandler = createLandingHandler({
      healthCheck: () => ({ ok: false, reason: "storage offline" }),
    });
    const res503 = await explicitFailHandler(
      new Request("https://mcp.agentsea.space/healthz")
    );
    expect(res503.status).toBe(503);
    expect(await res503.json()).toMatchObject({
      status: "degraded",
      error: "storage offline",
    });
  });

  it("enforces brand hygiene: ONLY --ags-* CSS custom properties, inline AS SVG, zero CDN URLs, zero third-party brand tokens", () => {
    // 1. CSS custom properties must strictly start with --ags-
    const declaredVars = [...LANDING_CSS.matchAll(/--([a-zA-Z0-9_-]+)\s*:/g)].map(
      (m) => `--${m[1]}`
    );
    expect(declaredVars.length).toBeGreaterThan(10);
    for (const cssVar of declaredVars) {
      expect(cssVar.startsWith("--ags-")).toBe(true);
    }

    const referencedVars = [...LANDING_CSS.matchAll(/var\((--[a-zA-Z0-9_-]+)/g)].map(
      (m) => m[1]
    );
    expect(referencedVars.length).toBeGreaterThan(10);
    for (const cssVar of referencedVars) {
      expect(cssVar.startsWith("--ags-")).toBe(true);
    }

    // Light/dark support via prefers-color-scheme
    expect(LANDING_CSS).toContain("prefers-color-scheme: dark");
    expect(LANDING_CSS).toContain("color-scheme: light dark");

    // 2. Original inline SVG monogram
    expect(AGENTSEA_LOGO_SVG.startsWith("<svg")).toBe(true);
    expect(AGENTSEA_LOGO_SVG).toContain("AgentSea");
    expect(AGENTSEA_LOGO_SVG).not.toMatch(/\sstyle\s*=/i);

    // 3. Zero external CDNs or third-party brand tokens across all rendered outputs
    const { html } = renderLandingHtml();
    const llms = renderLlmsTxt();
    const combined = `${html}\n${LANDING_CSS}\n${AGENTSEA_LOGO_SVG}\n${llms}`;

    const forbiddenExternalAssets = [
      "fonts.googleapis.com",
      "fonts.gstatic.com",
      "cdn.jsdelivr.net",
      "unpkg.com",
      "cdnjs.cloudflare.com",
      "cdn.tailwindcss.com",
      "@import",
    ];
    for (const token of forbiddenExternalAssets) {
      expect(combined.toLowerCase()).not.toContain(token);
    }

    // Verify no third-party gateway / vendor brand names leak into public assets
    const forbiddenThirdPartyBrands = [
      "cloudflare",
      "vercel",
      "supabase",
      "netlify",
      "fastly",
      "kong",
      "smithery",
      "glama",
      "composio",
      "zapier",
    ];
    for (const brand of forbiddenThirdPartyBrands) {
      expect(combined.toLowerCase()).not.toContain(brand);
    }

    // Verify HTML escaping prevents XSS via metadata
    const escaped = renderLandingHtml({
      name: 'AgentSea <script>alert(1)</script> & "Co"',
    });
    expect(escaped.html).not.toContain("<script>alert(1)</script>");
    expect(escaped.html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("handles HEAD, 405 Method Not Allowed, and 404 Not Found cleanly", async () => {
    const handler = createLandingHandler({
      allowedHosts: ["mcp.agentsea.space"],
      allowedOrigins: ["https://mcp.agentsea.space"],
    });

    const headRes = await handler(
      new Request("https://mcp.agentsea.space/", {
        method: "HEAD",
        headers: { Host: "mcp.agentsea.space", Accept: "text/html" },
      })
    );
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(await headRes.text()).toBe("");

    const postRes = await handler(
      new Request("https://mcp.agentsea.space/healthz", {
        method: "POST",
        headers: { Host: "mcp.agentsea.space" },
      })
    );
    expect(postRes.status).toBe(405);
    expect(postRes.headers.get("allow")).toBe("GET, HEAD, OPTIONS");

    const notFoundRes = await handler(
      new Request("https://mcp.agentsea.space/unknown-path", {
        headers: { Host: "mcp.agentsea.space" },
      })
    );
    expect(notFoundRes.status).toBe(404);
  });
});
