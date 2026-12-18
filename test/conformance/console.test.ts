import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  assertSupportedLocale,
  createTranslator,
  DEFAULT_LOCALE,
  DICTIONARIES,
  mapErrorCodeToMessage,
  type Locale,
} from "../../packages/console/src/i18n.js";
import { ApiError, createApiClient } from "../../packages/console/src/api.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const consolePkgDir = join(repoRoot, "packages/console");
const consoleDistDir = join(consolePkgDir, "dist");

interface ConsoleManifestModule {
  CONSOLE_CSP: string;
  CONSOLE_MANIFEST: {
    version: string;
    csp: string;
    entrypoint: string;
    js: string;
    css: string;
    assets: Record<
      string,
      {
        file: string;
        urlPath: string;
        sha256: string;
        bytes: number;
        contentType: string;
        immutable: boolean;
      }
    >;
  };
}

const DISALLOWED_THIRD_PARTY_BRANDS = [
  "cloudflare",
  "vercel",
  "supabase",
  "anthropic",
  "openai",
  "smithery",
  "composio",
  "mcp.run",
];

const REQUIRED_TEST_IDS = [
  // W10 brief contract
  "gateway-status-badge",
  "auth-mode-pill",
  "skills-table",
  "upstream-connections-list",
  "quarantine-alert-banner",
  "approvals-queue",
  "shield-quota-card",
  "audit-log-table",
  "refresh-catalog-btn",
  // BA ASCII screen contract (docs/mcp-gateway/ascii-screen/main.md)
  "ags-brand-mark",
  "ags-plan-badge",
  "ags-theme-toggle",
  "ags-nav-sidebar",
  "ags-overview-cards",
  "ags-conn-url-input",
  "ags-conn-submit",
  "ags-approvals-table",
  "ags-approve-btn",
] as const;

let manifestMod: ConsoleManifestModule;

describe("Conformance: Preact Web Console (@agentsea/mcp-console)", () => {
  beforeAll(async () => {
    execFileSync(process.execPath, ["build.mjs"], {
      cwd: consolePkgDir,
      stdio: "pipe",
    });
    const manifestUrl = `${pathToFileURL(join(consoleDistDir, "manifest.js")).href}?t=${Date.now()}`;
    manifestMod = (await import(manifestUrl)) as ConsoleManifestModule;
  });

  it("builds content-hashed JS/CSS assets and strict CSP manifest with verified SHA-256 digests", () => {
    const { CONSOLE_CSP, CONSOLE_MANIFEST } = manifestMod;

    expect(CONSOLE_CSP).toBe(
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    expect(CONSOLE_CSP).not.toContain("unsafe-inline");
    expect(CONSOLE_CSP).not.toContain("unsafe-eval");
    expect(CONSOLE_MANIFEST.csp).toBe(CONSOLE_CSP);
    expect(CONSOLE_MANIFEST.js).toMatch(/^app\.[a-f0-9]{12}\.js$/);
    expect(CONSOLE_MANIFEST.css).toMatch(/^app\.[a-f0-9]{12}\.css$/);

    for (const entry of Object.values(CONSOLE_MANIFEST.assets)) {
      const filePath = join(consoleDistDir, entry.file);
      expect(existsSync(filePath)).toBe(true);
      const raw = readFileSync(filePath);
      const actualHash = createHash("sha256").update(raw).digest("hex");
      expect(raw.byteLength).toBe(entry.bytes);
      expect(actualHash).toBe(entry.sha256);
    }
  });

  it("emits dist/index.html with zero inline scripts/styles, zero external URLs, and zero third-party brands", () => {
    const html = readFileSync(join(consoleDistDir, "index.html"), "utf8");
    const js = readFileSync(join(consoleDistDir, manifestMod.CONSOLE_MANIFEST.js), "utf8");
    const css = readFileSync(join(consoleDistDir, manifestMod.CONSOLE_MANIFEST.css), "utf8");

    expect(html).not.toMatch(/<style[\s>]/i);
    expect(html).not.toMatch(/\sstyle\s*=/i);
    expect(html).not.toMatch(/\son[a-z]+\s*=/i);
    expect(html).not.toMatch(/https?:\/\/|\/\/|fonts\.googleapis|jsdelivr|unpkg|cdnjs/i);

    const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    expect(scriptMatches.length).toBe(1);
    expect(scriptMatches[0][1]).toContain(`/console/${manifestMod.CONSOLE_MANIFEST.js}`);
    expect(scriptMatches[0][2].trim()).toBe("");

    expect(html).toContain(`/console/${manifestMod.CONSOLE_MANIFEST.css}`);

    const combinedLower = `${html}\n${js}\n${css}`.toLowerCase();
    for (const brand of DISALLOWED_THIRD_PARTY_BRANDS) {
      expect(combinedLower).not.toContain(brand);
    }
  });

  it("uses exclusively --ags-* tokens, responsive breakpoints, AS mark, and all 18 data-testid hooks", () => {
    const css = readFileSync(join(consoleDistDir, manifestMod.CONSOLE_MANIFEST.css), "utf8");
    const js = readFileSync(join(consoleDistDir, manifestMod.CONSOLE_MANIFEST.js), "utf8");
    const apiSource = readFileSync(join(consolePkgDir, "src/api.ts"), "utf8");

    const requiredTokens = [
      "--ags-bg",
      "--ags-surface",
      "--ags-ink",
      "--ags-accent",
      "--ags-border",
      "--ags-danger",
      "--ags-success",
      "--ags-warn",
    ];
    for (const token of requiredTokens) {
      expect(css).toContain(token);
    }
    expect(css).toContain("1279px");
    expect(css).toContain("767px");
    expect(css).toContain("@container");
    expect(css).not.toMatch(/@import\s|url\(\s*['"]?https?:/i);

    // Custom AS mark and zero browser storage for tokens
    expect(js).toContain('"AS"');
    expect(js).not.toContain("localStorage");
    expect(js).not.toContain("sessionStorage");
    expect(apiSource).not.toContain("localStorage");
    expect(apiSource).not.toContain("sessionStorage");

    for (const testId of REQUIRED_TEST_IDS) {
      expect(js).toContain(testId);
    }
  });

  it("provides complete Vietnamese (default) and English i18n dictionaries with zero CJK characters", () => {
    expect(DEFAULT_LOCALE).toBe("vi");
    const viKeys = Object.keys(DICTIONARIES.vi).sort();
    const enKeys = Object.keys(DICTIONARIES.en).sort();
    expect(viKeys).toEqual(enKeys);
    expect(viKeys.length).toBeGreaterThanOrEqual(80);

    for (const locale of ["vi", "en"] as const) {
      const translate = createTranslator(locale);
      for (const key of viKeys as Array<keyof typeof DICTIONARIES.vi>) {
        const value = translate(key);
        expect(value.trim().length).toBeGreaterThan(0);
        expect(value).not.toMatch(/[\u4e00-\u9fff]/);
      }

      for (let idx = 1; idx <= 8; idx += 1) {
        const specId = `E-mcp-gateway-00${idx}`;
        const msg = mapErrorCodeToMessage(locale, specId);
        expect(msg).toContain(specId);
      }
    }

    expect(() => assertSupportedLocale("fr")).toThrow(RangeError);
    expect(() => createTranslator("zh" as Locale)).toThrow(RangeError);
  });

  it("sends same-origin credentials and in-memory X-CSRF-Token on write requests via createApiClient", async () => {
    const recorded: Array<{ url: string; init: RequestInit | undefined }> = [];

    const client = createApiClient({
      baseUrl: "https://mcp.agentsea.space",
      fetchImpl: async (input, init) => {
        recorded.push({ url: input, init });
        if (input.endsWith("/api/v1/capabilities")) {
          return new Response(
            JSON.stringify({
              data: {
                version: "1.0.0",
                auth: { mode: "personal" },
                plan: { tier: "free" },
              },
            }),
            {
              status: 200,
              headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": "csrf-mem-token-123",
              },
            }
          );
        }
        if (input.endsWith("/api/v1/connections") && init?.method === "POST") {
          return new Response(
            JSON.stringify({
              error: {
                code: "separation_of_duties",
                specId: "E-mcp-gateway-002",
                message: "Agent token cannot write",
                traceId: "trace-sod-1",
              },
            }),
            { status: 403, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(null, { status: 204 });
      },
    });

    const caps = await client.getCapabilities();
    expect(caps.auth.mode).toBe("personal");
    expect(client.getCsrfToken()).toBe("csrf-mem-token-123");
    expect(recorded[0].init?.credentials).toBe("same-origin");

    let caught: unknown;
    try {
      await client.createConnection({
        name: "upstream-1",
        url: "https://upstream.example.com/mcp",
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(ApiError);
    const apiErr = caught as ApiError;
    expect(apiErr.status).toBe(403);
    expect(apiErr.specId).toBe("E-mcp-gateway-002");
    expect(apiErr.traceId).toBe("trace-sod-1");

    const postHeaders = recorded[1].init?.headers as Record<string, string>;
    expect(recorded[1].init?.credentials).toBe("same-origin");
    expect(postHeaders["X-CSRF-Token"]).toBe("csrf-mem-token-123");

    await client.logoutConsoleSession();
    expect(client.getCsrfToken()).toBeNull();
  });

  it("ships non-root multi-stage Dockerfile and hardened Mode A compose.yaml", () => {
    const dockerfile = readFileSync(join(repoRoot, "Dockerfile"), "utf8");
    const compose = readFileSync(join(repoRoot, "compose.yaml"), "utf8");

    expect(dockerfile).toContain("FROM node:22-alpine");
    expect(dockerfile).toContain("corepack enable");
    expect(dockerfile).toContain("pnpm install --frozen-lockfile");
    expect(dockerfile).toContain("USER node");
    expect(dockerfile).toContain("EXPOSE 8787");
    expect(dockerfile).toContain("HEALTHCHECK");
    expect(dockerfile).toContain("http://127.0.0.1:8787/healthz");
    expect(dockerfile).toContain("/app/data");

    expect(compose).toContain("127.0.0.1:8787:8787");
    expect(compose).toContain("gateway_data:/app/data");
    expect(compose).toContain("cap_drop:");
    expect(compose).toContain("- ALL");
    expect(compose).toContain("read_only: false");
    expect(compose).toContain("healthcheck:");
  });
});
