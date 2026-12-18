import { execFileSync } from "node:child_process";
import { request as httpRequest } from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  CONSOLE_STRICT_CSP,
  createFallbackHandler,
  createNodeServer,
  type NodeServerHandle,
} from "../../apps/node/src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const consolePkgDir = join(repoRoot, "packages/console");
const consoleDistDir = join(consolePkgDir, "dist");

interface ConsoleManifest {
  js: string;
  css: string;
  csp: string;
}

function sendRawHttpGet(
  port: number,
  rawPath: string
): Promise<{ statusCode: number; body: string; headers: Record<string, string | string[] | undefined> }> {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path: rawPath,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolveReq({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
            headers: res.headers,
          });
        });
      }
    );
    req.on("error", rejectReq);
    req.end();
  });
}

let manifest: ConsoleManifest;
const openServers: NodeServerHandle[] = [];

describe("Conformance: Node Runtime (@agentsea/mcp-gateway-node)", () => {
  beforeAll(async () => {
    execFileSync(process.execPath, ["build.mjs"], {
      cwd: consolePkgDir,
      stdio: "pipe",
    });
    const mod = (await import(
      `${pathToFileURL(join(consoleDistDir, "manifest.js")).href}?t=${Date.now()}`
    )) as { CONSOLE_MANIFEST: ConsoleManifest };
    manifest = mod.CONSOLE_MANIFEST;
  });

  afterEach(async () => {
    while (openServers.length > 0) {
      const srv = openServers.pop();
      if (srv) {
        await srv.close();
      }
    }
  });

  it("serves /console/, hashed assets with strict CSP and immutable cache, and delegates gateway routes", async () => {
    const handle = await createNodeServer({
      host: "127.0.0.1",
      port: 0,
      handler: createFallbackHandler({ authMode: "personal" }),
      consoleDistDir,
    });
    openServers.push(handle);

    expect(handle.port).toBeGreaterThan(0);
    expect(handle.url).toBe(`http://127.0.0.1:${handle.port}`);

    // Healthz and capabilities
    const healthRes = await fetch(`${handle.url}/healthz`);
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { status: string; service: string };
    expect(healthJson.status).toBe("ok");
    expect(healthJson.service).toBe("@agentsea/mcp-gateway");

    const capsRes = await fetch(`${handle.url}/api/v1/capabilities`);
    expect(capsRes.status).toBe(200);
    const capsJson = (await capsRes.json()) as {
      data: { auth: { mode: string }; plan: { tier: string } };
      meta: { requestId: string };
    };
    expect(capsJson.data.auth.mode).toBe("personal");
    expect(capsJson.data.plan.tier).toBe("free");
    expect(capsJson.meta.requestId.length).toBeGreaterThan(10);

    // Console entrypoint (/console/ and /console)
    for (const path of ["/console/", "/console"]) {
      const consoleRes = await fetch(`${handle.url}${path}`);
      expect(consoleRes.status).toBe(200);
      expect(consoleRes.headers.get("content-type")).toBe("text/html; charset=utf-8");
      expect(consoleRes.headers.get("content-security-policy")).toBe(CONSOLE_STRICT_CSP);
      expect(consoleRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(consoleRes.headers.get("x-frame-options")).toBe("DENY");
      expect(consoleRes.headers.get("cache-control")).toBe("no-store");
      const html = await consoleRes.text();
      expect(html).toContain(`/console/${manifest.js}`);
      expect(html).toContain(`/console/${manifest.css}`);
    }

    // Hashed JS bundle
    const jsRes = await fetch(`${handle.url}/console/${manifest.js}`);
    expect(jsRes.status).toBe(200);
    expect(jsRes.headers.get("content-type")).toBe("application/javascript; charset=utf-8");
    expect(jsRes.headers.get("cache-control")).toContain("immutable");
    expect(jsRes.headers.get("content-security-policy")).toBe(CONSOLE_STRICT_CSP);
    expect((await jsRes.text()).length).toBeGreaterThan(100);

    // Hashed CSS bundle
    const cssRes = await fetch(`${handle.url}/console/${manifest.css}`);
    expect(cssRes.status).toBe(200);
    expect(cssRes.headers.get("content-type")).toBe("text/css; charset=utf-8");
    expect(cssRes.headers.get("cache-control")).toContain("immutable");
    expect(await cssRes.text()).toContain("--ags-bg");

    // Non-GET write to /console/ rejected
    const postRes = await fetch(`${handle.url}/console/`, { method: "POST" });
    expect(postRes.status).toBe(405);
  });

  it("blocks path traversal attempts via both normalized fetch and raw unnormalized HTTP paths", async () => {
    const handle = await createNodeServer({
      host: "127.0.0.1",
      port: 0,
      handler: createFallbackHandler(),
      consoleDistDir,
    });
    openServers.push(handle);

    const fetchTraversal = await fetch(`${handle.url}/console/../../package.json`);
    expect([400, 404]).toContain(fetchTraversal.status);
    const fetchBody = await fetchTraversal.text();
    expect(fetchBody).not.toContain("@agentsea/mcp-gateway-monorepo");

    const rawPayloads = [
      "/console/../../package.json",
      "/console/%2e%2e/%2e%2e/package.json",
      "/console/..%2f..%2fpackage.json",
      "/console/..\\..\\package.json",
      "/console/manifest.js",
    ];

    for (const rawPath of rawPayloads) {
      const res = await sendRawHttpGet(handle.port, rawPath);
      expect([400, 404]).toContain(res.statusCode);
      expect(res.body).not.toContain("@agentsea/mcp-gateway-monorepo");
      expect(res.body).not.toContain("CONSOLE_MANIFEST");
    }
  });

  it("respects consoleEnabled=false and shuts down cleanly via close()", async () => {
    const handle = await createNodeServer({
      host: "127.0.0.1",
      port: 0,
      handler: createFallbackHandler({ consoleEnabled: false }),
      consoleDistDir,
      consoleEnabled: false,
    });

    const disabledRes = await fetch(`${handle.url}/console/`);
    expect(disabledRes.status).toBe(404);

    await handle.close();
    // Idempotent second close must not throw
    await handle.close();

    let failed = false;
    try {
      await fetch(`${handle.url}/healthz`);
    } catch {
      failed = true;
    }
    expect(failed).toBe(true);
  });
});
