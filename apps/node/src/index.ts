/**
 * Node.js runtime entrypoint for @agentsea/mcp-gateway-node.
 * Never auto-starts when imported in tests; starts only when invoked directly.
 * Accepts an injectable Handler so W-MERGE can wire createGateway(...) cleanly.
 */

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createConfig,
  createGateway,
  createUuidV7,
  GatewayError,
  SUPPORTED_MCP_PROTOCOLS,
  type AuthMode,
  type GatewayInstance,
  type Handler,
} from "@agentsea/mcp-gateway";
import {
  CONSOLE_STRICT_CSP,
  createNodeServer,
  resolveDefaultConsoleDistDir,
  type NodeServerHandle,
  type NodeServerOptions,
} from "./server.js";

export {
  CONSOLE_STRICT_CSP,
  createNodeServer,
  resolveDefaultConsoleDistDir,
  type NodeServerHandle,
  type NodeServerOptions,
};

export interface FallbackHandlerOptions {
  authMode?: AuthMode;
  publicBaseUrl?: string;
  consoleEnabled?: boolean;
  version?: string;
}

export interface StartNodeRuntimeOptions {
  host?: string;
  port?: number;
  handler?: Handler;
  useFallbackHandler?: boolean;
  consoleDistDir?: string;
  consoleEnabled?: boolean;
  registerSignals?: boolean;
  env?: NodeJS.ProcessEnv;
}

const VALID_AUTH_MODES: ReadonlySet<AuthMode> = new Set([
  "personal",
  "disabled",
  "required",
  "optional",
]);

function parseAuthMode(raw?: string): AuthMode {
  if (raw && VALID_AUTH_MODES.has(raw as AuthMode)) {
    return raw as AuthMode;
  }
  return "personal";
}

function parsePort(raw: string | undefined, fallback: number): number {
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new RangeError(`Invalid PORT environment variable: ${raw}`);
  }
  return parsed;
}

function parseBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined) {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  return fallback;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/**
 * Minimal Wave 1 standalone handler providing /healthz, /, /llms.txt, and /api/v1/capabilities.
 * W-MERGE replaces this handler with createGateway(...) when wiring all 10 core modules.
 */
export function createFallbackHandler(options: FallbackHandlerOptions = {}): Handler {
  const authMode = options.authMode ?? "personal";
  const publicBaseUrl = options.publicBaseUrl ?? "http://127.0.0.1:8787";
  const consoleEnabled = options.consoleEnabled ?? true;
  const version = options.version ?? "1.0.0";

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/healthz") {
      return jsonResponse({
        status: "ok",
        service: "@agentsea/mcp-gateway",
        version,
        authMode,
        timestamp: Date.now(),
      });
    }

    if (request.method === "GET" && pathname === "/") {
      return jsonResponse({
        service: "@agentsea/mcp-gateway",
        brand: "AgentSea",
        version,
        publicBaseUrl,
        endpoints: {
          healthz: "/healthz",
          capabilities: "/api/v1/capabilities",
          mcp: "/mcp",
          console: consoleEnabled ? "/console/" : null,
          llms: "/llms.txt",
        },
      });
    }

    if (request.method === "GET" && pathname === "/llms.txt") {
      const text = [
        "# AgentSea MCP Gateway",
        `Base URL: ${publicBaseUrl}`,
        `MCP Streamable HTTP: ${publicBaseUrl}/mcp`,
        `Supported MCP Protocols: ${SUPPORTED_MCP_PROTOCOLS.join(", ")}`,
        `Capabilities: ${publicBaseUrl}/api/v1/capabilities`,
        `Web Console: ${publicBaseUrl}/console/`,
      ].join("\n");
      return new Response(text, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    if (request.method === "GET" && pathname === "/api/v1/capabilities") {
      return jsonResponse({
        data: {
          version,
          auth: { mode: authMode },
          plan: { tier: "free" },
          transports: ["streamable-http"],
          protocols: SUPPORTED_MCP_PROTOCOLS,
          features: {
            console: consoleEnabled,
            kitSkills: false,
            shield: false,
          },
        },
        meta: {
          requestId: createUuidV7(),
        },
      });
    }

    const traceId = createUuidV7();
    const notFound = new GatewayError("NOT_FOUND", `Route not found: ${pathname}`);
    return jsonResponse(notFound.toEnvelope(traceId), notFound.httpStatus);
  };
}

export async function startNodeRuntime(
  options: StartNodeRuntimeOptions = {}
): Promise<NodeServerHandle> {
  const env = options.env ?? process.env;
  const host = options.host ?? env.HOST ?? "127.0.0.1";
  const port = options.port ?? parsePort(env.PORT, 8787);
  const authMode = parseAuthMode(env.AUTH_MODE);
  const consoleEnabled = options.consoleEnabled ?? parseBoolean(env.CONSOLE_ENABLED, true);
  const publicBaseUrl = env.PUBLIC_BASE_URL ?? `http://${host}:${port}`;
  const consoleDistDir = options.consoleDistDir ?? env.CONSOLE_DIST_DIR ?? resolveDefaultConsoleDistDir();

  let gateway: GatewayInstance | undefined;
  let handler: Handler;

  if (options.handler) {
    handler = options.handler;
  } else if (options.useFallbackHandler) {
    handler = createFallbackHandler({
      authMode,
      publicBaseUrl,
      consoleEnabled,
    });
  } else {
    const allowDevVaultFallback =
      parseBoolean(env.ALLOW_DEV_VAULT_FALLBACK, false) ||
      (authMode === "disabled" && !env.VAULT_KEYRING_JSON);
    const config = createConfig(
      {
        ...env,
        HOST: host,
        PORT: String(port),
        PUBLIC_BASE_URL: publicBaseUrl,
      },
      { allowDevTestVaultFallback: allowDevVaultFallback }
    );
    gateway = createGateway({
      config,
      consoleEnabled,
    });
    handler = gateway.handler;
  }

  const handle = await createNodeServer({
    host,
    port,
    handler,
    consoleDistDir,
    consoleEnabled,
    registerSignals: options.registerSignals ?? false,
  });

  if (!gateway) {
    return handle;
  }

  const ownedGateway = gateway;
  return {
    ...handle,
    async close() {
      try {
        await handle.close();
      } finally {
        ownedGateway.close();
      }
    },
  };
}

function isDirectEntrypoint(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) {
    return false;
  }
  return resolve(fileURLToPath(import.meta.url)) === resolve(argv1);
}

if (isDirectEntrypoint()) {
  const handle = await startNodeRuntime({ registerSignals: true });
  process.stdout.write(
    `[agentsea-mcp-gateway] listening on ${handle.url} (console: ${handle.url}/console/)\n`
  );
}
