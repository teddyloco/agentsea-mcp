/**
 * Node.js >=22 HTTP server adapter for @agentsea/mcp-gateway.
 * Uses @hono/node-server with strict-CSP static serving for /console/*,
 * traversal-hardened filesystem resolution, and graceful shutdown.
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import type { Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { createAdaptorServer, type HttpBindings, type Http2Bindings, type ServerType } from "@hono/node-server";
import { createUuidV7, GatewayError, type Handler } from "@agentsea/mcp-gateway";

export const CONSOLE_STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const HASHED_ASSET_PATTERN = /^app\.[a-f0-9]{8,64}\.(?:js|css)$/;
const UNSAFE_RAW_SEGMENT_PATTERN = /(?:^|\/)\.\.(?:\/|$)|%2e|%2f|%5c|%00|\\|\0/i;

const MIME_BY_EXT: Readonly<Record<string, string>> = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
});

export interface NodeServerOptions {
  host?: string;
  port?: number;
  handler: Handler;
  consoleDistDir?: string;
  consoleEnabled?: boolean;
  registerSignals?: boolean;
}

export interface NodeServerHandle {
  readonly server: ServerType;
  readonly host: string;
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

export function resolveDefaultConsoleDistDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../../../packages/console/dist"),
    resolve(here, "../../../../packages/console/dist"),
    resolve(process.cwd(), "packages/console/dist"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return candidates[0];
}

function buildConsoleSecurityHeaders(contentType: string, immutable: boolean): Headers {
  const headers = new Headers({
    "Content-Type": contentType,
    "Content-Security-Policy": CONSOLE_STRICT_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": immutable ? "public, max-age=31536000, immutable" : "no-store",
  });
  return headers;
}

function extractRawPathname(rawTarget: string): string {
  const qIndex = rawTarget.indexOf("?");
  const hIndex = rawTarget.indexOf("#");
  let end = rawTarget.length;
  if (qIndex !== -1 && qIndex < end) {
    end = qIndex;
  }
  if (hIndex !== -1 && hIndex < end) {
    end = hIndex;
  }
  return rawTarget.slice(0, end);
}

function createErrorResponse(err: GatewayError, extraHeaders?: Record<string, string>): Response {
  const traceId = createUuidV7();
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Content-Security-Policy": CONSOLE_STRICT_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    ...(extraHeaders ?? {}),
  });
  return new Response(JSON.stringify(err.toEnvelope(traceId)), {
    status: err.httpStatus,
    headers,
  });
}

function serveConsoleRequest(
  request: Request,
  rawPathname: string,
  consoleDistDir: string
): Response {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(
      JSON.stringify({
        error: {
          code: "method_not_allowed",
          message: "Console only accepts GET and HEAD requests",
          traceId: createUuidV7(),
        },
      }),
      {
        status: 405,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          Allow: "GET, HEAD",
          "Content-Security-Policy": CONSOLE_STRICT_CSP,
          "X-Content-Type-Options": "nosniff",
        },
      }
    );
  }

  if (UNSAFE_RAW_SEGMENT_PATTERN.test(rawPathname)) {
    return createErrorResponse(
      new GatewayError("BAD_REQUEST", "Invalid console asset path")
    );
  }

  let relSubpath = rawPathname === "/console" ? "" : rawPathname.slice("/console/".length);
  try {
    relSubpath = decodeURIComponent(relSubpath);
  } catch (err) {
    const detail = err instanceof Error ? err.message : "invalid encoding";
    return createErrorResponse(
      new GatewayError("BAD_REQUEST", `Malformed percent-encoding in console path: ${detail}`)
    );
  }

  if (
    relSubpath.includes("..") ||
    relSubpath.includes("\\") ||
    relSubpath.includes("\0") ||
    relSubpath.startsWith("/")
  ) {
    return createErrorResponse(
      new GatewayError("BAD_REQUEST", "Path traversal rejected")
    );
  }

  if (!existsSync(consoleDistDir)) {
    return createErrorResponse(
      new GatewayError("NOT_FOUND", "Console static bundle not found")
    );
  }

  const realRoot = realpathSync(consoleDistDir);
  const requestedFile = relSubpath === "" ? "index.html" : relSubpath;

  // Never serve dotfiles or TypeScript declaration files.
  const segments = requestedFile.split("/");
  if (
    segments.some((seg) => seg === "" || seg.startsWith(".") || seg === "..") ||
    requestedFile.endsWith(".d.ts") ||
    requestedFile === "manifest.js"
  ) {
    return createErrorResponse(new GatewayError("NOT_FOUND", "Console asset not found"));
  }

  const candidatePath = resolve(realRoot, requestedFile);
  if (candidatePath !== realRoot && !candidatePath.startsWith(realRoot + sep)) {
    return createErrorResponse(new GatewayError("BAD_REQUEST", "Path traversal rejected"));
  }

  let realTarget: string;
  try {
    realTarget = realpathSync(candidatePath);
  } catch (err) {
    const code = err && typeof err === "object" && "code" in err ? String(err.code) : "ENOENT";
    if (code === "ENOENT" || code === "ENOTDIR") {
      return createErrorResponse(new GatewayError("NOT_FOUND", "Console asset not found"));
    }
    return createErrorResponse(
      new GatewayError("INTERNAL_ERROR", `Failed to resolve console asset (${code})`)
    );
  }

  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + sep)) {
    return createErrorResponse(new GatewayError("BAD_REQUEST", "Symlink escape rejected"));
  }

  const stats = statSync(realTarget);
  if (!stats.isFile()) {
    return createErrorResponse(new GatewayError("NOT_FOUND", "Console asset not found"));
  }

  const ext = extname(realTarget).toLowerCase();
  const contentType = MIME_BY_EXT[ext];
  if (!contentType) {
    return createErrorResponse(new GatewayError("NOT_FOUND", "Unsupported console asset type"));
  }

  const immutable = HASHED_ASSET_PATTERN.test(requestedFile);
  const headers = buildConsoleSecurityHeaders(contentType, immutable);
  const bytes = readFileSync(realTarget);
  headers.set("Content-Length", String(bytes.byteLength));

  return new Response(request.method === "HEAD" ? null : bytes, {
    status: 200,
    headers,
  });
}

function isConsolePath(pathname: string): boolean {
  return pathname === "/console" || pathname.startsWith("/console/");
}

export async function createNodeServer(options: NodeServerOptions): Promise<NodeServerHandle> {
  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 8787;
  const consoleEnabled = options.consoleEnabled ?? true;
  const consoleDistDir = options.consoleDistDir ?? resolveDefaultConsoleDistDir();

  const fetchAdapter = async (
    request: Request,
    env: HttpBindings | Http2Bindings
  ): Promise<Response> => {
    const rawTarget = "incoming" in env && env.incoming.url ? env.incoming.url : request.url;
    const rawPathname = rawTarget.startsWith("http://") || rawTarget.startsWith("https://")
      ? extractRawPathname(new URL(rawTarget).pathname)
      : extractRawPathname(rawTarget);

    if (isConsolePath(rawPathname)) {
      if (!consoleEnabled) {
        return createErrorResponse(new GatewayError("NOT_FOUND", "Console is disabled"));
      }
      return serveConsoleRequest(request, rawPathname, consoleDistDir);
    }

    const parsedPathname = new URL(request.url).pathname;
    if (isConsolePath(parsedPathname)) {
      if (!consoleEnabled) {
        return createErrorResponse(new GatewayError("NOT_FOUND", "Console is disabled"));
      }
      return serveConsoleRequest(request, parsedPathname, consoleDistDir);
    }

    return options.handler(request);
  };

  const server = createAdaptorServer({
    fetch: fetchAdapter,
    hostname: host,
    overrideGlobalObjects: false,
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    const onError = (err: Error): void => {
      server.off("listening", onListening);
      rejectListen(err);
    };
    const onListening = (): void => {
      server.off("error", onError);
      resolveListen();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(requestedPort, host);
  });

  const addr = server.address() as AddressInfo | null;
  const actualPort = addr && typeof addr === "object" ? addr.port : requestedPort;
  const displayHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const url = `http://${displayHost}:${actualPort}`;

  let closed = false;
  let signalCleanup: (() => void) | undefined;

  const close = async (): Promise<void> => {
    if (closed) {
      return;
    }
    closed = true;
    signalCleanup?.();
    signalCleanup = undefined;

    await new Promise<void>((resolveClose, rejectClose) => {
      const httpServer = server as HttpServer;
      if (typeof httpServer.closeIdleConnections === "function") {
        httpServer.closeIdleConnections();
      }
      server.close((err?: Error) => {
        if (err && (err as NodeJS.ErrnoException).code !== "ERR_SERVER_NOT_RUNNING") {
          rejectClose(err);
          return;
        }
        resolveClose();
      });
    });
  };

  if (options.registerSignals) {
    const onSignal = (): void => {
      void close();
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);
    signalCleanup = () => {
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
    };
  }

  return {
    server,
    host,
    port: actualPort,
    url,
    close,
  };
}
