/**
 * HTTP transport security hardening for @agentsea/mcp-gateway:
 * - DNS-rebinding Host validation
 * - Strict CORS Origin guard & preflight handling
 * - Bounded streaming body reader (Content-Length + actual byte count, 413 E-mcp-gateway-006)
 * - Security response headers & CSP helper
 */

import {
  GatewayError,
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
  createUuidV7,
  type ErrorEnvelope,
} from "../contracts.js";

export { MCP_MAX_BODY_BYTES, REST_MAX_BODY_BYTES };

export const DEFAULT_ALLOWED_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
] as const;

export const DEFAULT_ALLOWED_HEADERS = [
  "Authorization",
  "Content-Type",
  "Accept",
  "Mcp-Session-Id",
  "MCP-Protocol-Version",
  "Mcp-Method",
  "Mcp-Name",
  "Idempotency-Key",
  "Artifact-Intent",
  "X-CSRF-Token",
] as const;

export const DEFAULT_EXPOSED_HEADERS = [
  "Mcp-Session-Id",
  "MCP-Protocol-Version",
  "X-Trace-Id",
] as const;

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const FORBIDDEN_HOST_CHARS = /[\s/\\?#@,]/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const CONTENT_LENGTH_RE = /^\d+$/;

export interface SecurityHeadersOptions {
  contentSecurityPolicy?: string;
  strictTransportSecurity?: string;
}

export interface HostCheckResult {
  allowed: boolean;
  host: string | null;
  status?: 403 | 421;
  reason?: string;
  response?: Response;
}

export interface OriginCheckOptions {
  blockHostileOriginOnSafeMethods?: boolean;
  allowedMethods?: readonly string[];
  allowedHeaders?: readonly string[];
  exposedHeaders?: readonly string[];
  maxAgeSeconds?: number;
  allowCredentials?: boolean;
}

export interface OriginCheckResult {
  allowed: boolean;
  origin: string | null;
  isPreflight: boolean;
  status?: 403;
  reason?: string;
  corsHeaders: Record<string, string>;
  response?: Response;
}

export interface HardeningOptions {
  allowedHosts?: readonly string[];
  allowedOrigins?: readonly string[];
  hostRejectionStatus?: 421 | 403;
  allowedMethods?: readonly string[];
  allowedHeaders?: readonly string[];
  exposedHeaders?: readonly string[];
  corsMaxAgeSeconds?: number;
  allowCredentials?: boolean;
}

export interface Hardening {
  checkHost(request: Request, allowedHosts?: readonly string[]): HostCheckResult;
  checkOrigin(
    request: Request,
    allowedOrigins?: readonly string[],
    opts?: OriginCheckOptions
  ): OriginCheckResult;
  readBoundedBody(request: Request, maxBytes: number): Promise<Uint8Array>;
  readBoundedText(request: Request, maxBytes: number): Promise<string>;
  applySecurityHeaders(headers: Headers, opts?: SecurityHeadersOptions): Headers;
}

interface ParsedHost {
  host: string;
  hostname: string;
  port: string;
}

function parseHostToken(raw: string, allowBareIpv6: boolean): ParsedHost | null {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "*" ||
    FORBIDDEN_HOST_CHARS.test(trimmed) ||
    CONTROL_CHARS.test(trimmed)
  ) {
    return null;
  }

  let candidate = trimmed;
  if (allowBareIpv6 && candidate.includes(":") && !candidate.startsWith("[")) {
    // Distinguish bare IPv6 (e.g. "::1") from host:port (e.g. "localhost:8787").
    const firstColon = candidate.indexOf(":");
    const lastColon = candidate.lastIndexOf(":");
    if (firstColon !== lastColon) {
      candidate = `[${candidate}]`;
    }
  }

  // Extract explicit port before URL parsing so default ports like :80 are preserved.
  let explicitPort = "";
  let hostWithoutPort = candidate;
  if (candidate.startsWith("[")) {
    const closeBracket = candidate.indexOf("]");
    if (closeBracket === -1) {
      return null;
    }
    hostWithoutPort = candidate.slice(0, closeBracket + 1);
    const rest = candidate.slice(closeBracket + 1);
    if (rest.length > 0) {
      if (!rest.startsWith(":")) {
        return null;
      }
      explicitPort = rest.slice(1);
    }
  } else {
    const colonIdx = candidate.indexOf(":");
    if (colonIdx !== -1) {
      if (candidate.indexOf(":", colonIdx + 1) !== -1) {
        return null;
      }
      hostWithoutPort = candidate.slice(0, colonIdx);
      explicitPort = candidate.slice(colonIdx + 1);
    }
  }

  if (explicitPort !== "") {
    if (!/^\d{1,5}$/.test(explicitPort)) {
      return null;
    }
    const portNum = Number(explicitPort);
    if (portNum < 1 || portNum > 65535) {
      return null;
    }
  }

  let url: URL;
  try {
    url = new URL(`http://${hostWithoutPort}`);
  } catch {
    return null;
  }

  if (
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    return null;
  }

  const normalizedHostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (normalizedHostname.length === 0) {
    return null;
  }

  const normalizedPort = explicitPort;
  const normalizedHost = normalizedPort
    ? `${normalizedHostname}:${normalizedPort}`
    : normalizedHostname;

  return {
    host: normalizedHost,
    hostname: normalizedHostname,
    port: normalizedPort,
  };
}

function normalizeOriginToken(raw: string): string | null {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "*" ||
    trimmed.toLowerCase() === "null" ||
    CONTROL_CHARS.test(trimmed)
  ) {
    return null;
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return null;
  }

  // Origin header must be strictly scheme://host[:port] with no path/query/hash/userinfo.
  if (
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.origin !== trimmed
  ) {
    return null;
  }

  return url.origin;
}

function makeRejectionResponse(
  status: 403 | 421,
  code: string,
  message: string,
  extraHeaders?: Record<string, string>
): Response {
  const envelope: ErrorEnvelope = {
    error: {
      code,
      message,
      traceId: createUuidV7(),
    },
  };
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, {
    contentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'",
  });
  return new Response(JSON.stringify(envelope), { status, headers });
}

export function applySecurityHeaders(
  headers: Headers,
  opts?: SecurityHeadersOptions
): Headers {
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (opts?.contentSecurityPolicy) {
    headers.set("Content-Security-Policy", opts.contentSecurityPolicy);
  }
  if (opts?.strictTransportSecurity) {
    headers.set("Strict-Transport-Security", opts.strictTransportSecurity);
  }
  return headers;
}

export function checkHost(
  request: Request,
  allowedHosts: readonly string[],
  rejectionStatus: 421 | 403 = 421
): HostCheckResult {
  const headerHost = request.headers.get("host");
  let rawHost: string | null = headerHost;

  if (rawHost === null) {
    try {
      rawHost = new URL(request.url).host;
    } catch {
      rawHost = null;
    }
  }

  if (rawHost === null) {
    const reason = "Missing Host header";
    return {
      allowed: false,
      host: null,
      status: rejectionStatus,
      reason,
      response: makeRejectionResponse(rejectionStatus, "host_not_allowed", reason),
    };
  }

  const parsedIncoming = parseHostToken(rawHost, false);
  if (!parsedIncoming) {
    const reason = "Malformed Host header";
    return {
      allowed: false,
      host: rawHost,
      status: rejectionStatus,
      reason,
      response: makeRejectionResponse(rejectionStatus, "host_not_allowed", reason),
    };
  }

  const matched = allowedHosts.some((entry) => {
    const parsedAllowed = parseHostToken(entry, true);
    if (!parsedAllowed) {
      return false;
    }
    if (parsedAllowed.port !== "") {
      return parsedIncoming.host === parsedAllowed.host;
    }
    return parsedIncoming.hostname === parsedAllowed.hostname;
  });

  if (!matched) {
    const reason = `Host '${parsedIncoming.host}' is not in the allowed hosts list`;
    return {
      allowed: false,
      host: parsedIncoming.host,
      status: rejectionStatus,
      reason,
      response: makeRejectionResponse(rejectionStatus, "host_not_allowed", reason),
    };
  }

  return {
    allowed: true,
    host: parsedIncoming.host,
  };
}

export function checkOrigin(
  request: Request,
  allowedOrigins: readonly string[],
  opts?: OriginCheckOptions
): OriginCheckResult {
  const method = request.method.toUpperCase();
  const rawOrigin = request.headers.get("origin");
  const isPreflight =
    method === "OPTIONS" &&
    (rawOrigin !== null || request.headers.has("access-control-request-method"));

  const allowedMethods = opts?.allowedMethods ?? DEFAULT_ALLOWED_METHODS;
  const allowedHeaders = opts?.allowedHeaders ?? DEFAULT_ALLOWED_HEADERS;
  const exposedHeaders = opts?.exposedHeaders ?? DEFAULT_EXPOSED_HEADERS;
  const maxAgeSeconds = opts?.maxAgeSeconds ?? 600;

  // Non-browser clients do not send Origin.
  if (rawOrigin === null) {
    if (isPreflight) {
      const reason = "CORS preflight requires an allowed Origin header";
      return {
        allowed: false,
        origin: null,
        isPreflight: true,
        status: 403,
        reason,
        corsHeaders: { Vary: "Origin" },
        response: makeRejectionResponse(403, "origin_not_allowed", reason, {
          Vary: "Origin",
        }),
      };
    }

    if (method === "OPTIONS") {
      const headers = new Headers({
        Allow: allowedMethods.join(", "),
        Vary: "Origin",
      });
      applySecurityHeaders(headers);
      return {
        allowed: true,
        origin: null,
        isPreflight: true,
        corsHeaders: { Vary: "Origin" },
        response: new Response(null, { status: 204, headers }),
      };
    }

    return {
      allowed: true,
      origin: null,
      isPreflight: false,
      corsHeaders: {},
    };
  }

  const normalizedIncoming = normalizeOriginToken(rawOrigin);
  const normalizedAllowlist = new Set<string>();
  for (const entry of allowedOrigins) {
    const normalized = normalizeOriginToken(entry);
    if (normalized !== null) {
      normalizedAllowlist.add(normalized);
    }
  }

  const isAllowedOrigin =
    normalizedIncoming !== null && normalizedAllowlist.has(normalizedIncoming);

  if (!isAllowedOrigin) {
    const shouldReject =
      isPreflight ||
      STATE_CHANGING_METHODS.has(method) ||
      Boolean(opts?.blockHostileOriginOnSafeMethods);

    if (shouldReject) {
      const reason = "Origin is not permitted by CORS policy";
      return {
        allowed: false,
        origin: rawOrigin,
        isPreflight,
        status: 403,
        reason,
        corsHeaders: { Vary: "Origin" },
        response: makeRejectionResponse(403, "origin_not_allowed", reason, {
          Vary: "Origin",
        }),
      };
    }

    // Safe read method with untrusted Origin: do not emit Access-Control-Allow-Origin.
    return {
      allowed: true,
      origin: rawOrigin,
      isPreflight: false,
      corsHeaders: { Vary: "Origin" },
    };
  }

  const corsHeaders: Record<string, string> = {
    "Access-Control-Allow-Origin": normalizedIncoming,
    "Access-Control-Expose-Headers": exposedHeaders.join(", "),
    Vary: "Origin",
  };
  if (opts?.allowCredentials) {
    corsHeaders["Access-Control-Allow-Credentials"] = "true";
  }

  if (isPreflight) {
    const preflightHeaders = new Headers({
      ...corsHeaders,
      "Access-Control-Allow-Methods": allowedMethods.join(", "),
      "Access-Control-Allow-Headers": allowedHeaders.join(", "),
      "Access-Control-Max-Age": String(maxAgeSeconds),
      Vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
    });
    applySecurityHeaders(preflightHeaders);
    return {
      allowed: true,
      origin: normalizedIncoming,
      isPreflight: true,
      corsHeaders,
      response: new Response(null, { status: 204, headers: preflightHeaders }),
    };
  }

  return {
    allowed: true,
    origin: normalizedIncoming,
    isPreflight: false,
    corsHeaders,
  };
}

export async function readBoundedBody(
  request: Request,
  maxBytes: number
): Promise<Uint8Array> {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new GatewayError(
      "INTERNAL_ERROR",
      "Invalid maxBytes configuration for bounded body reader"
    );
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!CONTENT_LENGTH_RE.test(trimmed)) {
      throw new GatewayError("BAD_REQUEST", "Invalid Content-Length header");
    }
    const declaredLength = Number(trimmed);
    if (!Number.isSafeInteger(declaredLength) || declaredLength > maxBytes) {
      throw new GatewayError(
        "PAYLOAD_TOO_LARGE",
        `Request payload exceeds maximum allowed size of ${maxBytes} bytes`,
        {
          details: {
            maxBytes,
            contentLength: Number.isSafeInteger(declaredLength) ? declaredLength : -1,
          },
        }
      );
    }
  }

  if (request.body === null) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let exceeded = false;

  let cancelReason: string | undefined;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        exceeded = true;
        break;
      }
      chunks.push(value);
    }
  } finally {
    if (exceeded) {
      await reader.cancel("payload_too_large").catch((err: unknown) => {
        cancelReason = err instanceof Error ? err.message : String(err);
      });
    }
    reader.releaseLock();
  }

  if (exceeded) {
    throw new GatewayError(
      "PAYLOAD_TOO_LARGE",
      `Request payload exceeds maximum allowed size of ${maxBytes} bytes`,
      {
        details: {
          maxBytes,
          receivedBytes: totalBytes,
          ...(cancelReason ? { streamCancelNote: cancelReason } : {}),
        },
      }
    );
  }

  if (chunks.length === 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1) {
    return chunks[0];
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function readBoundedText(
  request: Request,
  maxBytes: number
): Promise<string> {
  const bytes = await readBoundedBody(request, maxBytes);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Invalid UTF-8 sequence";
    throw new GatewayError("BAD_REQUEST", `Request body is not valid UTF-8: ${message}`);
  }
}

export function createHardening(options: HardeningOptions = {}): Hardening {
  const defaultAllowedHosts = options.allowedHosts ?? [];
  const defaultAllowedOrigins = options.allowedOrigins ?? [];
  const hostRejectionStatus = options.hostRejectionStatus ?? 421;

  return {
    checkHost(
      request: Request,
      allowedHosts: readonly string[] = defaultAllowedHosts
    ): HostCheckResult {
      return checkHost(request, allowedHosts, hostRejectionStatus);
    },
    checkOrigin(
      request: Request,
      allowedOrigins: readonly string[] = defaultAllowedOrigins,
      opts?: OriginCheckOptions
    ): OriginCheckResult {
      return checkOrigin(request, allowedOrigins, {
        allowedMethods: options.allowedMethods,
        allowedHeaders: options.allowedHeaders,
        exposedHeaders: options.exposedHeaders,
        maxAgeSeconds: options.corsMaxAgeSeconds,
        allowCredentials: options.allowCredentials,
        ...opts,
      });
    },
    readBoundedBody,
    readBoundedText,
    applySecurityHeaders,
  };
}
