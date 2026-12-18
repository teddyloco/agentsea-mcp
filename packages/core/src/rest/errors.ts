/**
 * Consistent REST JSON response envelopes, error mapping, and Separation of Duties
 * write guard fallback for `@agentsea/mcp-gateway`.
 *
 * Canonical specs: BR-mcp-gateway-002, E-mcp-gateway-001..008, TECH-SPEC.md §5.
 */

import { ZodError } from "zod";
import {
  GatewayError,
  SCOPES,
  type ErrorEnvelope,
  type JsonObject,
  type Principal,
  type SuccessEnvelope,
} from "../contracts.js";
import { redactSecrets } from "../observability/audit.js";

const WRITE_METHODS: ReadonlySet<string> = new Set(["POST", "PATCH", "PUT", "DELETE"]);

export interface JsonSuccessOptions {
  requestId: string;
  status?: number;
  nextCursor?: string;
  headers?: HeadersInit;
}

function applySecurityHeaders(headers: Headers, requestId: string): void {
  headers.set("x-request-id", requestId);
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
}

/**
 * Builds a consistent JSON success response `{ data, meta: { requestId, nextCursor? } }`.
 */
export function jsonSuccess<T>(data: T, opts: JsonSuccessOptions | string): Response {
  const normalized: JsonSuccessOptions =
    typeof opts === "string" ? { requestId: opts } : opts;
  const status = normalized.status ?? 200;

  const envelope: SuccessEnvelope<T> = {
    data,
    meta: {
      requestId: normalized.requestId,
      ...(normalized.nextCursor !== undefined ? { nextCursor: normalized.nextCursor } : {}),
    },
  };

  const headers = new Headers(normalized.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  applySecurityHeaders(headers, normalized.requestId);

  return new Response(JSON.stringify(envelope), { status, headers });
}

/**
 * Builds a `204 No Content` response carrying standard request and security headers.
 */
export function noContentResponse(requestId: string): Response {
  const headers = new Headers();
  applySecurityHeaders(headers, requestId);
  return new Response(null, { status: 204, headers });
}

/**
 * Maps any thrown error into the canonical Gateway error envelope
 * `{ error: { code, specId?, message, traceId, details? } }`.
 * Never leaks secrets or internal stack traces.
 */
export function errorToResponse(err: unknown, traceId: string): Response {
  let gatewayErr: GatewayError;

  if (err instanceof GatewayError) {
    gatewayErr = err;
  } else if (err instanceof ZodError) {
    const issues = err.issues.map((issue) => ({
      path: issue.path.join("."),
      message: issue.message,
      code: issue.code,
    }));
    gatewayErr = new GatewayError("UNPROCESSABLE", "Request validation failed", {
      details: { issues },
    });
  } else if (err instanceof SyntaxError) {
    gatewayErr = new GatewayError("BAD_REQUEST", "Malformed JSON request body");
  } else {
    gatewayErr = new GatewayError("INTERNAL_ERROR", "Internal server error");
  }

  const rawEnvelope = gatewayErr.toEnvelope(traceId);
  const safeEnvelope: ErrorEnvelope = {
    error: {
      code: rawEnvelope.error.code,
      ...(rawEnvelope.error.specId ? { specId: rawEnvelope.error.specId } : {}),
      message: redactSecrets(rawEnvelope.error.message),
      traceId: rawEnvelope.error.traceId,
      ...(rawEnvelope.error.details
        ? { details: redactSecrets(rawEnvelope.error.details) as JsonObject }
        : {}),
    },
  };

  const headers = new Headers();
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("x-trace-id", traceId);
  applySecurityHeaders(headers, traceId);

  if (gatewayErr.httpStatus === 401) {
    headers.set("www-authenticate", 'Bearer realm="agentsea-mcp-gateway"');
  }
  if (gatewayErr.retryAfterSeconds !== undefined) {
    headers.set("retry-after", String(Math.max(1, Math.ceil(gatewayErr.retryAfterSeconds))));
  }

  return new Response(JSON.stringify(safeEnvelope), {
    status: gatewayErr.httpStatus,
    headers,
  });
}

/**
 * Default Separation of Duties write guard (`BR-mcp-gateway-002` / `E-mcp-gateway-002`).
 * Blocks any state-mutating method (`POST`, `PATCH`, `PUT`, `DELETE`) when the caller's
 * token carries BOTH `mcp:manage` and `mcp:invoke`.
 */
export function defaultEnforceWriteGuard(
  principal: Principal,
  method: string,
  path: string
): void {
  const upperMethod = method.toUpperCase();
  if (!WRITE_METHODS.has(upperMethod)) {
    return;
  }
  const hasManage = principal.scopes.includes(SCOPES.MCP_MANAGE);
  const hasInvoke = principal.scopes.includes(SCOPES.MCP_INVOKE);
  if (hasManage && hasInvoke) {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Token carrying both mcp:manage and mcp:invoke cannot perform write operations",
      { details: { method: upperMethod, path } }
    );
  }
}
