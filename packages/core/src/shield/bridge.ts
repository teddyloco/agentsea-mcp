/**
 * Read-only HTTP bridge to `ags-gateway-shield` and `shield_quota_status` MCP tool.
 * - Queries `${shieldUrl}/api/v1/quota/status` (falling back to `/api/v1/status` on 404 unless fixed).
 * - Uses strict AbortSignal.timeout(timeoutMs) (default 3000ms) and redirect: "manual".
 * - Strict truthfulness invariant: never fabricates quota counters, never throws unhandled errors,
 *   and never leaks bearer tokens or raw secrets.
 */

import {
  GatewayError,
  defaultClock,
  type Clock,
  type JsonObject,
  type McpToolCallResult,
  type McpToolDefinition,
  type RequestContext,
  type ShieldQuotaStatus,
  type TenantId,
} from "../contracts.js";
import {
  makeUnavailableShieldStatus,
  parseShieldStatusResponse,
} from "./quota.js";

export const DEFAULT_SHIELD_TIMEOUT_MS = 3_000;
export const MAX_SHIELD_TIMEOUT_MS = 30_000;
const MAX_SHIELD_BODY_BYTES = 1_048_576; // 1 MiB

export type ShieldFetchFn = (
  input: string | URL | Request,
  init?: RequestInit
) => Promise<Response>;

export type ShieldEndpointPath = "/api/v1/quota/status" | "/api/v1/status";

export interface ShieldBridgeOptions {
  /** Base URL for ags-gateway-shield. Omit or leave empty when Shield is unconfigured. */
  url?: string;
  /** Optional bearer token sent in Authorization header (never exposed in outputs or errors). */
  token?: string;
  /** Request timeout in milliseconds (default 3000ms). */
  timeoutMs?: number;
  /** Explicit endpoint path. When omitted, tries /api/v1/quota/status and falls back to /api/v1/status on 404. */
  endpointPath?: ShieldEndpointPath;
  /** Injected clock for deterministic timestamps (defaults to defaultClock). */
  clock?: Clock;
  /** Injectable fetch implementation for deterministic unit tests (defaults to globalThis.fetch). */
  fetchFn?: ShieldFetchFn;
}

export interface ShieldQuotaQueryOptions {
  tenantId?: TenantId;
  signal?: AbortSignal;
}

export interface ShieldMcpTool {
  readonly definition: McpToolDefinition;
  handler(ctx: RequestContext, args?: JsonObject): Promise<McpToolCallResult>;
}

export interface ShieldBridge {
  /** True when a syntactically valid http(s) Shield URL without embedded credentials is configured. */
  readonly configured: boolean;
  /** Read-only query to ags-gateway-shield; never throws and never fabricates counters. */
  getQuotaStatus(opts?: ShieldQuotaQueryOptions): Promise<ShieldQuotaStatus>;
  /** Ready-to-register MCP tool definition & handler for `shield_quota_status`. */
  readonly mcpTool: ShieldMcpTool;
}

export const SHIELD_QUOTA_TOOL_DEFINITION: McpToolDefinition = {
  name: "shield_quota_status",
  description:
    "Read-only quota and account health summary from ags-gateway-shield. Returns available: false with null counters when Shield is unconfigured or unavailable.",
  inputSchema: {
    type: "object",
    properties: {},
    additionalProperties: false,
  },
  annotations: {
    readOnlyHint: true,
    idempotentHint: true,
  },
};

function sanitizeTimeout(timeoutMs: number | undefined): number {
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return DEFAULT_SHIELD_TIMEOUT_MS;
  }
  return Math.min(MAX_SHIELD_TIMEOUT_MS, Math.max(1, Math.floor(timeoutMs)));
}

function parseValidatedBaseUrl(rawUrl: string | undefined): {
  status: "unconfigured" | "invalid" | "valid";
  url?: URL;
} {
  if (rawUrl === undefined || rawUrl.trim().length === 0) {
    return { status: "unconfigured" };
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { status: "invalid" };
    }
    // Reject credentials embedded in URL to prevent accidental secret leakage.
    if (parsed.username.length > 0 || parsed.password.length > 0) {
      return { status: "invalid" };
    }
    return { status: "valid", url: parsed };
  } catch {
    return { status: "invalid" };
  }
}

function resolveCandidateEndpoints(
  baseUrl: URL,
  explicitPath?: ShieldEndpointPath
): string[] {
  const normalizedBase = baseUrl.toString().replace(/\/+$/, "");

  if (explicitPath) {
    return [`${normalizedBase}${explicitPath}`];
  }

  const cleanPathname = baseUrl.pathname.replace(/\/+$/, "");
  if (cleanPathname.endsWith("/api/v1/quota/status") || cleanPathname.endsWith("/api/v1/status")) {
    return [normalizedBase];
  }

  return [
    `${normalizedBase}/api/v1/quota/status`,
    `${normalizedBase}/api/v1/status`,
  ];
}

function createRequestSignal(timeoutMs: number, callerSignal?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!callerSignal) {
    return timeoutSignal;
  }
  return AbortSignal.any([callerSignal, timeoutSignal]);
}

function classifyFetchError(err: unknown, callerSignal?: AbortSignal): string {
  if (callerSignal?.aborted) {
    return "request_aborted";
  }
  if (err instanceof Error) {
    if (err.name === "TimeoutError" || err.name === "AbortError") {
      return "request_timeout";
    }
    const lower = err.message.toLowerCase();
    if (lower.includes("timeout") || lower.includes("timed out") || lower.includes("aborted")) {
      return "request_timeout";
    }
  }
  return "shield_unreachable";
}

function statusToJsonObject(status: ShieldQuotaStatus): JsonObject {
  return {
    available: status.available,
    source: status.source,
    checkedAt: status.checkedAt,
    limit: status.limit,
    remaining: status.remaining,
    resetAt: status.resetAt,
    healthyAccounts: status.healthyAccounts,
    reservedAccounts: status.reservedAccounts,
    ...(status.reason !== undefined ? { reason: status.reason } : {}),
  };
}

/**
 * Create the `shield_quota_status` MCP tool bound to an existing `ShieldBridge`.
 */
export function createShieldMcpTool(bridge: Pick<ShieldBridge, "getQuotaStatus">): ShieldMcpTool {
  return {
    definition: SHIELD_QUOTA_TOOL_DEFINITION,
    async handler(ctx: RequestContext, args: JsonObject = {}): Promise<McpToolCallResult> {
      if (typeof args !== "object" || args === null || Array.isArray(args)) {
        throw new GatewayError("BAD_REQUEST", "shield_quota_status arguments must be an object");
      }
      const keys = Object.keys(args);
      if (keys.length > 0) {
        throw new GatewayError(
          "BAD_REQUEST",
          `Unknown property "${keys[0]}" in shield_quota_status`
        );
      }

      const status = await bridge.getQuotaStatus({
        tenantId: ctx.principal.tenantId,
        signal: ctx.signal,
      });
      const structured = statusToJsonObject(status);
      return {
        content: [{ type: "text", text: JSON.stringify(structured) }],
        structuredContent: structured,
      };
    },
  };
}

/**
 * Create a read-only HTTP bridge to `ags-gateway-shield`.
 */
export function createShieldBridge(opts: ShieldBridgeOptions = {}): ShieldBridge {
  const clock: Clock = opts.clock ?? defaultClock;
  const fetchFn: ShieldFetchFn = opts.fetchFn ?? globalThis.fetch;
  const timeoutMs = sanitizeTimeout(opts.timeoutMs);
  const token = typeof opts.token === "string" && opts.token.trim().length > 0
    ? opts.token.trim()
    : undefined;
  const secretsToRedact = token ? [token] : [];
  const parsedBase = parseValidatedBaseUrl(opts.url);

  async function fetchSingleEndpoint(
    endpointUrl: string,
    headers: Record<string, string>,
    signal: AbortSignal
  ): Promise<Response> {
    return fetchFn(endpointUrl, {
      method: "GET",
      headers,
      redirect: "manual",
      signal,
    });
  }

  async function getQuotaStatus(
    queryOpts?: ShieldQuotaQueryOptions
  ): Promise<ShieldQuotaStatus> {
    const checkedAt = clock.now();

    if (parsedBase.status === "unconfigured") {
      return makeUnavailableShieldStatus(checkedAt, "shield_unconfigured", secretsToRedact);
    }
    if (parsedBase.status === "invalid" || !parsedBase.url) {
      return makeUnavailableShieldStatus(checkedAt, "invalid_shield_url", secretsToRedact);
    }

    const endpoints = resolveCandidateEndpoints(parsedBase.url, opts.endpointPath);
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (queryOpts?.tenantId && queryOpts.tenantId.trim().length > 0) {
      headers["X-AgentSea-Tenant-Id"] = queryOpts.tenantId.trim();
    }

    const signal = createRequestSignal(timeoutMs, queryOpts?.signal);

    let response: Response | null = null;
    for (let i = 0; i < endpoints.length; i += 1) {
      try {
        const res = await fetchSingleEndpoint(endpoints[i], headers, signal);
        // Only fall back from /api/v1/quota/status -> /api/v1/status on 404.
        if (res.status === 404 && i < endpoints.length - 1) {
          await res.body?.cancel?.().catch(() => undefined);
          continue;
        }
        response = res;
        break;
      } catch (err: unknown) {
        const reason = classifyFetchError(err, queryOpts?.signal);
        return makeUnavailableShieldStatus(clock.now(), reason, secretsToRedact);
      }
    }

    if (!response) {
      return makeUnavailableShieldStatus(clock.now(), "shield_unreachable", secretsToRedact);
    }

    if (response.status >= 300 && response.status < 400) {
      return makeUnavailableShieldStatus(
        clock.now(),
        `http_redirect_${response.status}`,
        secretsToRedact
      );
    }

    if (!response.ok) {
      return makeUnavailableShieldStatus(
        clock.now(),
        `http_${response.status}`,
        secretsToRedact
      );
    }

    let rawText: string;
    try {
      rawText = await response.text();
    } catch (err: unknown) {
      const reason = classifyFetchError(err, queryOpts?.signal);
      return makeUnavailableShieldStatus(clock.now(), reason, secretsToRedact);
    }

    if (Buffer.byteLength(rawText, "utf8") > MAX_SHIELD_BODY_BYTES) {
      return makeUnavailableShieldStatus(
        clock.now(),
        "shield_payload_too_large",
        secretsToRedact
      );
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      return makeUnavailableShieldStatus(clock.now(), "invalid_json", secretsToRedact);
    }

    return parseShieldStatusResponse(parsedJson, clock.now(), secretsToRedact);
  }

  const bridgeCore = { getQuotaStatus };
  const mcpTool = createShieldMcpTool(bridgeCore);

  return {
    get configured(): boolean {
      return parsedBase.status === "valid";
    },
    getQuotaStatus,
    mcpTool,
  };
}
