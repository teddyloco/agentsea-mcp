/**
 * Public discovery & landing HTTP handler (`/`, `/healthz`, `/llms.txt`, `/api/v1/capabilities`)
 * plus barrel re-exports for AgentSea landing page assets.
 */

import {
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
  SUPPORTED_MCP_PROTOCOLS,
  createUuidV7,
  defaultClock,
  type AuthMode,
  type Clock,
  type ErrorEnvelope,
  type Handler,
  type IdGenerator,
  type JsonObject,
  type PlanTier,
  type SuccessEnvelope,
} from "../contracts.js";
import {
  applySecurityHeaders,
  createHardening,
  type Hardening,
} from "../protocol/hardening.js";
import { renderLandingHtml, type LandingPageMeta } from "./html.js";
import { renderLlmsTxt } from "./llms.js";

export * from "./logo.js";
export * from "./styles.js";
export * from "./html.js";
export * from "./llms.js";

const API_CSP = "default-src 'none'; frame-ancestors 'none'";

export interface HealthCheckResult {
  ok: boolean;
  reason?: string;
  checks?: Record<string, { ok: boolean; detail?: string }>;
}

export interface ServiceDiscoveryMetadata {
  name: string;
  brand: "AgentSea";
  version: string;
  mcpEndpoint: string;
  consoleUrl: string;
  llmsTxtUrl: string;
  capabilitiesUrl: string;
  healthUrl: string;
  authMode: AuthMode;
  supportedProtocols: readonly string[];
}

export interface CapabilitiesPayload {
  name: string;
  brand: "AgentSea";
  version: string;
  auth: {
    mode: AuthMode;
  };
  plan: {
    tier: PlanTier;
  };
  authMode: AuthMode;
  transports: readonly string[];
  supportedProtocols: readonly string[];
  limits: {
    mcpMaxBodyBytes: number;
    restMaxBodyBytes: number;
  };
  features: Record<string, boolean>;
  endpoints: {
    mcp: string;
    console: string;
    llmsTxt: string;
    healthz: string;
  };
}

export interface LandingHandlerOptions extends LandingPageMeta {
  planTier?: PlanTier;
  kitSkillsEnabled?: boolean;
  shieldConfigured?: boolean;
  features?: Record<string, boolean>;
  healthCheck?: () => Promise<HealthCheckResult> | HealthCheckResult;
  clock?: Clock;
  id?: IdGenerator;
  hardening?: Hardening;
  allowedHosts?: readonly string[];
  allowedOrigins?: readonly string[];
}

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

/**
 * Negotiate `Accept` header using RFC 9110 quality factors.
 * Returns true strictly when `text/html` is explicitly accepted with q > 0
 * and has a quality greater than or equal to `application/json` (when json is specified).
 * Bare `* / *` or missing Accept defaults to JSON for machine discovery clients.
 */
export function prefersHtml(acceptHeader: string | null): boolean {
  if (!acceptHeader || acceptHeader.trim().length === 0) {
    return false;
  }

  let htmlQ = -1;
  let jsonQ = -1;

  for (const rawRange of acceptHeader.split(",")) {
    const parts = rawRange.trim().split(";");
    const mediaType = parts[0]?.trim().toLowerCase();
    if (!mediaType) {
      continue;
    }

    let q = 1;
    for (const param of parts.slice(1)) {
      const [key, val] = param.trim().split("=");
      if (key?.trim().toLowerCase() === "q" && val !== undefined) {
        const parsed = Number(val.trim());
        if (Number.isFinite(parsed) && parsed >= 0 && parsed <= 1) {
          q = parsed;
        }
      }
    }

    if (mediaType === "text/html") {
      htmlQ = Math.max(htmlQ, q);
    } else if (mediaType === "application/json") {
      jsonQ = Math.max(jsonQ, q);
    }
  }

  if (htmlQ <= 0) {
    return false;
  }
  if (jsonQ > htmlQ) {
    return false;
  }
  return true;
}

export function createLandingHandler(
  options: LandingHandlerOptions = {}
): Handler {
  const clock = options.clock ?? defaultClock;
  const generateId = options.id ?? (() => createUuidV7(clock.now()));
  const hardening =
    options.hardening ??
    createHardening({
      allowedHosts: options.allowedHosts,
      allowedOrigins: options.allowedOrigins,
    });

  const name = options.name ?? "AgentSea MCP Gateway";
  const version = options.version ?? "1.0.0";
  const publicBaseUrl = trimTrailingSlash(
    options.publicBaseUrl ?? "https://mcp.agentsea.space"
  );
  const authMode: AuthMode = options.authMode ?? "personal";
  const planTier: PlanTier = options.planTier ?? "free";
  const supportedProtocols = options.supportedProtocols ?? SUPPORTED_MCP_PROTOCOLS;

  const pageMeta: LandingPageMeta = {
    name,
    version,
    publicBaseUrl,
    authMode,
    supportedProtocols,
  };

  // Pre-render static HTML + SHA-256 CSP and llms.txt once per handler instance.
  const renderedHtml = renderLandingHtml(pageMeta);
  const renderedLlms = renderLlmsTxt(pageMeta);

  const discoveryMetadata: ServiceDiscoveryMetadata = {
    name,
    brand: "AgentSea",
    version,
    mcpEndpoint: `${publicBaseUrl}/mcp`,
    consoleUrl: `${publicBaseUrl}/console`,
    llmsTxtUrl: `${publicBaseUrl}/llms.txt`,
    capabilitiesUrl: `${publicBaseUrl}/api/v1/capabilities`,
    healthUrl: `${publicBaseUrl}/healthz`,
    authMode,
    supportedProtocols: [...supportedProtocols],
  };

  const features: Record<string, boolean> = {
    skillsOverMcp: true,
    mcpFederation: true,
    toolQuarantine: true,
    singleUseApprovals: true,
    kitSkills: options.kitSkillsEnabled ?? false,
    shieldBridge: options.shieldConfigured ?? false,
    ...(options.features ?? {}),
  };

  return async function landingHandler(request: Request): Promise<Response> {
    const traceId = generateId();

    if (options.allowedHosts !== undefined) {
      const hostCheck = hardening.checkHost(request, options.allowedHosts);
      if (!hostCheck.allowed && hostCheck.response) {
        return hostCheck.response;
      }
    }

    const originCheck = hardening.checkOrigin(
      request,
      options.allowedOrigins ?? [],
      { allowedMethods: ["GET", "HEAD", "OPTIONS"] }
    );
    if (!originCheck.allowed && originCheck.response) {
      return originCheck.response;
    }
    if (originCheck.isPreflight && originCheck.response) {
      return originCheck.response;
    }

    const corsHeaders = originCheck.corsHeaders;
    const method = request.method.toUpperCase();
    const pathname = new URL(request.url).pathname;

    const isKnownRoute =
      pathname === "/" ||
      pathname === "/llms.txt" ||
      pathname === "/healthz" ||
      pathname === "/api/v1/capabilities";

    if (!isKnownRoute) {
      const envelope: ErrorEnvelope = {
        error: {
          code: "not_found",
          message: `Route '${pathname}' not found`,
          traceId,
        },
      };
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "X-Trace-Id": traceId,
        ...corsHeaders,
      });
      applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });
      return new Response(JSON.stringify(envelope), { status: 404, headers });
    }

    if (method !== "GET" && method !== "HEAD") {
      const envelope: ErrorEnvelope = {
        error: {
          code: "method_not_allowed",
          message: `Method '${method}' is not allowed on '${pathname}'`,
          traceId,
        },
      };
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        Allow: "GET, HEAD, OPTIONS",
        "X-Trace-Id": traceId,
        ...corsHeaders,
      });
      applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });
      return new Response(JSON.stringify(envelope), { status: 405, headers });
    }

    const isHead = method === "HEAD";

    if (pathname === "/") {
      const vary = corsHeaders.Vary ? `${corsHeaders.Vary}, Accept` : "Accept";
      if (prefersHtml(request.headers.get("accept"))) {
        const headers = new Headers({
          ...corsHeaders,
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=60",
          Vary: vary,
          "X-Trace-Id": traceId,
        });
        applySecurityHeaders(headers, {
          contentSecurityPolicy: renderedHtml.csp,
        });
        return new Response(isHead ? null : renderedHtml.html, {
          status: 200,
          headers,
        });
      }

      const headers = new Headers({
        ...corsHeaders,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        Vary: vary,
        "X-Trace-Id": traceId,
      });
      applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });
      return new Response(isHead ? null : JSON.stringify(discoveryMetadata), {
        status: 200,
        headers,
      });
    }

    if (pathname === "/llms.txt") {
      const headers = new Headers({
        ...corsHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "X-Trace-Id": traceId,
      });
      applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });
      return new Response(isHead ? null : renderedLlms, {
        status: 200,
        headers,
      });
    }

    if (pathname === "/healthz") {
      const now = clock.now();
      let probe: HealthCheckResult = { ok: true };
      if (options.healthCheck) {
        try {
          probe = await options.healthCheck();
        } catch (err) {
          const reason =
            err instanceof Error ? err.message : "Local dependency check failed";
          probe = { ok: false, reason };
        }
      }

      const headers = new Headers({
        ...corsHeaders,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Trace-Id": traceId,
      });
      applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });

      if (!probe.ok) {
        const body: JsonObject = {
          status: "degraded",
          error: probe.reason ?? "Local dependency unavailable",
          timestamp: now,
          ...(probe.checks
            ? {
                checks: Object.fromEntries(
                  Object.entries(probe.checks).map(([k, v]) => [
                    k,
                    { ok: v.ok, ...(v.detail ? { detail: v.detail } : {}) },
                  ])
                ),
              }
            : {}),
        };
        return new Response(isHead ? null : JSON.stringify(body), {
          status: 503,
          headers,
        });
      }

      const body: JsonObject = {
        status: "ok",
        timestamp: now,
        ...(probe.checks
          ? {
              checks: Object.fromEntries(
                Object.entries(probe.checks).map(([k, v]) => [
                  k,
                  { ok: v.ok, ...(v.detail ? { detail: v.detail } : {}) },
                ])
              ),
            }
          : {}),
      };
      return new Response(isHead ? null : JSON.stringify(body), {
        status: 200,
        headers,
      });
    }

    // GET /api/v1/capabilities
    const capabilities: CapabilitiesPayload = {
      name,
      brand: "AgentSea",
      version,
      auth: { mode: authMode },
      plan: { tier: planTier },
      authMode,
      transports: ["streamable-http"],
      supportedProtocols: [...supportedProtocols],
      limits: {
        mcpMaxBodyBytes: MCP_MAX_BODY_BYTES,
        restMaxBodyBytes: REST_MAX_BODY_BYTES,
      },
      features,
      endpoints: {
        mcp: "/mcp",
        console: "/console",
        llmsTxt: "/llms.txt",
        healthz: "/healthz",
      },
    };
    const envelope: SuccessEnvelope<CapabilitiesPayload> = {
      data: capabilities,
      meta: {
        requestId: traceId,
      },
    };
    const headers = new Headers({
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Trace-Id": traceId,
    });
    applySecurityHeaders(headers, { contentSecurityPolicy: API_CSP });
    return new Response(isHead ? null : JSON.stringify(envelope), {
      status: 200,
      headers,
    });
  };
}
