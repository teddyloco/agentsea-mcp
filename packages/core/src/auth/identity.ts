/**
 * Identity primitives, scope/SoD helpers, loopback guards, OAuth 2.1 JWT verification,
 * and RFC 9728 Protected Resource Metadata builder.
 */

import { isIP } from "node:net";
import { jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import {
  GatewayError,
  SCOPES,
  type GatewayConfig,
  type PlanTier,
  type Principal,
  type Scope,
} from "../contracts.js";
import { isLoopbackHost } from "../config/validate.js";

export const PERSONAL_TENANT_ID = "personal";
export const ANONYMOUS_TENANT_ID = "anonymous";
export const ANONYMOUS_SUBJECT = "anonymous";

export const ALL_SCOPES: readonly Scope[] = Object.freeze([
  SCOPES.SKILLS_READ,
  SCOPES.SKILLS_WRITE,
  SCOPES.MCP_INVOKE,
  SCOPES.MCP_MANAGE,
  SCOPES.ARTIFACTS_READ,
  SCOPES.ARTIFACTS_WRITE,
  SCOPES.JOBS_READ,
  SCOPES.JOBS_WRITE,
  SCOPES.OBSERVABILITY_READ,
]);

/** Console management scopes: includes `mcp:manage`, explicitly excludes `mcp:invoke`. */
export const CONSOLE_ADMIN_SCOPES: readonly Scope[] = Object.freeze([
  SCOPES.SKILLS_READ,
  SCOPES.SKILLS_WRITE,
  SCOPES.MCP_MANAGE,
  SCOPES.ARTIFACTS_READ,
  SCOPES.ARTIFACTS_WRITE,
  SCOPES.JOBS_READ,
  SCOPES.JOBS_WRITE,
  SCOPES.OBSERVABILITY_READ,
]);

/** Agent execution scopes: includes `mcp:invoke`, explicitly excludes `mcp:manage`. */
export const AGENT_SCOPES: readonly Scope[] = Object.freeze([
  SCOPES.SKILLS_READ,
  SCOPES.SKILLS_WRITE,
  SCOPES.MCP_INVOKE,
  SCOPES.ARTIFACTS_READ,
  SCOPES.ARTIFACTS_WRITE,
  SCOPES.JOBS_READ,
  SCOPES.JOBS_WRITE,
  SCOPES.OBSERVABILITY_READ,
]);

/** Strict OAuth 2.1 asymmetric JWT signature algorithm allowlist (prevents alg:none / HS256 confusion). */
export const ALLOWED_JWT_ALGORITHMS = ["RS256", "ES256", "EdDSA"] as const;

const FORBIDDEN_TOKEN_QUERY_PARAMS = new Set([
  "token",
  "access_token",
  "id_token",
  "api_key",
  "apikey",
  "bearer",
  "pat",
]);

const VALID_PLANS = new Set<PlanTier>(["free", "pro", "team"]);

export interface OAuthProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  jwks_uri?: string;
  bearer_methods_supported: readonly ["header"];
  scopes_supported: readonly Scope[];
  resource_documentation: string;
}

export interface VerifyOAuthJwtOptions {
  issuer: string;
  audience: string;
  jwksResolver: JWTVerifyGetKey;
  nowMs?: number;
}

/** Check whether a principal carries a specific scope. */
export function hasScope(principal: Principal, scope: Scope | string): boolean {
  return principal.scopes.includes(scope);
}

/** Assert a principal holds `scope`, otherwise throw `403 insufficient_scope` (E-mcp-gateway-003). */
export function requireScope(principal: Principal, scope: Scope | string): void {
  if (!hasScope(principal, scope)) {
    throw new GatewayError(
      "INSUFFICIENT_SCOPE",
      `Missing required scope '${scope}'`,
      { details: { requiredScope: scope } }
    );
  }
}

/** Return true iff principal holds both `mcp:manage` and `mcp:invoke` (violates BR-mcp-gateway-002). */
export function hasSeparationOfDutiesConflict(principal: Principal): boolean {
  return (
    principal.scopes.includes(SCOPES.MCP_MANAGE) &&
    principal.scopes.includes(SCOPES.MCP_INVOKE)
  );
}

/** Assert principal does not violate Separation of Duties (throws E-mcp-gateway-002). */
export function assertSeparationOfDuties(principal: Principal): void {
  if (hasSeparationOfDutiesConflict(principal)) {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Principal carrying both mcp:manage and mcp:invoke cannot perform privileged management mutations"
    );
  }
}

/**
 * Derive a Separation-of-Duties-compliant Console principal by stripping `mcp:invoke`.
 * Rejects service principals which are never permitted to hold console sessions.
 */
export function toConsolePrincipal(principal: Principal): Principal {
  if (principal.authMethod === "service_principal") {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Service principals cannot be converted to console principals"
    );
  }
  const scopes = principal.scopes.filter((s) => s !== SCOPES.MCP_INVOKE);
  if (
    principal.roles.includes("owner") &&
    !scopes.includes(SCOPES.MCP_MANAGE)
  ) {
    scopes.push(SCOPES.MCP_MANAGE);
  }
  return {
    ...principal,
    scopes: Object.freeze(scopes),
  };
}

/** Return an unauthenticated public principal with empty scopes (used only in `optional` mode). */
export function createAnonymousPrincipal(): Principal {
  return {
    tenantId: ANONYMOUS_TENANT_ID,
    subject: ANONYMOUS_SUBJECT,
    plan: "free",
    scopes: Object.freeze([]),
    roles: Object.freeze(["anonymous"]),
    authMethod: "disabled",
  };
}

/**
 * Reject any request that passes credentials in URL query parameters (`?token=`, `?access_token=`, etc.).
 * Prevents accidental token leakage into access logs, Referer headers, and browser history.
 */
export function assertNoQueryStringToken(request: Request): void {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    throw new GatewayError("INVALID_TOKEN", "Malformed request URL");
  }
  for (const key of url.searchParams.keys()) {
    if (FORBIDDEN_TOKEN_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "Authentication tokens must not be passed in URL query strings; use the Authorization header"
      );
    }
  }
}

function stripPortAndBrackets(raw: string): string {
  let value = raw.trim();
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    value = value.slice(1, -1).trim();
  }
  // Bracketed IPv6 with optional port: [::1] or [::1]:4711
  if (value.startsWith("[")) {
    const closeIdx = value.indexOf("]");
    if (closeIdx === -1) {
      return "";
    }
    return value.slice(1, closeIdx);
  }
  // IPv4 with port: 127.0.0.1:8080 (single colon)
  const firstColon = value.indexOf(":");
  if (firstColon !== -1 && firstColon === value.lastIndexOf(":")) {
    return value.slice(0, firstColon);
  }
  return value;
}

/** Return true iff `raw` is strictly a loopback IP literal (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback). */
export function isLoopbackIp(raw: string): boolean {
  const cleaned = stripPortAndBrackets(raw).toLowerCase();
  if (!cleaned) {
    return false;
  }
  const version = isIP(cleaned);
  if (version === 4) {
    return cleaned.startsWith("127.");
  }
  if (version === 6) {
    if (cleaned === "::1" || cleaned === "0:0:0:0:0:0:0:1") {
      return true;
    }
    if (cleaned.startsWith("::ffff:")) {
      const mapped = cleaned.slice("::ffff:".length);
      if (isIP(mapped) === 4 && mapped.startsWith("127.")) {
        return true;
      }
      if (mapped === "7f00:1" || mapped === "7f00:0001") {
        return true;
      }
    }
  }
  return false;
}

/**
 * Enforce loopback-only access in `AUTH_MODE=disabled` (BR-mcp-gateway-001).
 * Rejects any request carrying non-loopback `X-Forwarded-For`, RFC 7239 `Forwarded`,
 * `X-Real-IP`, `CF-Connecting-IP`, or `True-Client-IP` headers.
 */
export function assertLoopbackRequest(
  request: Request,
  configHost: string
): void {
  if (!isLoopbackHost(configHost)) {
    throw new GatewayError(
      "INVALID_TOKEN",
      "AUTH_MODE=disabled requires a loopback bind host"
    );
  }

  const xff = request.headers.get("x-forwarded-for");
  if (xff !== null) {
    const entries = xff.split(",").map((part) => part.trim());
    if (entries.length === 0 || entries.some((ip) => !isLoopbackIp(ip))) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "External forwarded access is not allowed in disabled auth mode"
      );
    }
  }

  const forwarded = request.headers.get("forwarded");
  if (forwarded !== null) {
    let sawForDirective = false;
    for (const element of forwarded.split(",")) {
      for (const param of element.split(";")) {
        const eqIdx = param.indexOf("=");
        if (eqIdx <= 0) {
          continue;
        }
        const key = param.slice(0, eqIdx).trim().toLowerCase();
        const val = param.slice(eqIdx + 1).trim();
        if (key === "for") {
          sawForDirective = true;
          if (!isLoopbackIp(val)) {
            throw new GatewayError(
              "INVALID_TOKEN",
              "External Forwarded header is not allowed in disabled auth mode"
            );
          }
        }
      }
    }
    if (!sawForDirective) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "Unverifiable Forwarded header is not allowed in disabled auth mode"
      );
    }
  }

  for (const headerName of ["x-real-ip", "cf-connecting-ip", "true-client-ip"]) {
    const ipVal = request.headers.get(headerName);
    if (ipVal !== null && !isLoopbackIp(ipVal)) {
      throw new GatewayError(
        "INVALID_TOKEN",
        `External ${headerName} header is not allowed in disabled auth mode`
      );
    }
  }
}

function extractScopesFromJwt(payload: JWTPayload): readonly string[] {
  const seen = new Set<string>();
  const scopes: string[] = [];

  if (typeof payload.scope === "string") {
    for (const part of payload.scope.split(/\s+/)) {
      const trimmed = part.trim();
      if (trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        scopes.push(trimmed);
      }
    }
  }

  const scp = payload.scp;
  if (Array.isArray(scp)) {
    for (const item of scp) {
      if (typeof item === "string") {
        const trimmed = item.trim();
        if (trimmed.length > 0 && !seen.has(trimmed)) {
          seen.add(trimmed);
          scopes.push(trimmed);
        }
      }
    }
  }

  return Object.freeze(scopes);
}

function extractRolesFromJwt(payload: JWTPayload): readonly string[] {
  const rolesClaim = payload.roles;
  if (!Array.isArray(rolesClaim)) {
    return Object.freeze([]);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of rolesClaim) {
    if (typeof item === "string") {
      const trimmed = item.trim();
      if (trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
  }
  return Object.freeze(out);
}

function extractPlanFromJwt(payload: JWTPayload): PlanTier {
  const rawPlan = payload.plan;
  if (typeof rawPlan === "string" && VALID_PLANS.has(rawPlan as PlanTier)) {
    return rawPlan as PlanTier;
  }
  return "free";
}

/**
 * Verify an OAuth 2.1 Bearer JWT via `jose` enforcing exact `issuer`, exact `audience`
 * (RFC 8707), strict algorithm allowlist (`RS256`, `ES256`, `EdDSA`), and expiry.
 */
export async function verifyOAuthJwt(
  token: string,
  opts: VerifyOAuthJwtOptions
): Promise<Principal> {
  if (!token || token.split(".").length !== 3) {
    throw new GatewayError("INVALID_TOKEN", "Malformed Bearer JWT");
  }

  let payload: JWTPayload;
  try {
    const verified = await jwtVerify(token, opts.jwksResolver, {
      issuer: opts.issuer,
      audience: opts.audience,
      algorithms: [...ALLOWED_JWT_ALGORITHMS],
      ...(opts.nowMs !== undefined ? { currentDate: new Date(opts.nowMs) } : {}),
    });
    payload = verified.payload;
  } catch {
    throw new GatewayError(
      "INVALID_TOKEN",
      "Invalid, expired, or untrusted OAuth access token"
    );
  }

  const subject = typeof payload.sub === "string" ? payload.sub.trim() : "";
  if (subject.length === 0) {
    throw new GatewayError("INVALID_TOKEN", "OAuth token missing required sub claim");
  }

  const rawTenantId = payload.tenant_id;
  const tenantId =
    typeof rawTenantId === "string" && rawTenantId.trim().length > 0
      ? rawTenantId.trim()
      : subject;

  return {
    tenantId,
    subject,
    plan: extractPlanFromJwt(payload),
    scopes: extractScopesFromJwt(payload),
    roles: extractRolesFromJwt(payload),
    authMethod: "oauth",
  };
}

/**
 * Build RFC 9728 OAuth 2.0 Protected Resource Metadata JSON for
 * `GET /.well-known/oauth-protected-resource`.
 */
export function buildOAuthProtectedResourceMetadata(
  config: GatewayConfig
): OAuthProtectedResourceMetadata {
  const base = config.publicBaseUrl.replace(/\/+$/, "");
  return {
    resource: config.oauth?.audience ?? `${base}/mcp`,
    authorization_servers: config.oauth ? [config.oauth.issuer] : [],
    ...(config.oauth ? { jwks_uri: config.oauth.jwksUrl } : {}),
    bearer_methods_supported: ["header"],
    scopes_supported: ALL_SCOPES,
    resource_documentation: `${base}/llms.txt`,
  };
}
