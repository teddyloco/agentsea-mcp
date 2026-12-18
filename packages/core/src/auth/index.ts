/**
 * Dual-Mode fail-closed authentication engine for @agentsea/mcp-gateway.
 * Supports Mode A (personal PAT + loopback-only disabled), Mode B (OAuth 2.1 JWKS),
 * optional mode, Service Principals (`ags_sp_<id>.<secret>`), and AES-256-GCM Console cookies.
 */

import { createHash } from "node:crypto";
import { createRemoteJWKSet, type JWTVerifyGetKey } from "jose";
import {
  defaultClock,
  GatewayError,
  type Clock,
  type Db,
  type GatewayConfig,
  type Principal,
} from "../contracts.js";
import {
  createDbServicePrincipalStore,
  SERVICE_PRINCIPAL_PREFIX,
  verifyPersonalToken,
  verifyServicePrincipalToken,
  type ServicePrincipalStore,
} from "./apikey.js";
import {
  ALL_SCOPES,
  assertLoopbackRequest,
  assertNoQueryStringToken,
  buildOAuthProtectedResourceMetadata,
  createAnonymousPrincipal,
  PERSONAL_TENANT_ID,
  verifyOAuthJwt,
  type OAuthProtectedResourceMetadata,
} from "./identity.js";
import {
  CONSOLE_CSRF_HEADER_NAME,
  extractConsoleSessionCookie,
  openConsoleSession,
  sealConsoleSession,
  type ConsoleSessionPayload,
  type SealedConsoleSession,
} from "./session.js";

export {
  capServicePrincipalScopes,
  createDbServicePrincipalStore,
  createMemoryServicePrincipalStore,
  hashPersonalToken,
  issueServicePrincipalKey,
  parseServicePrincipalToken,
  SERVICE_PRINCIPAL_MAX_SCOPES,
  SERVICE_PRINCIPAL_PREFIX,
  verifyPersonalToken,
  verifyServicePrincipalToken,
  type IssuedServicePrincipal,
  type MutableServicePrincipalStore,
  type ServicePrincipalRecord,
  type ServicePrincipalStore,
} from "./apikey.js";

export {
  AGENT_SCOPES,
  ALL_SCOPES,
  ALLOWED_JWT_ALGORITHMS,
  ANONYMOUS_SUBJECT,
  ANONYMOUS_TENANT_ID,
  assertLoopbackRequest,
  assertNoQueryStringToken,
  assertSeparationOfDuties,
  buildOAuthProtectedResourceMetadata,
  CONSOLE_ADMIN_SCOPES,
  createAnonymousPrincipal,
  hasScope,
  hasSeparationOfDutiesConflict,
  isLoopbackIp,
  PERSONAL_TENANT_ID,
  requireScope,
  toConsolePrincipal,
  verifyOAuthJwt,
  type OAuthProtectedResourceMetadata,
  type VerifyOAuthJwtOptions,
} from "./identity.js";

export {
  buildClearConsoleSessionCookie,
  CONSOLE_CSRF_HEADER_NAME,
  CONSOLE_SESSION_COOKIE_NAME,
  DEFAULT_CONSOLE_SESSION_TTL_SECONDS,
  extractConsoleSessionCookie,
  openConsoleSession,
  parseCookieHeader,
  sealConsoleSession,
  verifyConsoleCsrfToken,
  type ConsoleSessionPayload,
  type OpenConsoleSessionOptions,
  type SealConsoleSessionOptions,
  type SealedConsoleSession,
} from "./session.js";

export interface AuthDeps {
  config: GatewayConfig;
  clock?: Clock;
  db?: Db;
  /** Injectable JWKS resolver port (e.g. `createLocalJWKSet`) for deterministic offline tests. */
  jwksResolver?: JWTVerifyGetKey;
  /** Optional Service Principal lookup port; defaults to DB-backed store if `db` is supplied. */
  servicePrincipals?: ServicePrincipalStore;
  /** Optional explicit Console session sealing secret; falls back to config / derived vault key. */
  consoleSessionSecret?: string | Uint8Array;
}

export interface AuthenticateConsoleCookieOptions {
  /** Override automatic CSRF header check (defaults to true for POST/PUT/PATCH/DELETE). */
  requireCsrf?: boolean;
}

export interface AuthenticatedConsoleSession {
  principal: Principal;
  session: ConsoleSessionPayload;
}

export interface AuthEngine {
  authenticate(request: Request): Promise<Principal>;
  authenticateConsoleCookie(
    request: Request,
    opts?: AuthenticateConsoleCookieOptions
  ): Promise<AuthenticatedConsoleSession>;
  createConsoleSession(
    principal: Principal,
    opts?: { ttlSeconds?: number; csrfToken?: string }
  ): SealedConsoleSession;
  getProtectedResourceMetadata(): OAuthProtectedResourceMetadata;
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function extractBearerToken(authorizationHeader: string): string {
  const trimmed = authorizationHeader.trim();
  const spaceIdx = trimmed.indexOf(" ");
  if (spaceIdx <= 0) {
    throw new GatewayError(
      "INVALID_TOKEN",
      "Authorization header must use Bearer scheme"
    );
  }
  const scheme = trimmed.slice(0, spaceIdx);
  if (scheme.toLowerCase() !== "bearer") {
    throw new GatewayError(
      "INVALID_TOKEN",
      "Unsupported authorization scheme; expected Bearer"
    );
  }
  const token = trimmed.slice(spaceIdx + 1).trim();
  if (token.length === 0 || /\s/.test(token)) {
    throw new GatewayError("INVALID_TOKEN", "Malformed Bearer token");
  }
  return token;
}

function resolveConsoleSessionSecret(deps: AuthDeps): string | Uint8Array {
  if (deps.consoleSessionSecret) {
    return deps.consoleSessionSecret;
  }
  if (deps.config.consoleSessionSecret) {
    return deps.config.consoleSessionSecret;
  }
  const activeKey = deps.config.vaultKeys.find(
    (entry) => entry.keyId === deps.config.activeVaultKeyId
  );
  if (!activeKey) {
    throw new GatewayError(
      "INTERNAL_ERROR",
      "Unable to resolve console session encryption key from active vault key"
    );
  }
  return createHash("sha256")
    .update("ags-console-session-vault-derive:v1:")
    .update(activeKey.keyMaterial, "utf8")
    .digest();
}

/**
 * Create the fail-closed Dual-Mode authentication engine.
 */
export function createAuth(deps: AuthDeps): AuthEngine {
  const { config } = deps;
  const clock: Clock = deps.clock ?? defaultClock;
  const servicePrincipals: ServicePrincipalStore | undefined =
    deps.servicePrincipals ??
    (deps.db ? createDbServicePrincipalStore(deps.db, { now: () => clock.now() }) : undefined);

  const consoleSecret = resolveConsoleSessionSecret(deps);
  const cookieSecure = config.publicBaseUrl.startsWith("https://");

  let remoteJwks: JWTVerifyGetKey | undefined;
  function getJwksResolver(): JWTVerifyGetKey {
    if (deps.jwksResolver) {
      return deps.jwksResolver;
    }
    if (!config.oauth) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "OAuth configuration is not enabled on this gateway"
      );
    }
    if (!remoteJwks) {
      remoteJwks = createRemoteJWKSet(new URL(config.oauth.jwksUrl), {
        cooldownDuration: 30_000,
        cacheMaxAge: 300_000,
      });
    }
    return remoteJwks;
  }

  function makePersonalOwnerPrincipal(
    authMethod: "personal" | "disabled"
  ): Principal {
    return {
      tenantId: PERSONAL_TENANT_ID,
      subject: config.gatewayOwnerSubject,
      plan: "free",
      scopes: [...ALL_SCOPES],
      roles: ["owner"],
      authMethod,
    };
  }

  async function verifyServicePrincipalOrThrow(token: string): Promise<Principal> {
    if (!servicePrincipals) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "Service principal authentication is not configured"
      );
    }
    const principal = await verifyServicePrincipalToken(
      token,
      servicePrincipals,
      clock.now()
    );
    if (!principal) {
      throw new GatewayError("INVALID_TOKEN", "Invalid or revoked service principal key");
    }
    return principal;
  }

  function verifyPersonalTokenOrThrow(token: string): Principal {
    if (
      !config.personalAccessTokenHash ||
      !verifyPersonalToken(token, config.personalAccessTokenHash)
    ) {
      throw new GatewayError("INVALID_TOKEN", "Invalid personal access token");
    }
    return makePersonalOwnerPrincipal("personal");
  }

  async function verifyOAuthTokenOrThrow(token: string): Promise<Principal> {
    if (!config.oauth) {
      throw new GatewayError(
        "INVALID_TOKEN",
        "OAuth JWT authentication is not configured"
      );
    }
    return verifyOAuthJwt(token, {
      issuer: config.oauth.issuer,
      audience: config.oauth.audience,
      jwksResolver: getJwksResolver(),
      nowMs: clock.now(),
    });
  }

  async function authenticateConsoleCookie(
    request: Request,
    opts?: AuthenticateConsoleCookieOptions
  ): Promise<AuthenticatedConsoleSession> {
    assertNoQueryStringToken(request);
    if (config.authMode === "disabled") {
      assertLoopbackRequest(request, config.host);
    }

    const cookieToken = extractConsoleSessionCookie(request.headers.get("cookie"));
    if (!cookieToken) {
      throw new GatewayError("INVALID_TOKEN", "Missing console session cookie");
    }

    const requireCsrf =
      opts?.requireCsrf ??
      MUTATING_METHODS.has(request.method.toUpperCase());

    const csrfHeader = request.headers.get(CONSOLE_CSRF_HEADER_NAME);
    const session = openConsoleSession(cookieToken, consoleSecret, {
      nowMs: clock.now(),
      ...(requireCsrf ? { csrfToken: csrfHeader ?? "" } : {}),
    });

    const principal: Principal = {
      tenantId: session.tenantId,
      subject: session.subject,
      plan: session.plan,
      scopes: Object.freeze([...session.scopes]),
      roles: Object.freeze([...session.roles]),
      authMethod: session.authMethod,
    };

    return { principal, session };
  }

  async function authenticate(request: Request): Promise<Principal> {
    // 1. Always reject credentials passed in URL query strings across all auth modes
    assertNoQueryStringToken(request);

    const authHeader = request.headers.get("authorization");
    const rawCookieHeader = request.headers.get("cookie");
    const hasConsoleCookie =
      extractConsoleSessionCookie(rawCookieHeader) !== undefined;

    // 2. Dispatch strictly by configured authMode (never trust X-Tenant-Id / X-User-Plan)
    switch (config.authMode) {
      case "disabled": {
        assertLoopbackRequest(request, config.host);
        if (authHeader !== null) {
          const token = extractBearerToken(authHeader);
          if (token.startsWith(SERVICE_PRINCIPAL_PREFIX)) {
            return verifyServicePrincipalOrThrow(token);
          }
          if (config.personalAccessTokenHash) {
            return verifyPersonalTokenOrThrow(token);
          }
        }
        if (hasConsoleCookie) {
          const { principal } = await authenticateConsoleCookie(request);
          return principal;
        }
        return makePersonalOwnerPrincipal("disabled");
      }

      case "personal": {
        if (authHeader !== null) {
          const token = extractBearerToken(authHeader);
          if (token.startsWith(SERVICE_PRINCIPAL_PREFIX)) {
            return verifyServicePrincipalOrThrow(token);
          }
          return verifyPersonalTokenOrThrow(token);
        }
        if (hasConsoleCookie) {
          const { principal } = await authenticateConsoleCookie(request);
          return principal;
        }
        throw new GatewayError("INVALID_TOKEN", "Missing authentication credentials");
      }

      case "required": {
        if (authHeader !== null) {
          const token = extractBearerToken(authHeader);
          if (token.startsWith(SERVICE_PRINCIPAL_PREFIX)) {
            return verifyServicePrincipalOrThrow(token);
          }
          return verifyOAuthTokenOrThrow(token);
        }
        if (hasConsoleCookie) {
          const { principal } = await authenticateConsoleCookie(request);
          return principal;
        }
        throw new GatewayError("INVALID_TOKEN", "Missing Bearer access token");
      }

      case "optional": {
        if (authHeader !== null) {
          const token = extractBearerToken(authHeader);
          if (token.startsWith(SERVICE_PRINCIPAL_PREFIX)) {
            return verifyServicePrincipalOrThrow(token);
          }
          if (config.oauth && token.split(".").length === 3) {
            return verifyOAuthTokenOrThrow(token);
          }
          if (config.personalAccessTokenHash) {
            return verifyPersonalTokenOrThrow(token);
          }
          if (config.oauth) {
            return verifyOAuthTokenOrThrow(token);
          }
          throw new GatewayError("INVALID_TOKEN", "Unable to verify supplied credentials");
        }
        if (hasConsoleCookie) {
          const { principal } = await authenticateConsoleCookie(request);
          return principal;
        }
        return createAnonymousPrincipal();
      }
    }
  }

  return {
    authenticate,
    authenticateConsoleCookie,
    createConsoleSession(principal, opts) {
      return sealConsoleSession(principal, consoleSecret, {
        nowMs: clock.now(),
        ttlSeconds: opts?.ttlSeconds,
        secure: cookieSecure,
        csrfToken: opts?.csrfToken,
      });
    },
    getProtectedResourceMetadata() {
      return buildOAuthProtectedResourceMetadata(config);
    },
  };
}
