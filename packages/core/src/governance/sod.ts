/**
 * Separation of Duties (SoD) write guard and scope assertions for @agentsea/mcp-gateway.
 * Enforces BR-mcp-gateway-002 (E-mcp-gateway-002: 403) and E-mcp-gateway-003 (403).
 */

import {
  GatewayError,
  SCOPES,
  type Principal,
} from "../contracts.js";

const DEFAULT_WRITE_METHODS: ReadonlySet<string> = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);

const DEFAULT_PROTECTED_PREFIXES: readonly string[] = ["/api/v1"];

export interface WriteGuardOptions {
  /** HTTP methods treated as writes. Defaults to POST, PUT, PATCH, DELETE. */
  writeMethods?: readonly string[];
  /** Path prefixes subject to SoD write guard. Defaults to ["/api/v1"]. */
  protectedPrefixes?: readonly string[];
}

export interface WriteGuardCheckInput {
  principal: Pick<Principal, "scopes">;
  method: string;
  path: string;
  requiredScopes?: readonly string[];
}

export interface WriteGuard {
  check(input: WriteGuardCheckInput): void;
  assertSeparationOfDuties(
    principal: Pick<Principal, "scopes">,
    method: string,
    path: string
  ): void;
  assertScopes(
    principal: Pick<Principal, "scopes">,
    requiredScopes: readonly string[]
  ): void;
  isGuardedWrite(method: string, path: string): boolean;
}

/**
 * Returns true if the scope list simultaneously carries both `mcp:manage` and `mcp:invoke`.
 */
export function hasDualManageAndInvokeScopes(
  scopes: readonly string[]
): boolean {
  let hasManage = false;
  let hasInvoke = false;
  for (const scope of scopes) {
    if (scope === SCOPES.MCP_MANAGE) {
      hasManage = true;
    } else if (scope === SCOPES.MCP_INVOKE) {
      hasInvoke = true;
    }
    if (hasManage && hasInvoke) {
      return true;
    }
  }
  return false;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Normalize an HTTP request path or URL to a canonical percent-decoded,
 * dot-segment-resolved pathname so encoding, traversal, or duplicate slashes
 * cannot bypass prefix guards.
 */
function normalizePath(rawPath: string): string {
  let pathname = rawPath.trim();
  if (pathname.startsWith("http://") || pathname.startsWith("https://")) {
    try {
      pathname = new URL(pathname).pathname;
    } catch {
      // Keep raw string if URL parsing fails; fallback normalization applies below.
    }
  }
  const queryIdx = pathname.indexOf("?");
  if (queryIdx !== -1) {
    pathname = pathname.slice(0, queryIdx);
  }
  const hashIdx = pathname.indexOf("#");
  if (hashIdx !== -1) {
    pathname = pathname.slice(0, hashIdx);
  }

  const decoded = safeDecode(pathname);
  const rawSegments = decoded.split("/");
  const resolved: string[] = [];
  for (const rawSegment of rawSegments) {
    const segment = safeDecode(rawSegment);
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      resolved.pop();
      continue;
    }
    resolved.push(segment);
  }
  return `/${resolved.join("/")}`;
}

function matchesPrefix(pathname: string, prefix: string): boolean {
  const normalizedPrefix = normalizePath(prefix);
  if (normalizedPrefix === "/") {
    return true;
  }
  return (
    pathname === normalizedPrefix ||
    pathname.startsWith(`${normalizedPrefix}/`)
  );
}

/**
 * BR-mcp-gateway-002 (`@policy auth.separation_of_duties`):
 * For EVERY write method (POST, PUT, PATCH, DELETE) on `/api/v1/*`, if `principal.scopes`
 * contains BOTH `mcp:manage` AND `mcp:invoke`, immediately throw `GatewayError("SEPARATION_OF_DUTIES")` (403, E-mcp-gateway-002).
 */
export function assertSeparationOfDuties(
  principal: Pick<Principal, "scopes">,
  method: string,
  path: string,
  options?: WriteGuardOptions
): void {
  const normalizedMethod = method.trim().toUpperCase();
  const writeMethods = options?.writeMethods
    ? new Set(options.writeMethods.map((m) => m.trim().toUpperCase()))
    : DEFAULT_WRITE_METHODS;

  if (!writeMethods.has(normalizedMethod)) {
    return;
  }

  const normalizedPath = normalizePath(path);
  const prefixes = options?.protectedPrefixes ?? DEFAULT_PROTECTED_PREFIXES;
  const isProtectedPath = prefixes.some((prefix) =>
    matchesPrefix(normalizedPath, prefix)
  );

  if (!isProtectedPath) {
    return;
  }

  if (hasDualManageAndInvokeScopes(principal.scopes)) {
    throw new GatewayError(
      "SEPARATION_OF_DUTIES",
      "Separation of Duties violation: token carrying both mcp:manage and mcp:invoke cannot perform write operations on /api/v1/*",
      {
        details: {
          method: normalizedMethod,
          path: normalizedPath,
          conflictingScopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
        },
      }
    );
  }
}

/**
 * E-mcp-gateway-003 (403):
 * Throws `GatewayError("INSUFFICIENT_SCOPE")` if any required scope is absent from `principal.scopes`.
 */
export function assertScopes(
  principal: Pick<Principal, "scopes">,
  requiredScopes: readonly string[]
): void {
  if (requiredScopes.length === 0) {
    return;
  }

  const granted = new Set(principal.scopes);
  const missing: string[] = [];
  for (const scope of requiredScopes) {
    if (!granted.has(scope)) {
      missing.push(scope);
    }
  }

  if (missing.length > 0) {
    throw new GatewayError(
      "INSUFFICIENT_SCOPE",
      `Insufficient scope: missing ${missing.join(", ")}`,
      {
        details: {
          requiredScopes: [...requiredScopes],
          missingScopes: missing,
        },
      }
    );
  }
}

/**
 * Creates a reusable SoD + scope write guard for REST routes and domain handlers.
 */
export function createWriteGuard(options?: WriteGuardOptions): WriteGuard {
  const writeMethods = options?.writeMethods
    ? new Set(options.writeMethods.map((m) => m.trim().toUpperCase()))
    : DEFAULT_WRITE_METHODS;
  const protectedPrefixes = options?.protectedPrefixes
    ? [...options.protectedPrefixes]
    : [...DEFAULT_PROTECTED_PREFIXES];

  const guardOptions: WriteGuardOptions = {
    writeMethods: [...writeMethods],
    protectedPrefixes,
  };

  return {
    isGuardedWrite(method: string, path: string): boolean {
      const normalizedMethod = method.trim().toUpperCase();
      if (!writeMethods.has(normalizedMethod)) {
        return false;
      }
      const normalizedPath = normalizePath(path);
      return protectedPrefixes.some((prefix) =>
        matchesPrefix(normalizedPath, prefix)
      );
    },

    assertSeparationOfDuties(
      principal: Pick<Principal, "scopes">,
      method: string,
      path: string
    ): void {
      assertSeparationOfDuties(principal, method, path, guardOptions);
    },

    assertScopes(
      principal: Pick<Principal, "scopes">,
      requiredScopes: readonly string[]
    ): void {
      assertScopes(principal, requiredScopes);
    },

    check(input: WriteGuardCheckInput): void {
      assertSeparationOfDuties(
        input.principal,
        input.method,
        input.path,
        guardOptions
      );
      if (input.requiredScopes && input.requiredScopes.length > 0) {
        assertScopes(input.principal, input.requiredScopes);
      }
    },
  };
}
