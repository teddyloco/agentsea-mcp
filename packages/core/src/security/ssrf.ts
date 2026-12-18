/**
 * SSRF egress guard with strict IPv4/IPv6 CIDR filtering, DNS rebinding defense,
 * manual redirect re-validation, and cross-origin credential stripping.
 * Implements BR-mcp-gateway-004 (@policy security.ssrf_and_vault) & E-mcp-gateway-004.
 */

import { lookup } from "node:dns/promises";
import { GatewayError, type SsrfCheckResult } from "../contracts.js";

export type DnsResolver = (hostname: string) => Promise<string[]>;
export type FetchFn = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface SsrfGuardOptions {
  allowLoopbackUpstream?: boolean;
  selfHosts?: readonly string[];
  allowedHosts?: readonly string[];
  maxRedirects?: number;
  defaultTimeoutMs?: number;
  resolveHost?: DnsResolver;
  fetchFn?: FetchFn;
}

export interface SafeFetchInit extends RequestInit {
  timeoutMs?: number;
}

export interface SsrfGuard {
  checkUrl(url: string | URL): Promise<SsrfCheckResult>;
  assertSafeUrl(url: string | URL): Promise<SsrfCheckResult>;
  safeFetch(url: string | URL, init?: SafeFetchInit): Promise<Response>;
}

const DEFAULT_MAX_REDIRECTS = 3;
const DEFAULT_TIMEOUT_MS = 15_000;
const REDIRECT_STATUSES = new Set<number>([301, 302, 303, 307, 308]);
const STRICT_LOOPBACK_HOSTS = new Set<string>(["127.0.0.1", "::1", "localhost"]);
const CROSS_ORIGIN_STRIPPED_HEADERS = [
  "authorization",
  "cookie",
  "proxy-authorization",
] as const;

const HEX_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const DECIMAL_OCTET_RE = /^(0|[1-9][0-9]{0,2})$/;
const CONTROL_OR_SPACE_RE = /[\u0000-\u001f\u007f\s]/;

const defaultResolveHost: DnsResolver = async (hostname: string): Promise<string[]> => {
  const entries = await lookup(hostname, { all: true, verbatim: true });
  return entries.map((entry) => entry.address);
};

function stripBrackets(host: string): string {
  if (host.startsWith("[") && host.endsWith("]")) {
    return host.slice(1, -1);
  }
  return host;
}

function normalizeHostname(rawHostname: string): string {
  return stripBrackets(rawHostname).toLowerCase().replace(/\.+$/, "");
}

function effectivePort(url: URL): string {
  if (url.port !== "") {
    return url.port;
  }
  if (url.protocol === "https:") {
    return "443";
  }
  if (url.protocol === "http:") {
    return "80";
  }
  return "";
}

interface NormalizedHostEntry {
  hostname: string;
  port: string | null;
}

function parseHostEntry(raw: string): NormalizedHostEntry | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  try {
    const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    const hostname = normalizeHostname(parsed.hostname);
    if (hostname.length === 0) {
      return null;
    }
    const hasExplicitPort = parsed.port !== "";
    return {
      hostname,
      port: hasExplicitPort ? parsed.port : null,
    };
  } catch (err: unknown) {
    void err;
    const fallback = normalizeHostname(trimmed);
    return fallback.length > 0 ? { hostname: fallback, port: null } : null;
  }
}

function matchesHostList(
  hostname: string,
  port: string,
  entries: readonly NormalizedHostEntry[]
): boolean {
  for (const entry of entries) {
    if (entry.hostname !== hostname) {
      continue;
    }
    if (entry.port === null || entry.port === port) {
      return true;
    }
  }
  return false;
}

function parseIpv4Strict(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    if (!DECIMAL_OCTET_RE.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    acc = (acc * 256) + octet;
  }
  return acc >>> 0;
}

function isBlockedIpv4Uint32(ip: number): boolean {
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  const c = (ip >>> 8) & 0xff;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a >= 224) return true; // 224.0.0.0/4 (multicast) + 240.0.0.0/4 (reserved + 255.255.255.255/32)

  return false;
}

function parseIpv6Hextets(rawIp: string): Uint16Array | null {
  if (rawIp.length === 0 || !rawIp.includes(":")) {
    return null;
  }

  const doubleColonParts = rawIp.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegment = (segment: string, allowTrailingIpv4: boolean): number[] | null => {
    if (segment === "") {
      return [];
    }
    const tokens = segment.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (token.length === 0) {
        return null;
      }
      if (token.includes(".")) {
        if (!allowTrailingIpv4 || i !== tokens.length - 1) {
          return null;
        }
        const ipv4 = parseIpv4Strict(token);
        if (ipv4 === null) {
          return null;
        }
        groups.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
      } else {
        if (!HEX_GROUP_RE.test(token)) {
          return null;
        }
        groups.push(Number.parseInt(token, 16));
      }
    }
    return groups;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegment(doubleColonParts[0], true);
    if (!groups || groups.length !== 8) {
      return null;
    }
    return Uint16Array.from(groups);
  }

  const left = parseSegment(doubleColonParts[0], false);
  const right = parseSegment(doubleColonParts[1], true);
  if (!left || !right) {
    return null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return null;
  }

  const result = new Uint16Array(8);
  for (let i = 0; i < left.length; i += 1) {
    result[i] = left[i];
  }
  for (let i = 0; i < right.length; i += 1) {
    result[left.length + missing + i] = right[i];
  }
  return result;
}

function isBlockedIpv6Hextets(g: Uint16Array): boolean {
  const allZeroPrefix6 =
    g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;

  // ::/128 (unspecified) and ::1/128 (loopback) and deprecated IPv4-compatible ::/96
  if (allZeroPrefix6) {
    return true;
  }

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0xffff
  ) {
    const embeddedV4 = (((g[6] << 16) | g[7]) >>> 0);
    return isBlockedIpv4Uint32(embeddedV4);
  }

  // ::ffff:0:0:0/96 (IPv4-translated)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0xffff &&
    g[5] === 0
  ) {
    const embeddedV4 = (((g[6] << 16) | g[7]) >>> 0);
    return isBlockedIpv4Uint32(embeddedV4);
  }

  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    const embeddedV4 = (((g[6] << 16) | g[7]) >>> 0);
    return isBlockedIpv4Uint32(embeddedV4);
  }

  // 64:ff9b:1::/48 (NAT64 local-use)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) {
    return true;
  }

  // 100::/64 (discard-only)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) {
    return true;
  }

  // 2001:0000::/32 (Teredo)
  if (g[0] === 0x2001 && g[1] === 0x0000) {
    return true;
  }

  // 2002::/16 (6to4 tunneling)
  if (g[0] === 0x2002) {
    const embeddedV4 = (((g[1] << 16) | g[2]) >>> 0);
    return isBlockedIpv4Uint32(embeddedV4);
  }

  // fc00::/7 (unique-local)
  if ((g[0] & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 (link-local)
  if ((g[0] & 0xffc0) === 0xfe80) {
    return true;
  }

  // fec0::/10 (deprecated site-local)
  if ((g[0] & 0xffc0) === 0xfec0) {
    return true;
  }

  // ff00::/8 (multicast)
  if ((g[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

function isStrictLoopbackIp(ip: string): boolean {
  const cleaned = stripBrackets(ip.trim()).toLowerCase();
  if (cleaned === "127.0.0.1") {
    return true;
  }
  const v6 = parseIpv6Hextets(cleaned);
  if (!v6) {
    return false;
  }
  return (
    v6[0] === 0 &&
    v6[1] === 0 &&
    v6[2] === 0 &&
    v6[3] === 0 &&
    v6[4] === 0 &&
    v6[5] === 0 &&
    v6[6] === 0 &&
    v6[7] === 1
  );
}

/**
 * Returns true if the IP address (IPv4 or IPv6, including IPv4-mapped IPv6)
 * belongs to a private, loopback, link-local, metadata, multicast, reserved,
 * scoped, or unparseable range (fail-closed).
 */
export function isBlockedIp(ip: string): boolean {
  if (typeof ip !== "string") {
    return true;
  }
  const trimmed = stripBrackets(ip.trim());
  if (trimmed.length === 0) {
    return true;
  }

  // Scoped interface zone IDs (e.g., fe80::1%en0) are never public egress destinations.
  if (trimmed.includes("%")) {
    return true;
  }

  const ipv4 = parseIpv4Strict(trimmed);
  if (ipv4 !== null) {
    return isBlockedIpv4Uint32(ipv4);
  }

  const ipv6 = parseIpv6Hextets(trimmed);
  if (ipv6 !== null) {
    return isBlockedIpv6Hextets(ipv6);
  }

  // Fail closed on unparseable or non-canonical IP strings.
  return true;
}

function isIpLiteralHostname(hostname: string): boolean {
  return parseIpv4Strict(hostname) !== null || hostname.includes(":");
}

function combineSignals(
  callerSignal: AbortSignal | null | undefined,
  timeoutMs: number
): AbortSignal | undefined {
  const timeoutSignal = timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined;
  if (callerSignal && timeoutSignal) {
    return AbortSignal.any([callerSignal, timeoutSignal]);
  }
  return callerSignal ?? timeoutSignal;
}

export function createSsrfGuard(options: SsrfGuardOptions = {}): SsrfGuard {
  const allowLoopbackUpstream = options.allowLoopbackUpstream === true;
  const maxRedirects =
    options.maxRedirects !== undefined
      ? Math.max(0, Math.floor(options.maxRedirects))
      : DEFAULT_MAX_REDIRECTS;
  const defaultTimeoutMs =
    options.defaultTimeoutMs !== undefined
      ? Math.max(0, Math.floor(options.defaultTimeoutMs))
      : DEFAULT_TIMEOUT_MS;
  const resolveHost = options.resolveHost ?? defaultResolveHost;
  const fetchFn: FetchFn =
    options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));

  const selfHostEntries: NormalizedHostEntry[] = (options.selfHosts ?? [])
    .map(parseHostEntry)
    .filter((entry): entry is NormalizedHostEntry => entry !== null);

  const allowedHostEntries: NormalizedHostEntry[] = (options.allowedHosts ?? [])
    .map(parseHostEntry)
    .filter((entry): entry is NormalizedHostEntry => entry !== null);

  async function checkUrl(urlInput: string | URL): Promise<SsrfCheckResult> {
    const raw = typeof urlInput === "string" ? urlInput.trim() : urlInput.toString();
    if (raw.length === 0 || CONTROL_OR_SPACE_RE.test(raw)) {
      return { allowed: false, reason: "Invalid or malformed URL" };
    }

    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch (err: unknown) {
      void err;
      return { allowed: false, reason: "Invalid URL syntax" };
    }

    if (parsed.username !== "" || parsed.password !== "") {
      return { allowed: false, reason: "Credentials in URL are not allowed" };
    }

    const hostname = normalizeHostname(parsed.hostname);
    if (hostname.length === 0 || CONTROL_OR_SPACE_RE.test(hostname)) {
      return { allowed: false, reason: "URL hostname is empty or invalid" };
    }

    const port = effectivePort(parsed);
    const isStrictLoopback = STRICT_LOOPBACK_HOSTS.has(hostname);
    const loopbackPermitted = allowLoopbackUpstream && isStrictLoopback;

    if (parsed.protocol === "https:") {
      // Allowed protocol
    } else if (parsed.protocol === "http:" && loopbackPermitted) {
      // Allowed only under explicit loopback dev flag with strict loopback host
    } else {
      return {
        allowed: false,
        reason: `Protocol '${parsed.protocol}' is not allowed`,
      };
    }

    if (matchesHostList(hostname, port, selfHostEntries)) {
      return {
        allowed: false,
        reason: `Self-host target '${hostname}' is blocked`,
      };
    }

    if (
      allowedHostEntries.length > 0 &&
      !loopbackPermitted &&
      !matchesHostList(hostname, port, allowedHostEntries)
    ) {
      return {
        allowed: false,
        reason: `Host '${hostname}' is not in the allowedHosts allowlist`,
      };
    }

    if (!loopbackPermitted && (hostname === "localhost" || hostname.endsWith(".localhost"))) {
      return {
        allowed: false,
        reason: `Loopback host '${hostname}' is blocked`,
      };
    }

    let resolvedIps: string[];
    if (isIpLiteralHostname(hostname)) {
      resolvedIps = [hostname];
    } else {
      try {
        const lookedUp = await resolveHost(hostname);
        resolvedIps = Array.isArray(lookedUp) ? lookedUp.map((ip) => ip.trim()) : [];
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "DNS resolution failed";
        return {
          allowed: false,
          reason: `DNS lookup failed for '${hostname}': ${msg}`,
        };
      }
      if (resolvedIps.length === 0) {
        return {
          allowed: false,
          reason: `DNS lookup returned no addresses for '${hostname}'`,
        };
      }
    }

    for (const ip of resolvedIps) {
      if (loopbackPermitted) {
        if (!isStrictLoopbackIp(ip)) {
          return {
            allowed: false,
            reason: `Loopback host '${hostname}' resolved to non-loopback address '${ip}'`,
          };
        }
      } else if (isBlockedIp(ip)) {
        return {
          allowed: false,
          reason: `Resolved IP '${ip}' for host '${hostname}' is blocked`,
        };
      }
    }

    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      resolvedIps: Object.freeze([...resolvedIps]),
    };
  }

  async function assertSafeUrlImpl(urlInput: string | URL): Promise<SsrfCheckResult> {
    const result = await checkUrl(urlInput);
    if (!result.allowed) {
      throw new GatewayError("SSRF_BLOCKED", result.reason ?? "Outbound URL blocked by SSRF guard", {
        details: {
          reason: result.reason ?? "ssrf_blocked",
        },
      });
    }
    return result;
  }

  async function safeFetch(urlInput: string | URL, init: SafeFetchInit = {}): Promise<Response> {
    const { timeoutMs = defaultTimeoutMs, signal: callerSignal, ...baseInit } = init;

    let currentUrl = typeof urlInput === "string" ? urlInput : urlInput.toString();
    let currentMethod = (baseInit.method ?? "GET").toUpperCase();
    let currentBody = baseInit.body;
    let currentHeaders = new Headers(baseInit.headers);

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const checked = await assertSafeUrlImpl(currentUrl);
      const targetUrl = checked.normalizedUrl ?? currentUrl;
      const targetUrlObj = new URL(targetUrl);

      const requestInit: RequestInit = {
        ...baseInit,
        method: currentMethod,
        headers: new Headers(currentHeaders),
        body: currentBody,
        redirect: "manual",
        signal: combineSignals(callerSignal, timeoutMs),
      };

      const response = await fetchFn(targetUrl, requestInit);

      if (!REDIRECT_STATUSES.has(response.status)) {
        return response;
      }

      const location = response.headers.get("location");
      if (!location) {
        return response;
      }

      if (response.body && !response.body.locked) {
        await response.body.cancel();
      }

      if (hop >= maxRedirects) {
        throw new GatewayError(
          "SSRF_BLOCKED",
          `Redirect limit exceeded (max ${maxRedirects} hops)`,
          { details: { maxRedirects } }
        );
      }

      let nextUrlObj: URL;
      try {
        nextUrlObj = new URL(location, targetUrlObj);
      } catch (err: unknown) {
        void err;
        throw new GatewayError("SSRF_BLOCKED", "Malformed redirect Location header");
      }

      if (nextUrlObj.origin !== targetUrlObj.origin) {
        const nextHeaders = new Headers(currentHeaders);
        for (const headerName of CROSS_ORIGIN_STRIPPED_HEADERS) {
          nextHeaders.delete(headerName);
        }
        currentHeaders = nextHeaders;
      }

      if (
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) && currentMethod === "POST")
      ) {
        currentMethod = "GET";
        currentBody = undefined;
        currentHeaders.delete("content-length");
        currentHeaders.delete("content-type");
      }

      currentUrl = nextUrlObj.toString();
    }

    throw new GatewayError("SSRF_BLOCKED", `Redirect limit exceeded (max ${maxRedirects} hops)`);
  }

  return {
    checkUrl,
    assertSafeUrl: assertSafeUrlImpl,
    safeFetch,
  };
}

/**
 * One-shot helper that validates a URL against SSRF rules and throws
 * GatewayError("SSRF_BLOCKED") on any violation.
 */
export async function assertSafeUrl(
  url: string | URL,
  options?: SsrfGuardOptions
): Promise<SsrfCheckResult> {
  return createSsrfGuard(options).assertSafeUrl(url);
}
