import { describe, expect, it } from "vitest";
import { GatewayError } from "../src/contracts.js";
import { assertSafeUrl, createSsrfGuard, isBlockedIp } from "../src/security/index.js";

async function expectSsrfBlocked(promise: Promise<unknown>): Promise<GatewayError> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(GatewayError);
    const gwErr = err as GatewayError;
    expect(gwErr.code).toBe("ssrf_blocked");
    expect(gwErr.httpStatus).toBe(400);
    expect(gwErr.specId).toBe("E-mcp-gateway-004");
    return gwErr;
  }
  throw new Error("Expected SSRF_BLOCKED GatewayError, but promise resolved");
}

describe("W02 SSRF Guard — IP CIDR filter, URL validation, DNS rebinding & redirect protection", () => {
  it("blocks all private, loopback, link-local, metadata, CGNAT, multicast, reserved IPv4 CIDRs and allows public IPv4", () => {
    const blockedIpv4 = [
      "0.0.0.0",
      "0.12.34.56",
      "10.0.0.1",
      "10.255.255.254",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.0.0.2",
      "127.255.255.254",
      "169.254.0.1",
      "169.254.169.254", // AWS/GCP/Azure metadata
      "172.16.0.1",
      "172.31.255.254",
      "192.0.0.1",
      "192.168.0.1",
      "192.168.255.254",
      "198.18.0.1",
      "198.19.255.254",
      "224.0.0.1",
      "239.255.255.255",
      "240.0.0.1",
      "255.255.255.255",
    ];

    for (const ip of blockedIpv4) {
      expect(isBlockedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }

    const publicIpv4 = [
      "1.1.1.1",
      "8.8.8.8",
      "93.184.216.34",
      "100.63.255.255",
      "100.128.0.1",
      "172.15.255.255",
      "172.32.0.1",
      "198.20.0.1",
      "203.0.113.10",
    ];

    for (const ip of publicIpv4) {
      expect(isBlockedIp(ip), `expected ${ip} to be allowed`).toBe(false);
    }
  });

  it("blocks IPv6 loopback, unspecified, ULA, link-local, multicast, scoped zones, and IPv4-mapped IPv6 forms", () => {
    const blockedIpv6 = [
      "::1",
      "::",
      "0:0:0:0:0:0:0:1",
      "fc00::1",
      "fd12:3456:789a::1",
      "fe80::1",
      "fe80::1%en0",
      "febf::dead:beef",
      "ff02::1",
      "ff00::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.1",
      "::ffff:192.168.1.1",
      "::ffff:7f00:1",
      "::ffff:a9fe:a9fe",
      "::ffff:0a00:0001",
      "::127.0.0.1",
      "64:ff9b::169.254.169.254",
      "2002:7f00:0001::1",
      "",
      "not-an-ip",
      "0177.0.0.1",
    ];

    for (const ip of blockedIpv6) {
      expect(isBlockedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }

    const publicIpv6 = [
      "2606:2800:220:1:248:1893:25c8:1946",
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
      "::ffff:93.184.216.34",
    ];

    for (const ip of publicIpv6) {
      expect(isBlockedIp(ip), `expected ${ip} to be allowed`).toBe(false);
    }
  });

  it("enforces HTTPS-only, rejects dangerous schemes, credentials in URL, selfHosts, and metadata URLs", async () => {
    const guard = createSsrfGuard({
      selfHosts: ["mcp.agentsea.space", "gateway.internal:8787"],
      resolveHost: async (host) => {
        if (host === "api.example.com") return ["93.184.216.34"];
        return ["93.184.216.34"];
      },
    });

    const ok = await guard.assertSafeUrl("https://api.example.com/v1/mcp");
    expect(ok.allowed).toBe(true);
    expect(ok.resolvedIps).toEqual(["93.184.216.34"]);

    const blockedUrls = [
      "http://api.example.com/v1/mcp",
      "file:///etc/passwd",
      "ftp://api.example.com/archive.tar.gz",
      "gopher://api.example.com:70/1",
      "data:text/plain;base64,SGVsbG8=",
      "javascript:alert(1)",
      "https://user:pass@api.example.com/v1",
      "https://token@api.example.com/v1",
      "https://169.254.169.254/latest/meta-data/",
      "https://127.0.0.1/admin",
      "https://[::1]/admin",
      "https://[::ffff:169.254.169.254]/latest/meta-data/",
      "https://[::ffff:7f00:1]/admin",
      "https://localhost/admin",
      "https://0177.0.0.1/admin",
      "https://2130706433/admin",
      "https://mcp.agentsea.space/api/v1/tools",
      "https://MCP.AGENTSEA.SPACE./api/v1/tools",
      "https://gateway.internal:8787/mcp",
      "not-a-url",
    ];

    for (const url of blockedUrls) {
      await expectSsrfBlocked(guard.assertSafeUrl(url));
    }

    // Standalone assertSafeUrl export works identically
    await expectSsrfBlocked(
      assertSafeUrl("https://169.254.169.254/latest/meta-data/", {
        resolveHost: async () => ["93.184.216.34"],
      })
    );
  });

  it("permits HTTP loopback ONLY when allowLoopbackUpstream=true AND host is strictly 127.0.0.1/::1/localhost", async () => {
    const guard = createSsrfGuard({
      allowLoopbackUpstream: true,
      resolveHost: async (host) => {
        if (host === "localhost") return ["127.0.0.1", "::1"];
        return ["93.184.216.34"];
      },
    });

    expect((await guard.assertSafeUrl("http://127.0.0.1:8787/mcp")).allowed).toBe(true);
    expect((await guard.assertSafeUrl("http://[::1]:8787/mcp")).allowed).toBe(true);
    expect((await guard.assertSafeUrl("http://localhost:8787/mcp")).allowed).toBe(true);
    expect((await guard.assertSafeUrl("https://api.example.com/mcp")).allowed).toBe(true);

    // Still blocks non-loopback HTTP, non-127.0.0.1 loopback, private IPs, and metadata!
    await expectSsrfBlocked(guard.assertSafeUrl("http://api.example.com/mcp"));
    await expectSsrfBlocked(guard.assertSafeUrl("http://127.0.0.2:8787/mcp"));
    await expectSsrfBlocked(guard.assertSafeUrl("https://10.0.0.1/mcp"));
    await expectSsrfBlocked(guard.assertSafeUrl("https://169.254.169.254/latest/meta-data/"));
    await expectSsrfBlocked(guard.assertSafeUrl("file:///etc/passwd"));

    // Even with allowLoopbackUpstream=true, localhost resolving to private/metadata IP is blocked
    const poisonedLocalhostGuard = createSsrfGuard({
      allowLoopbackUpstream: true,
      resolveHost: async () => ["169.254.169.254"],
    });
    await expectSsrfBlocked(poisonedLocalhostGuard.assertSafeUrl("http://localhost:8787/mcp"));
  });

  it("blocks DNS rebinding to private/metadata IP and mixed public+private DNS responses", async () => {
    let callCount = 0;
    const fetchedUrls: string[] = [];

    const guard = createSsrfGuard({
      resolveHost: async (host) => {
        if (host === "rebind.example.com") {
          callCount += 1;
          return callCount === 1 ? ["93.184.216.34"] : ["169.254.169.254"];
        }
        if (host === "mixed.example.com") {
          return ["93.184.216.34", "10.0.0.5"];
        }
        return [];
      },
      fetchFn: async (input) => {
        fetchedUrls.push(String(input));
        return new Response("ok", { status: 200 });
      },
    });

    // Mixed public + private DNS record is blocked immediately
    await expectSsrfBlocked(guard.safeFetch("https://mixed.example.com/tool"));
    expect(fetchedUrls).toHaveLength(0);

    // First call resolves to public IP -> succeeds
    const res1 = await guard.safeFetch("https://rebind.example.com/tool");
    expect(res1.status).toBe(200);
    expect(fetchedUrls).toHaveLength(1);

    // Second call rebinds DNS to cloud metadata IP -> blocked BEFORE fetchFn executes
    await expectSsrfBlocked(guard.safeFetch("https://rebind.example.com/tool"));
    expect(fetchedUrls).toHaveLength(1);

    // Empty DNS resolution fails closed
    await expectSsrfBlocked(guard.safeFetch("https://nxdomain.example.com/tool"));
  });

  it("re-validates redirects manually, blocks redirects to internal IPs, enforces max 3 hops, and strips Authorization/Cookie on cross-origin redirects", async () => {
    const seenCalls: Array<{
      url: string;
      method: string;
      redirect: RequestRedirect | undefined;
      authorization: string | null;
      cookie: string | null;
      custom: string | null;
    }> = [];

    const guard = createSsrfGuard({
      selfHosts: ["mcp.agentsea.space"],
      resolveHost: async (host) => {
        if (host === "origin-a.example.com") return ["93.184.216.34"];
        if (host === "origin-b.example.com") return ["1.1.1.1"];
        if (host === "internal-target.example.com") return ["10.0.0.42"];
        return ["8.8.8.8"];
      },
      fetchFn: async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        seenCalls.push({
          url,
          method: init?.method ?? "GET",
          redirect: init?.redirect,
          authorization: headers.get("authorization"),
          cookie: headers.get("cookie"),
          custom: headers.get("x-trace-id"),
        });

        if (url === "https://origin-a.example.com/hop1") {
          return new Response(null, {
            status: 302,
            headers: { location: "/same-origin-hop2" },
          });
        }
        if (url === "https://origin-a.example.com/same-origin-hop2") {
          return new Response(null, {
            status: 307,
            headers: { location: "https://origin-b.example.com/final" },
          });
        }
        if (url === "https://origin-b.example.com/final") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (url === "https://origin-a.example.com/to-metadata") {
          return new Response(null, {
            status: 302,
            headers: { location: "http://169.254.169.254/latest/meta-data/" },
          });
        }
        if (url === "https://origin-a.example.com/to-private-dns") {
          return new Response(null, {
            status: 301,
            headers: { location: "https://internal-target.example.com/secret" },
          });
        }
        if (url.startsWith("https://origin-a.example.com/loop/")) {
          const idx = Number(url.split("/").pop());
          return new Response(null, {
            status: 302,
            headers: { location: `/loop/${idx + 1}` },
          });
        }
        return new Response("not found", { status: 404 });
      },
    });

    // Same-origin redirect keeps Authorization/Cookie; cross-origin redirect strips them
    const res = await guard.safeFetch("https://origin-a.example.com/hop1", {
      headers: {
        Authorization: "Bearer top-secret-token",
        Cookie: "session=secret-cookie",
        "X-Trace-Id": "trace-123",
      },
    });
    expect(res.status).toBe(200);
    expect(seenCalls).toHaveLength(3);
    expect(seenCalls[0].redirect).toBe("manual");
    expect(seenCalls[0].authorization).toBe("Bearer top-secret-token");
    expect(seenCalls[0].cookie).toBe("session=secret-cookie");

    // Hop 2 (same origin) preserves credentials
    expect(seenCalls[1].url).toBe("https://origin-a.example.com/same-origin-hop2");
    expect(seenCalls[1].authorization).toBe("Bearer top-secret-token");
    expect(seenCalls[1].cookie).toBe("session=secret-cookie");

    // Hop 3 (cross origin) strips Authorization and Cookie, preserves non-credential header
    expect(seenCalls[2].url).toBe("https://origin-b.example.com/final");
    expect(seenCalls[2].authorization).toBeNull();
    expect(seenCalls[2].cookie).toBeNull();
    expect(seenCalls[2].custom).toBe("trace-123");

    // Redirect to metadata IP is blocked BEFORE touching metadata host
    const callsBeforeMeta = seenCalls.length;
    await expectSsrfBlocked(guard.safeFetch("https://origin-a.example.com/to-metadata"));
    expect(seenCalls.length).toBe(callsBeforeMeta + 1);
    expect(seenCalls.some((c) => c.url.includes("169.254.169.254"))).toBe(false);

    // Redirect to hostname resolving to RFC1918 private IP is blocked
    await expectSsrfBlocked(guard.safeFetch("https://origin-a.example.com/to-private-dns"));
    expect(seenCalls.some((c) => c.url.includes("internal-target.example.com"))).toBe(false);

    // Exceeding max 3 redirect hops is blocked
    await expectSsrfBlocked(guard.safeFetch("https://origin-a.example.com/loop/0"));
  });
});
