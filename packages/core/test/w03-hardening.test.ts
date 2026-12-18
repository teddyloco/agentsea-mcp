import { describe, expect, it } from "vitest";
import {
  GatewayError,
  MCP_MAX_BODY_BYTES,
  REST_MAX_BODY_BYTES,
} from "../src/contracts.js";
import {
  applySecurityHeaders,
  checkHost,
  checkOrigin,
  createHardening,
  readBoundedBody,
  readBoundedText,
} from "../src/protocol/hardening.js";

function streamOfChunks(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
}

describe("W03 HTTP Transport Hardening", () => {
  describe("checkHost (DNS-rebinding guard)", () => {
    it("allows configured hostnames and exact host:port matches", () => {
      const hardening = createHardening({
        allowedHosts: ["mcp.agentsea.space", "127.0.0.1:8787", "localhost", "::1"],
      });

      const prodReq = new Request("https://mcp.agentsea.space/mcp", {
        headers: { Host: "mcp.agentsea.space" },
      });
      expect(hardening.checkHost(prodReq).allowed).toBe(true);

      const localPortReq = new Request("http://127.0.0.1:8787/mcp", {
        headers: { Host: "127.0.0.1:8787" },
      });
      expect(hardening.checkHost(localPortReq).allowed).toBe(true);

      const ipv6Req = new Request("http://[::1]:8787/mcp", {
        headers: { Host: "[::1]:8787" },
      });
      expect(hardening.checkHost(ipv6Req).allowed).toBe(true);
    });

    it("rejects mismatched, wrong-port, and smuggled Host headers with 421", async () => {
      const hardening = createHardening({
        allowedHosts: ["mcp.agentsea.space", "127.0.0.1:8787"],
      });

      const hostile = hardening.checkHost(
        new Request("https://mcp.agentsea.space/mcp", {
          headers: { Host: "attacker.example" },
        })
      );
      expect(hostile.allowed).toBe(false);
      expect(hostile.status).toBe(421);
      expect(hostile.response?.status).toBe(421);
      expect(hostile.response?.headers.get("x-content-type-options")).toBe("nosniff");
      const body = (await hostile.response?.json()) as { error: { code: string } };
      expect(body.error.code).toBe("host_not_allowed");

      const wrongPort = hardening.checkHost(
        new Request("http://127.0.0.1:9999/mcp", {
          headers: { Host: "127.0.0.1:9999" },
        })
      );
      expect(wrongPort.allowed).toBe(false);
      expect(wrongPort.status).toBe(421);

      // Explicit :80 port in allowlist must NOT match arbitrary ports
      const explicitPort80 = checkHost(
        new Request("http://mcp.agentsea.space:9999/mcp", {
          headers: { Host: "mcp.agentsea.space:9999" },
        }),
        ["mcp.agentsea.space:80"]
      );
      expect(explicitPort80.allowed).toBe(false);
      expect(explicitPort80.status).toBe(421);

      const exactPort80 = checkHost(
        new Request("http://mcp.agentsea.space:80/mcp", {
          headers: { Host: "mcp.agentsea.space:80" },
        }),
        ["mcp.agentsea.space:80"]
      );
      expect(exactPort80.allowed).toBe(true);

      const smuggled = checkHost(
        new Request("https://mcp.agentsea.space/mcp", {
          headers: { Host: "mcp.agentsea.space@attacker.example" },
        }),
        ["mcp.agentsea.space"],
        403
      );
      expect(smuggled.allowed).toBe(false);
      expect(smuggled.status).toBe(403);
      expect(smuggled.response?.status).toBe(403);
    });

    it("fails closed when allowedHosts is empty or contains wildcard", () => {
      const req = new Request("https://mcp.agentsea.space/mcp", {
        headers: { Host: "mcp.agentsea.space" },
      });
      expect(checkHost(req, []).allowed).toBe(false);
      expect(checkHost(req, ["*"]).allowed).toBe(false);
    });
  });

  describe("checkOrigin (strict CORS guard)", () => {
    const allowedOrigins = ["https://mcp.agentsea.space", "http://127.0.0.1:8787"];

    it("rejects hostile Origin on state-changing requests with 403", async () => {
      const req = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { Origin: "https://evil.example" },
      });
      const result = checkOrigin(req, allowedOrigins);
      expect(result.allowed).toBe(false);
      expect(result.status).toBe(403);
      expect(result.response?.status).toBe(403);
      expect(result.response?.headers.get("access-control-allow-origin")).toBeNull();
      expect(result.response?.headers.get("vary")).toContain("Origin");
    });

    it("rejects null Origin and hostile OPTIONS preflight with 403", () => {
      const nullOriginReq = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { Origin: "null" },
      });
      expect(checkOrigin(nullOriginReq, allowedOrigins).allowed).toBe(false);

      const hostilePreflight = new Request("https://mcp.agentsea.space/mcp", {
        method: "OPTIONS",
        headers: {
          Origin: "https://evil.example",
          "Access-Control-Request-Method": "POST",
        },
      });
      const res = checkOrigin(hostilePreflight, allowedOrigins);
      expect(res.allowed).toBe(false);
      expect(res.status).toBe(403);
      expect(res.response?.status).toBe(403);
    });

    it("emits Access-Control-Allow-Origin only for allowlisted origins and handles preflight", () => {
      const preflight = new Request("https://mcp.agentsea.space/mcp", {
        method: "OPTIONS",
        headers: {
          Origin: "https://mcp.agentsea.space",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Authorization, Mcp-Session-Id",
        },
      });
      const preflightRes = checkOrigin(preflight, allowedOrigins);
      expect(preflightRes.allowed).toBe(true);
      expect(preflightRes.isPreflight).toBe(true);
      expect(preflightRes.response?.status).toBe(204);
      expect(
        preflightRes.response?.headers.get("access-control-allow-origin")
      ).toBe("https://mcp.agentsea.space");
      expect(
        preflightRes.response?.headers.get("access-control-allow-headers")
      ).toContain("Mcp-Session-Id");
      expect(preflightRes.response?.headers.get("vary")).toContain("Origin");

      const allowedPost = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { Origin: "https://mcp.agentsea.space" },
      });
      const postRes = checkOrigin(allowedPost, allowedOrigins);
      expect(postRes.allowed).toBe(true);
      expect(postRes.corsHeaders["Access-Control-Allow-Origin"]).toBe(
        "https://mcp.agentsea.space"
      );

      // Safe GET with untrusted origin does not emit Access-Control-Allow-Origin
      const safeGet = new Request("https://mcp.agentsea.space/healthz", {
        method: "GET",
        headers: { Origin: "https://other.example" },
      });
      const safeRes = checkOrigin(safeGet, allowedOrigins);
      expect(safeRes.allowed).toBe(true);
      expect(safeRes.corsHeaders["Access-Control-Allow-Origin"]).toBeUndefined();
      expect(safeRes.corsHeaders.Vary).toBe("Origin");

      // Non-browser client without Origin is allowed without ACAO
      const cliPost = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
      });
      const cliRes = checkOrigin(cliPost, allowedOrigins);
      expect(cliRes.allowed).toBe(true);
      expect(cliRes.corsHeaders["Access-Control-Allow-Origin"]).toBeUndefined();
    });
  });

  describe("readBoundedBody (4 MiB MCP & 64 KiB REST limits, E-mcp-gateway-006)", () => {
    it("reads valid payloads up to exact byte boundary", async () => {
      const exactRest = new Uint8Array(REST_MAX_BODY_BYTES).fill(0x61);
      const req = new Request("https://mcp.agentsea.space/api/v1/skills", {
        method: "POST",
        body: exactRest,
      });
      const result = await readBoundedBody(req, REST_MAX_BODY_BYTES);
      expect(result.byteLength).toBe(REST_MAX_BODY_BYTES);
    });

    it("rejects oversized Content-Length before streaming with 413 E-mcp-gateway-006", async () => {
      const req = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { "Content-Length": String(MCP_MAX_BODY_BYTES + 1) },
        body: "tiny",
      });

      await expect(readBoundedBody(req, MCP_MAX_BODY_BYTES)).rejects.toSatisfy(
        (err: unknown) => {
          expect(err).toBeInstanceOf(GatewayError);
          const ge = err as GatewayError;
          expect(ge.code).toBe("payload_too_large");
          expect(ge.httpStatus).toBe(413);
          expect(ge.specId).toBe("E-mcp-gateway-006");
          return true;
        }
      );
    });

    it("rejects streamed body exceeding 4 MiB even without Content-Length", async () => {
      const chunk1 = new Uint8Array(2 * 1024 * 1024).fill(0x78);
      const chunk2 = new Uint8Array(2 * 1024 * 1024 + 1).fill(0x79);
      const req = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        body: streamOfChunks([chunk1, chunk2]),
        duplex: "half",
      } as RequestInit);

      await expect(readBoundedBody(req, MCP_MAX_BODY_BYTES)).rejects.toSatisfy(
        (err: unknown) => {
          expect(err).toBeInstanceOf(GatewayError);
          const ge = err as GatewayError;
          expect(ge.code).toBe("payload_too_large");
          expect(ge.httpStatus).toBe(413);
          expect(ge.specId).toBe("E-mcp-gateway-006");
          return true;
        }
      );
    });

    it("rejects REST streamed body exceeding 64 KiB and malformed Content-Length", async () => {
      const overRest = new Uint8Array(REST_MAX_BODY_BYTES + 16).fill(0x62);
      const req = new Request("https://mcp.agentsea.space/api/v1/connections", {
        method: "POST",
        body: streamOfChunks([overRest]),
        duplex: "half",
      } as RequestInit);

      await expect(readBoundedText(req, REST_MAX_BODY_BYTES)).rejects.toMatchObject({
        code: "payload_too_large",
        httpStatus: 413,
        specId: "E-mcp-gateway-006",
      });

      const badLengthReq = new Request("https://mcp.agentsea.space/mcp", {
        method: "POST",
        headers: { "Content-Length": "not-a-number" },
        body: "{}",
      });
      await expect(readBoundedBody(badLengthReq, MCP_MAX_BODY_BYTES)).rejects.toMatchObject({
        code: "bad_request",
        httpStatus: 400,
      });
    });
  });

  describe("applySecurityHeaders", () => {
    it("sets required security headers and optional CSP", () => {
      const headers = new Headers();
      applySecurityHeaders(headers, {
        contentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'",
      });

      expect(headers.get("x-content-type-options")).toBe("nosniff");
      expect(headers.get("referrer-policy")).toBe("no-referrer");
      expect(headers.get("x-frame-options")).toBe("DENY");
      expect(headers.get("permissions-policy")).toBe(
        "camera=(), microphone=(), geolocation=()"
      );
      expect(headers.get("content-security-policy")).toBe(
        "default-src 'none'; frame-ancestors 'none'"
      );
    });
  });
});
