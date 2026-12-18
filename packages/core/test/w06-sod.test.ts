import { describe, expect, it } from "vitest";
import { GatewayError, SCOPES, type Principal } from "../src/contracts.js";
import {
  assertScopes,
  assertSeparationOfDuties,
  createWriteGuard,
} from "../src/governance/index.js";

function makePrincipal(scopes: readonly string[]): Principal {
  return {
    tenantId: "tenant-a",
    subject: "user-1",
    plan: "pro",
    scopes,
    roles: ["member"],
    authMethod: "oauth",
  };
}

describe("W06 — Separation of Duties & Scope Guard (sod.ts)", () => {
  it("blocks POST, PUT, PATCH, DELETE on /api/v1/* when principal carries both mcp:manage and mcp:invoke (403 E-mcp-gateway-002)", () => {
    const dualToken = makePrincipal([SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE]);

    for (const method of ["POST", "PUT", "PATCH", "DELETE", "post", "patch"]) {
      for (const path of [
        "/api/v1/connections",
        "/api/v1/policies/rule-1",
        "/api/v1/approvals/app-1/decide",
        "/api/v1",
        "/api/v1/skills?force=true",
        "https://mcp.agentsea.space/api/v1/webhooks",
        "//api//v1/connections",
        "/api/v2/../v1/connections",
        "/api/v2/%2e%2e/v1/connections",
        "/api/%761/policies",
        "/api/v1%2fconnections",
      ]) {
        try {
          assertSeparationOfDuties(dualToken, method, path);
          expect.unreachable(`expected SoD block for ${method} ${path}`);
        } catch (err) {
          expect(err).toBeInstanceOf(GatewayError);
          const ge = err as GatewayError;
          expect(ge.code).toBe("separation_of_duties");
          expect(ge.httpStatus).toBe(403);
          expect(ge.specId).toBe("E-mcp-gateway-002");
        }
      }
    }
  });

  it("allows read-only HTTP methods on /api/v1/* and non-/api/v1 paths", () => {
    const dualToken = makePrincipal([SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE]);

    expect(() =>
      assertSeparationOfDuties(dualToken, "GET", "/api/v1/connections")
    ).not.toThrow();
    expect(() =>
      assertSeparationOfDuties(dualToken, "HEAD", "/api/v1/capabilities")
    ).not.toThrow();
    expect(() =>
      assertSeparationOfDuties(dualToken, "OPTIONS", "/api/v1/policies")
    ).not.toThrow();
    expect(() =>
      assertSeparationOfDuties(dualToken, "POST", "/mcp")
    ).not.toThrow();
    expect(() =>
      assertSeparationOfDuties(dualToken, "POST", "/api/v10/other")
    ).not.toThrow();
  });

  it("allows single-duty tokens (mcp:manage only or mcp:invoke only) past SoD check", () => {
    const manageOnly = makePrincipal([SCOPES.MCP_MANAGE, SCOPES.SKILLS_WRITE]);
    const invokeOnly = makePrincipal([SCOPES.MCP_INVOKE, SCOPES.SKILLS_READ]);

    expect(() =>
      assertSeparationOfDuties(manageOnly, "POST", "/api/v1/connections")
    ).not.toThrow();
    expect(() =>
      assertSeparationOfDuties(invokeOnly, "POST", "/api/v1/tools/1/call")
    ).not.toThrow();
  });

  it("enforces required scopes and throws 403 E-mcp-gateway-003 when any scope is missing", () => {
    const reader = makePrincipal([SCOPES.SKILLS_READ, SCOPES.JOBS_READ]);

    expect(() => assertScopes(reader, [])).not.toThrow();
    expect(() =>
      assertScopes(reader, [SCOPES.SKILLS_READ, SCOPES.JOBS_READ])
    ).not.toThrow();

    try {
      assertScopes(reader, [SCOPES.SKILLS_READ, SCOPES.MCP_MANAGE, SCOPES.ARTIFACTS_WRITE]);
      expect.unreachable("expected INSUFFICIENT_SCOPE");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      const ge = err as GatewayError;
      expect(ge.code).toBe("insufficient_scope");
      expect(ge.httpStatus).toBe(403);
      expect(ge.specId).toBe("E-mcp-gateway-003");
      expect(ge.details).toEqual({
        requiredScopes: [
          SCOPES.SKILLS_READ,
          SCOPES.MCP_MANAGE,
          SCOPES.ARTIFACTS_WRITE,
        ],
        missingScopes: [SCOPES.MCP_MANAGE, SCOPES.ARTIFACTS_WRITE],
      });
    }
  });

  it("composes SoD and scope checks inside createWriteGuard (SoD checked before scope errors)", () => {
    const guard = createWriteGuard();

    expect(guard.isGuardedWrite("POST", "/api/v1/policies")).toBe(true);
    expect(guard.isGuardedWrite("GET", "/api/v1/policies")).toBe(false);
    expect(guard.isGuardedWrite("POST", "/mcp")).toBe(false);

    // Dual token missing an extra scope still fails with SEPARATION_OF_DUTIES first
    const dualToken = makePrincipal([SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE]);
    try {
      guard.check({
        principal: dualToken,
        method: "DELETE",
        path: "/api/v1/policies/p-1",
        requiredScopes: [SCOPES.MCP_MANAGE, SCOPES.SKILLS_WRITE],
      });
      expect.unreachable("expected SoD first");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).specId).toBe("E-mcp-gateway-002");
    }

    // Manage-only token passes when required scopes are present
    const admin = makePrincipal([SCOPES.MCP_MANAGE]);
    expect(() =>
      guard.check({
        principal: admin,
        method: "PATCH",
        path: "/api/v1/policies/p-1",
        requiredScopes: [SCOPES.MCP_MANAGE],
      })
    ).not.toThrow();

    // Missing scope fails with E-mcp-gateway-003
    try {
      guard.check({
        principal: admin,
        method: "POST",
        path: "/api/v1/skills",
        requiredScopes: [SCOPES.SKILLS_WRITE],
      });
      expect.unreachable("expected insufficient_scope");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).specId).toBe("E-mcp-gateway-003");
    }
  });
});
