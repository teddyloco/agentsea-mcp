/**
 * Hono REST `/api/v1/*` router mounting all management & observability endpoints
 * with strict middleware ordering:
 *   1. Public exception (`GET /api/v1/capabilities`)
 *   2. Authenticate principal (`401 E-mcp-gateway-001`)
 *   3. Separation of Duties write guard (`403 E-mcp-gateway-002`)
 *   4. Route-specific scope enforcement (`403 E-mcp-gateway-003`)
 *   5. REST 64 KiB JSON body cap (`413 E-mcp-gateway-006`; artifact transfers use dedicated transfer cap)
 *
 * Canonical specs: FR-mcp-gateway-008, BR-mcp-gateway-002, TECH-SPEC.md §5.
 */

import { Hono } from "hono";
import {
  GatewayError,
  REST_MAX_BODY_BYTES,
  SCOPES,
  type Handler,
  type Principal,
  type RequestContext,
} from "../contracts.js";
import { defaultEnforceWriteGuard, errorToResponse } from "./errors.js";
import {
  DEFAULT_ARTIFACT_TRANSFER_MAX_BYTES,
  createRestHandlers,
  enforceBodyLimit,
  requireAnyScope,
  requireScope,
  type RestDeps,
  type RestEnv,
} from "./handlers.js";

function isPublicCapabilitiesRoute(method: string, pathname: string): boolean {
  return method.toUpperCase() === "GET" && pathname === "/api/v1/capabilities";
}

function recordSodAuditSafely(
  deps: RestDeps,
  principal: Principal,
  method: string,
  pathname: string,
  traceId: string
): void {
  if (!deps.diagnostics?.audit) {
    return;
  }
  try {
    deps.diagnostics.audit.append({
      tenantId: principal.tenantId,
      subject: principal.subject,
      action: "auth.sod_denied",
      resource: `${method.toUpperCase()} ${pathname}`,
      outcome: "denied",
      traceId,
      detail: {
        code: "separation_of_duties",
        specId: "E-mcp-gateway-002",
        method: method.toUpperCase(),
        path: pathname,
      },
    });
  } catch {
    // Never mask the 403 SoD refusal if audit sink fails (e.g., tenant not seeded in a mock).
  }
}

/**
 * Builds the configured Hono router for `/api/v1/*`.
 */
export function createRestRouter(deps: RestDeps): Hono<RestEnv> {
  const app = new Hono<RestEnv>();
  const handlers = createRestHandlers(deps);
  const jsonBodyCap = enforceBodyLimit(deps.maxJsonBodyBytes ?? REST_MAX_BODY_BYTES);
  const transferBodyCap = enforceBodyLimit(
    deps.maxArtifactTransferBytes ?? DEFAULT_ARTIFACT_TRANSFER_MAX_BYTES
  );
  const enforceWriteGuard = deps.enforceWriteGuard ?? defaultEnforceWriteGuard;

  // Global error & 404 normalization.
  app.onError((err, c) => {
    const traceId = c.get("traceId") || deps.id();
    return errorToResponse(err, traceId);
  });

  app.notFound((c) => {
    const traceId = c.get("traceId") || deps.id();
    return errorToResponse(
      new GatewayError("NOT_FOUND", `Route not found: ${c.req.method} ${c.req.path}`),
      traceId
    );
  });

  // Steps 1 -> 2 -> 3 middleware on all /api/v1/* traffic.
  app.use("/api/v1/*", async (c, next) => {
    const traceId = deps.id();
    c.set("traceId", traceId);

    const method = c.req.method.toUpperCase();
    const pathname = c.req.path;

    // 1. Public exception: GET /api/v1/capabilities
    if (isPublicCapabilitiesRoute(method, pathname)) {
      await next();
      return;
    }

    // 2. Authenticate principal (401 E-mcp-gateway-001 on failure)
    let principal: Principal | null | undefined;
    try {
      principal = await deps.authenticate(c.req.raw);
    } catch (err) {
      if (err instanceof GatewayError) {
        throw err;
      }
      throw new GatewayError("INVALID_TOKEN", "Authentication failed");
    }

    if (!principal || !principal.tenantId || !principal.subject) {
      throw new GatewayError("INVALID_TOKEN", "Authentication required");
    }

    // 3. Enforce Separation of Duties write guard (403 E-mcp-gateway-002)
    try {
      await enforceWriteGuard(principal, method, pathname);
    } catch (err) {
      if (err instanceof GatewayError && err.code === "separation_of_duties") {
        recordSodAuditSafely(deps, principal, method, pathname, traceId);
      }
      throw err;
    }

    const requestContext: RequestContext = {
      principal,
      traceId,
      signal: c.req.raw.signal,
      requestIp: c.req.header("x-forwarded-for")?.split(",")[0]?.trim() || undefined,
      origin: c.req.header("origin") || undefined,
    };
    c.set("requestContext", requestContext);

    await next();
  });

  // --- Public capabilities ---
  app.get("/api/v1/capabilities", handlers.capabilities);

  // --- Skills ---
  app.get("/api/v1/skills", requireScope(SCOPES.SKILLS_READ), handlers.skillsList);
  app.post("/api/v1/skills", requireScope(SCOPES.SKILLS_WRITE), jsonBodyCap, handlers.skillsCreate);
  app.post(
    "/api/v1/skills/library",
    requireScope(SCOPES.SKILLS_WRITE),
    jsonBodyCap,
    handlers.skillsInstallLibrary
  );
  app.get("/api/v1/skills/:id", requireScope(SCOPES.SKILLS_READ), handlers.skillsGet);
  app.patch(
    "/api/v1/skills/:id",
    requireScope(SCOPES.SKILLS_WRITE),
    jsonBodyCap,
    handlers.skillsPatch
  );
  app.delete("/api/v1/skills/:id", requireScope(SCOPES.SKILLS_WRITE), handlers.skillsDelete);
  app.post(
    "/api/v1/skills/:id/rollback",
    requireScope(SCOPES.SKILLS_WRITE),
    jsonBodyCap,
    handlers.skillsRollback
  );
  app.post(
    "/api/v1/skills/:id/run",
    requireScope(SCOPES.MCP_INVOKE),
    jsonBodyCap,
    handlers.skillsRun
  );

  // --- Upstream Connections ---
  app.get("/api/v1/connections", requireScope(SCOPES.MCP_MANAGE), handlers.connectionsList);
  app.post(
    "/api/v1/connections",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.connectionsCreate
  );
  app.get("/api/v1/connections/:id", requireScope(SCOPES.MCP_MANAGE), handlers.connectionsGet);
  app.patch(
    "/api/v1/connections/:id",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.connectionsPatch
  );
  app.delete(
    "/api/v1/connections/:id",
    requireScope(SCOPES.MCP_MANAGE),
    handlers.connectionsDelete
  );
  app.post(
    "/api/v1/connections/:id/sync",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.connectionsSync
  );
  app.post(
    "/api/v1/connections/:id/tools/approve",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.connectionsApproveTool
  );

  // --- Tools Catalog & Dispatch ---
  app.get(
    "/api/v1/tools",
    requireAnyScope([SCOPES.MCP_INVOKE, SCOPES.MCP_MANAGE]),
    handlers.toolsList
  );
  app.post(
    "/api/v1/tools/:id/approve",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.toolsApprove
  );
  app.post(
    "/api/v1/tools/:id/block",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.toolsBlock
  );
  app.post(
    "/api/v1/tools/:id/call",
    requireScope(SCOPES.MCP_INVOKE),
    jsonBodyCap,
    handlers.toolsCall
  );

  // --- Policies & Decisions ---
  app.get("/api/v1/policies", requireScope(SCOPES.MCP_MANAGE), handlers.policiesList);
  app.post(
    "/api/v1/policies",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.policiesCreate
  );
  app.get("/api/v1/policies/:id", requireScope(SCOPES.MCP_MANAGE), handlers.policiesGet);
  app.patch(
    "/api/v1/policies/:id",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.policiesPatch
  );
  app.delete("/api/v1/policies/:id", requireScope(SCOPES.MCP_MANAGE), handlers.policiesDelete);
  app.post(
    "/api/v1/decisions",
    requireAnyScope([SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE]),
    jsonBodyCap,
    handlers.decisionsEvaluate
  );

  // --- Approvals ---
  app.get("/api/v1/approvals", requireScope(SCOPES.MCP_MANAGE), handlers.approvalsList);
  app.post(
    "/api/v1/approvals/:id/approve",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.approvalsApprove
  );
  app.post(
    "/api/v1/approvals/:id/deny",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.approvalsDeny
  );
  app.post(
    "/api/v1/approvals/:id/decide",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.approvalsDecide
  );

  // --- Durable Jobs ---
  app.get("/api/v1/jobs", requireScope(SCOPES.JOBS_READ), handlers.jobsList);
  app.post("/api/v1/jobs", requireScope(SCOPES.JOBS_WRITE), jsonBodyCap, handlers.jobsCreate);
  app.get("/api/v1/jobs/:id", requireScope(SCOPES.JOBS_READ), handlers.jobsGet);
  app.post(
    "/api/v1/jobs/:id/cancel",
    requireScope(SCOPES.JOBS_WRITE),
    jsonBodyCap,
    handlers.jobsCancel
  );
  app.post(
    "/api/v1/jobs/:id/retry",
    requireScope(SCOPES.JOBS_WRITE),
    jsonBodyCap,
    handlers.jobsRetry
  );

  // --- Webhooks ---
  app.get("/api/v1/webhooks", requireScope(SCOPES.MCP_MANAGE), handlers.webhooksList);
  app.post(
    "/api/v1/webhooks",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.webhooksCreate
  );
  app.get("/api/v1/webhooks/:id", requireScope(SCOPES.MCP_MANAGE), handlers.webhooksGet);
  app.patch(
    "/api/v1/webhooks/:id",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.webhooksPatch
  );
  app.delete("/api/v1/webhooks/:id", requireScope(SCOPES.MCP_MANAGE), handlers.webhooksDelete);

  // --- Artifacts & Transfers ---
  app.get("/api/v1/artifacts", requireScope(SCOPES.ARTIFACTS_READ), handlers.artifactsList);
  app.post(
    "/api/v1/artifacts",
    requireScope(SCOPES.ARTIFACTS_WRITE),
    jsonBodyCap,
    handlers.artifactsCreate
  );
  app.get("/api/v1/artifacts/:id", requireScope(SCOPES.ARTIFACTS_READ), handlers.artifactsGet);
  app.delete(
    "/api/v1/artifacts/:id",
    requireScope(SCOPES.ARTIFACTS_WRITE),
    handlers.artifactsDelete
  );
  // Artifact transfers explicitly bypass the 64 KiB JSON cap and apply the artifact transfer cap.
  app.put(
    "/api/v1/artifact-transfers/:id",
    requireScope(SCOPES.ARTIFACTS_WRITE),
    transferBodyCap,
    handlers.artifactTransferUpload
  );
  app.get(
    "/api/v1/artifact-transfers/:id",
    requireScope(SCOPES.ARTIFACTS_READ),
    handlers.artifactTransferDownload
  );

  // --- Hybrid Observability (diagnostics/v1 + overview) ---
  app.get(
    "/api/v1/diagnostics/v1/audit",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.diagnosticsAudit
  );
  app.get(
    "/api/v1/diagnostics/v1/traces/:traceId",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.diagnosticsTrace
  );
  app.get(
    "/api/v1/diagnostics/v1/usage",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.diagnosticsUsage
  );
  app.get(
    "/api/v1/diagnostics/v1/health",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.diagnosticsHealth
  );
  app.get(
    "/api/v1/diagnostics/v1/attention",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.diagnosticsAttentionList
  );
  app.post(
    "/api/v1/diagnostics/v1/attention/:id/ack",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.diagnosticsAttentionAck
  );
  app.post(
    "/api/v1/diagnostics/v1/attention/:id/resolve",
    requireScope(SCOPES.MCP_MANAGE),
    jsonBodyCap,
    handlers.diagnosticsAttentionResolve
  );
  app.get(
    "/api/v1/observability/overview",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.observabilityOverview
  );

  // --- Shield Quota ---
  app.get(
    "/api/v1/shield/quota",
    requireScope(SCOPES.OBSERVABILITY_READ),
    handlers.shieldQuota
  );

  return app;
}

/**
 * Creates a standard Web Fetch `Handler` for all `/api/v1/*` routes.
 */
export function createRestHandler(deps: RestDeps): Handler {
  const router = createRestRouter(deps);
  return async (request: Request): Promise<Response> => {
    return await router.fetch(request);
  };
}
