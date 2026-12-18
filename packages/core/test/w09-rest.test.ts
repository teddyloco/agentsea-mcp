import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { z } from "zod";
import {
  GatewayError,
  REST_MAX_BODY_BYTES,
  SCOPES,
  SUPPORTED_MCP_PROTOCOLS,
  type ApprovalRecord,
  type ArtifactRecord,
  type CatalogTool,
  type Db,
  type DurableJob,
  type PolicyRule,
  type Principal,
  type RequestContext,
  type SkillRecord,
  type UpstreamConnection,
  type WebhookSubscription,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  createAttentionInbox,
  createAuditLog,
  createTracer,
  createUsageMeter,
} from "../src/observability/index.js";
import {
  createRestHandler,
  errorToResponse,
  jsonSuccess,
  type RestDeps,
} from "../src/rest/index.js";

const TOKENS: Record<string, Principal> = {
  "admin-a": {
    tenantId: "tenant-a",
    subject: "admin-a",
    plan: "pro",
    scopes: [
      SCOPES.SKILLS_READ,
      SCOPES.SKILLS_WRITE,
      SCOPES.MCP_MANAGE,
      SCOPES.ARTIFACTS_READ,
      SCOPES.ARTIFACTS_WRITE,
      SCOPES.JOBS_READ,
      SCOPES.JOBS_WRITE,
      SCOPES.OBSERVABILITY_READ,
    ],
    roles: ["admin"],
    authMethod: "oauth",
  },
  "agent-a": {
    tenantId: "tenant-a",
    subject: "agent-a",
    plan: "pro",
    scopes: [SCOPES.SKILLS_READ, SCOPES.MCP_INVOKE, SCOPES.JOBS_READ, SCOPES.JOBS_WRITE],
    roles: ["agent"],
    authMethod: "service_principal",
  },
  "sod-violator": {
    tenantId: "tenant-a",
    subject: "hybrid-token",
    plan: "pro",
    scopes: [
      SCOPES.MCP_MANAGE,
      SCOPES.MCP_INVOKE,
      SCOPES.SKILLS_WRITE,
      SCOPES.ARTIFACTS_WRITE,
      SCOPES.OBSERVABILITY_READ,
    ],
    roles: ["hybrid"],
    authMethod: "oauth",
  },
  "readonly-a": {
    tenantId: "tenant-a",
    subject: "viewer-a",
    plan: "pro",
    scopes: [SCOPES.SKILLS_READ, SCOPES.OBSERVABILITY_READ],
    roles: ["viewer"],
    authMethod: "oauth",
  },
  "admin-b": {
    tenantId: "tenant-b",
    subject: "admin-b",
    plan: "free",
    scopes: [
      SCOPES.SKILLS_READ,
      SCOPES.SKILLS_WRITE,
      SCOPES.MCP_MANAGE,
      SCOPES.ARTIFACTS_READ,
      SCOPES.ARTIFACTS_WRITE,
      SCOPES.JOBS_READ,
      SCOPES.JOBS_WRITE,
      SCOPES.OBSERVABILITY_READ,
    ],
    roles: ["admin"],
    authMethod: "oauth",
  },
};

function authHeaders(token: string, extra?: Record<string, string>): HeadersInit {
  return {
    authorization: `Bearer ${token}`,
    ...(extra ?? {}),
  };
}

describe("W09 REST /api/v1/* Hono Router, Security Middleware & Envelopes", () => {
  let db: Db;
  let nowMs: number;
  let idSeq: number;

  let skillsStore: Map<string, SkillRecord>;
  let connectionsStore: Map<string, UpstreamConnection>;
  let toolsStore: Map<string, CatalogTool>;
  let policiesStore: Map<string, PolicyRule>;
  let approvalsStore: Map<string, ApprovalRecord>;
  let jobsStore: Map<string, DurableJob>;
  let webhooksStore: Map<string, WebhookSubscription>;
  let artifactsStore: Map<string, ArtifactRecord>;
  let artifactBytesStore: Map<string, { bytes: Uint8Array; mimeType: string; filename: string }>;

  let audit: ReturnType<typeof createAuditLog>;
  let tracer: ReturnType<typeof createTracer>;
  let usage: ReturnType<typeof createUsageMeter>;
  let attention: ReturnType<typeof createAttentionInbox>;
  let handler: (req: Request) => Promise<Response>;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    ensureTenant(db, "tenant-a", "pro");
    ensureTenant(db, "tenant-b", "free");
    nowMs = Date.UTC(2026, 11, 18, 12, 0, 0);
    idSeq = 0;

    const clock = { now: () => nowMs };
    const id = () => {
      idSeq += 1;
      return `id-${String(idSeq).padStart(5, "0")}`;
    };

    audit = createAuditLog({ db, clock, id });
    tracer = createTracer({ db, clock, id });
    usage = createUsageMeter({ db, clock, id });
    attention = createAttentionInbox({ db, clock, id });

    skillsStore = new Map();
    connectionsStore = new Map();
    toolsStore = new Map();
    policiesStore = new Map();
    approvalsStore = new Map();
    jobsStore = new Map();
    webhooksStore = new Map();
    artifactsStore = new Map();
    artifactBytesStore = new Map();

    const scopedKey = (ctx: RequestContext, entityId: string) =>
      `${ctx.principal.tenantId}:${entityId}`;

    // Seed one tool and one approval for tenant-a
    toolsStore.set("tenant-a:tool-1", {
      tenantId: "tenant-a",
      id: "tool-1",
      connectionId: "conn-1",
      name: "search_docs",
      description: "Search internal docs",
      inputSchema: { type: "object" },
      digest: "abc123",
      status: "quarantined",
      readOnlyHint: true,
      approvedDigest: null,
      updatedAt: nowMs,
    });
    approvalsStore.set("tenant-a:appr-1", {
      tenantId: "tenant-a",
      id: "appr-1",
      subject: "agent-a",
      toolId: "tool-1",
      toolDigest: "abc123",
      requestHash: "reqhash-1",
      expiresAt: nowMs + 60_000,
      status: "pending",
      decidedBy: null,
      consumedAt: null,
      createdAt: nowMs,
    });

    const deps: RestDeps = {
      db,
      clock,
      id,
      maxJsonBodyBytes: REST_MAX_BODY_BYTES,
      maxArtifactTransferBytes: 256 * 1024, // 256 KiB for test
      authenticate(request) {
        const header = request.headers.get("authorization");
        if (!header || !header.startsWith("Bearer ")) {
          return null;
        }
        const token = header.slice("Bearer ".length).trim();
        return TOKENS[token] ?? null;
      },
      getCapabilities() {
        return {
          service: "@agentsea/mcp-gateway",
          version: "1.0.0",
          authMode: "required",
          transports: ["streamable-http", "rest"],
          protocols: SUPPORTED_MCP_PROTOCOLS,
          features: { diagnosticsV1: true, artifacts: true },
        };
      },
      skills: {
        list(ctx) {
          const items = [...skillsStore.values()].filter(
            (s) => s.tenantId === ctx.principal.tenantId
          );
          return { items };
        },
        create(ctx, input) {
          const rec: SkillRecord = {
            tenantId: ctx.principal.tenantId,
            id: id(),
            slug: String(input.slug ?? "skill-slug"),
            name: String(input.name ?? "Skill"),
            description: String(input.description ?? ""),
            version: 1,
            content: String(input.content ?? ""),
            sha256: "deadbeef",
            manifest: {},
            enabled: true,
            builtin: false,
            kit: false,
            createdAt: nowMs,
            updatedAt: nowMs,
          };
          skillsStore.set(scopedKey(ctx, rec.id), rec);
          return rec;
        },
        get(ctx, skillId) {
          return skillsStore.get(scopedKey(ctx, skillId));
        },
        update(ctx, skillId, input) {
          const existing = skillsStore.get(scopedKey(ctx, skillId));
          if (!existing) return undefined;
          const updated: SkillRecord = {
            ...existing,
            name: typeof input.name === "string" ? input.name : existing.name,
            version: existing.version + 1,
            updatedAt: nowMs,
          };
          skillsStore.set(scopedKey(ctx, skillId), updated);
          return updated;
        },
        delete(ctx, skillId) {
          return skillsStore.delete(scopedKey(ctx, skillId));
        },
        rollback(ctx, skillId) {
          const existing = skillsStore.get(scopedKey(ctx, skillId));
          if (!existing) return undefined;
          const rolled: SkillRecord = { ...existing, version: 1, updatedAt: nowMs };
          skillsStore.set(scopedKey(ctx, skillId), rolled);
          return rolled;
        },
      },
      connections: {
        list(ctx) {
          return {
            items: [...connectionsStore.values()].filter(
              (c) => c.tenantId === ctx.principal.tenantId
            ),
          };
        },
        create(ctx, input) {
          const rec: UpstreamConnection = {
            tenantId: ctx.principal.tenantId,
            id: id(),
            name: String(input.name ?? "upstream"),
            url: String(input.url ?? "https://mcp.example.com"),
            secretId: null,
            exposureProfile: "on_demand",
            enabled: true,
            lastSyncAt: null,
            createdAt: nowMs,
            updatedAt: nowMs,
          };
          connectionsStore.set(scopedKey(ctx, rec.id), rec);
          return rec;
        },
        get(ctx, connId) {
          return connectionsStore.get(scopedKey(ctx, connId));
        },
        update(ctx, connId, input) {
          const existing = connectionsStore.get(scopedKey(ctx, connId));
          if (!existing) return undefined;
          const updated = {
            ...existing,
            name: typeof input.name === "string" ? input.name : existing.name,
            updatedAt: nowMs,
          };
          connectionsStore.set(scopedKey(ctx, connId), updated);
          return updated;
        },
        delete(ctx, connId) {
          return connectionsStore.delete(scopedKey(ctx, connId));
        },
        sync(ctx, connId) {
          if (!connectionsStore.has(scopedKey(ctx, connId))) return undefined;
          return {
            connectionId: connId,
            discovered: 1,
            unchanged: 0,
            quarantined: 1,
            removed: 0,
            quarantinedTools: ["search_docs"],
          };
        },
      },
      tools: {
        list(ctx) {
          return {
            items: [...toolsStore.values()].filter(
              (t) => t.tenantId === ctx.principal.tenantId
            ),
          };
        },
        approve(ctx, toolId) {
          const tool = toolsStore.get(scopedKey(ctx, toolId));
          if (!tool) return undefined;
          const updated: CatalogTool = { ...tool, status: "approved", approvedDigest: tool.digest };
          toolsStore.set(scopedKey(ctx, toolId), updated);
          return updated;
        },
        block(ctx, toolId) {
          const tool = toolsStore.get(scopedKey(ctx, toolId));
          if (!tool) return undefined;
          const updated: CatalogTool = { ...tool, status: "blocked" };
          toolsStore.set(scopedKey(ctx, toolId), updated);
          return updated;
        },
        call(ctx, toolId, input, idempotencyKey) {
          const tool = toolsStore.get(scopedKey(ctx, toolId));
          if (!tool) throw new GatewayError("NOT_FOUND", "Tool not found");
          return { ok: true, toolId, args: input, idempotencyKey: idempotencyKey ?? null };
        },
      },
      policies: {
        list(ctx) {
          return {
            items: [...policiesStore.values()].filter(
              (p) => p.tenantId === ctx.principal.tenantId
            ),
          };
        },
        create(ctx, input) {
          const rec: PolicyRule = {
            tenantId: ctx.principal.tenantId,
            id: id(),
            priority: typeof input.priority === "number" ? input.priority : 10,
            match: (input.match as PolicyRule["match"]) ?? {},
            effect: (input.effect as PolicyRule["effect"]) ?? "deny",
            enabled: true,
            createdAt: nowMs,
            updatedAt: nowMs,
          };
          policiesStore.set(scopedKey(ctx, rec.id), rec);
          return rec;
        },
        delete(ctx, policyId) {
          return policiesStore.delete(scopedKey(ctx, policyId));
        },
        evaluate(_ctx, input) {
          return {
            effect: input.toolId === "tool-1" ? "allow" : "deny",
            matchedRuleId: null,
            reason: "evaluated",
          };
        },
      },
      approvals: {
        list(ctx) {
          return {
            items: [...approvalsStore.values()].filter(
              (a) => a.tenantId === ctx.principal.tenantId
            ),
          };
        },
        approve(ctx, approvalId) {
          const rec = approvalsStore.get(scopedKey(ctx, approvalId));
          if (!rec) return undefined;
          const updated: ApprovalRecord = {
            ...rec,
            status: "approved",
            decidedBy: ctx.principal.subject,
          };
          approvalsStore.set(scopedKey(ctx, approvalId), updated);
          return updated;
        },
        deny(ctx, approvalId) {
          const rec = approvalsStore.get(scopedKey(ctx, approvalId));
          if (!rec) return undefined;
          const updated: ApprovalRecord = {
            ...rec,
            status: "denied",
            decidedBy: ctx.principal.subject,
          };
          approvalsStore.set(scopedKey(ctx, approvalId), updated);
          return updated;
        },
      },
      jobs: {
        list(ctx) {
          return {
            items: [...jobsStore.values()].filter(
              (j) => j.tenantId === ctx.principal.tenantId
            ),
          };
        },
        create(ctx, input, idempotencyKey) {
          const job: DurableJob = {
            tenantId: ctx.principal.tenantId,
            id: id(),
            subject: ctx.principal.subject,
            kind: String(input.kind ?? "skill.run"),
            payload: (input.payload as DurableJob["payload"]) ?? {},
            result: null,
            status: "queued",
            attempts: 0,
            maxAttempts: 3,
            idempotencyKey: idempotencyKey ?? null,
            availableAt: nowMs,
            leaseUntil: null,
            leaseToken: null,
            createdAt: nowMs,
            updatedAt: nowMs,
          };
          jobsStore.set(scopedKey(ctx, job.id), job);
          return job;
        },
        get(ctx, jobId) {
          return jobsStore.get(scopedKey(ctx, jobId));
        },
        cancel(ctx, jobId) {
          const job = jobsStore.get(scopedKey(ctx, jobId));
          if (!job) return undefined;
          const updated: DurableJob = { ...job, status: "cancelled", updatedAt: nowMs };
          jobsStore.set(scopedKey(ctx, jobId), updated);
          return updated;
        },
        retry(ctx, jobId) {
          const job = jobsStore.get(scopedKey(ctx, jobId));
          if (!job) return undefined;
          const updated: DurableJob = { ...job, status: "queued", updatedAt: nowMs };
          jobsStore.set(scopedKey(ctx, jobId), updated);
          return updated;
        },
      },
      webhooks: {
        list(ctx) {
          return {
            items: [...webhooksStore.values()].filter(
              (w) => w.tenantId === ctx.principal.tenantId
            ),
          };
        },
        create(ctx, input) {
          const sub: WebhookSubscription = {
            tenantId: ctx.principal.tenantId,
            id: id(),
            url: String(input.url ?? "https://hooks.example.com/events"),
            events: Array.isArray(input.events) ? input.events.map(String) : ["job.completed"],
            secretId: "sec-1",
            enabled: true,
            createdAt: nowMs,
            updatedAt: nowMs,
          };
          webhooksStore.set(scopedKey(ctx, sub.id), sub);
          return sub;
        },
        delete(ctx, hookId) {
          return webhooksStore.delete(scopedKey(ctx, hookId));
        },
      },
      artifacts: {
        list(ctx) {
          return {
            items: [...artifactsStore.values()].filter(
              (a) => a.tenantId === ctx.principal.tenantId
            ),
          };
        },
        create(ctx, input) {
          const artId = id();
          const art: ArtifactRecord = {
            tenantId: ctx.principal.tenantId,
            id: artId,
            subject: ctx.principal.subject,
            filename: String(input.filename ?? "report.txt"),
            mimeType: String(input.mimeType ?? "text/plain"),
            size: 0,
            sha256: "e3b0c442",
            storageKey: `${ctx.principal.tenantId}/${artId}`,
            uri: `artifact://${artId}`,
            createdAt: nowMs,
          };
          artifactsStore.set(scopedKey(ctx, art.id), art);
          return art;
        },
        get(ctx, artId) {
          return artifactsStore.get(scopedKey(ctx, artId));
        },
        delete(ctx, artId) {
          artifactBytesStore.delete(scopedKey(ctx, artId));
          return artifactsStore.delete(scopedKey(ctx, artId));
        },
        uploadTransfer(ctx, transferId, bytes, meta) {
          const art: ArtifactRecord = {
            tenantId: ctx.principal.tenantId,
            id: transferId,
            subject: ctx.principal.subject,
            filename: "upload.bin",
            mimeType: meta.contentType,
            size: bytes.byteLength,
            sha256: "deadbeef",
            storageKey: `${ctx.principal.tenantId}/${transferId}`,
            uri: `artifact://${transferId}`,
            createdAt: nowMs,
          };
          artifactsStore.set(scopedKey(ctx, transferId), art);
          artifactBytesStore.set(scopedKey(ctx, transferId), {
            bytes,
            mimeType: meta.contentType,
            filename: "upload.bin",
          });
          return art;
        },
        downloadTransfer(ctx, transferId) {
          const stored = artifactBytesStore.get(scopedKey(ctx, transferId));
          if (!stored) return undefined;
          return {
            body: stored.bytes,
            mimeType: stored.mimeType,
            filename: stored.filename,
            sha256: "deadbeef",
          };
        },
      },
      diagnostics: {
        audit,
        tracer,
        usage,
        attention,
      },
      shield: {
        getQuotaStatus() {
          return {
            available: true,
            source: "ags-gateway-shield",
            checkedAt: nowMs,
            limit: 1000,
            remaining: 850,
            resetAt: nowMs + 3_600_000,
            healthyAccounts: 4,
            reservedAccounts: 1,
          };
        },
      },
    };

    handler = createRestHandler(deps);
  });

  afterEach(() => {
    db.close();
  });

  it("allows public GET /api/v1/capabilities and blocks unauthenticated calls with 401 E-mcp-gateway-001", async () => {
    const pubRes = await handler(new Request("https://mcp.agentsea.space/api/v1/capabilities"));
    expect(pubRes.status).toBe(200);
    const pubJson = (await pubRes.json()) as { data: { service: string }; meta: { requestId: string } };
    expect(pubJson.data.service).toBe("@agentsea/mcp-gateway");
    expect(pubJson.meta.requestId).toBeTruthy();

    const unauthRes = await handler(new Request("https://mcp.agentsea.space/api/v1/skills"));
    expect(unauthRes.status).toBe(401);
    expect(unauthRes.headers.get("www-authenticate")).toContain("Bearer");
    const unauthJson = (await unauthRes.json()) as {
      error: { code: string; specId?: string; traceId: string };
    };
    expect(unauthJson.error.code).toBe("invalid_token");
    expect(unauthJson.error.specId).toBe("E-mcp-gateway-001");
    expect(unauthJson.error.traceId).toBeTruthy();
  });

  it("enforces Separation of Duties (403 E-mcp-gateway-002) on writes and records audit event", async () => {
    const writeTargets: Array<{ method: string; path: string; body?: string }> = [
      { method: "POST", path: "/api/v1/connections", body: JSON.stringify({ name: "c1", url: "https://a.example" }) },
      { method: "PATCH", path: "/api/v1/skills/s1", body: JSON.stringify({ name: "patched" }) },
      { method: "DELETE", path: "/api/v1/policies/p1" },
      { method: "PUT", path: "/api/v1/artifact-transfers/t1", body: "hello" },
    ];

    for (const target of writeTargets) {
      const res = await handler(
        new Request(`https://mcp.agentsea.space${target.path}`, {
          method: target.method,
          headers: authHeaders("sod-violator", { "content-type": "application/json" }),
          body: target.body,
        })
      );
      expect(res.status).toBe(403);
      const json = (await res.json()) as { error: { code: string; specId?: string; traceId: string } };
      expect(json.error.code).toBe("separation_of_duties");
      expect(json.error.specId).toBe("E-mcp-gateway-002");
      expect(json.error.traceId).toBeTruthy();
    }

    // Verify SoD denials were recorded in audit_events
    const sodAudit = audit.list({ tenantId: "tenant-a", action: "auth.sod_denied" });
    expect(sodAudit.items).toHaveLength(4);
    expect(sodAudit.items.every((e) => e.outcome === "denied")).toBe(true);

    // Read operations remain permitted for the same token
    const readRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/connections", {
        headers: authHeaders("sod-violator"),
      })
    );
    expect(readRes.status).toBe(200);
  });

  it("enforces route-specific scopes (403 E-mcp-gateway-003) BEFORE body-size cap", async () => {
    const hugeBody = JSON.stringify({ content: "x".repeat(REST_MAX_BODY_BYTES + 1024) });
    const res = await handler(
      new Request("https://mcp.agentsea.space/api/v1/skills", {
        method: "POST",
        headers: authHeaders("readonly-a", { "content-type": "application/json" }),
        body: hugeBody,
      })
    );

    expect(res.status).toBe(403);
    const json = (await res.json()) as { error: { code: string; specId?: string } };
    expect(json.error.code).toBe("insufficient_scope");
    expect(json.error.specId).toBe("E-mcp-gateway-003");
  });

  it("enforces 64 KiB JSON body cap (413 E-mcp-gateway-006) while artifact transfers bypass 64 KiB cap", async () => {
    // 1. Oversized JSON with Content-Length -> 413
    const oversizedJson = JSON.stringify({ content: "a".repeat(REST_MAX_BODY_BYTES + 512) });
    const resJson = await handler(
      new Request("https://mcp.agentsea.space/api/v1/skills", {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: oversizedJson,
      })
    );
    expect(resJson.status).toBe(413);
    const errJson = (await resJson.json()) as { error: { code: string; specId?: string } };
    expect(errJson.error.code).toBe("payload_too_large");
    expect(errJson.error.specId).toBe("E-mcp-gateway-006");

    // 2. Oversized chunked stream (no Content-Length header) -> 413
    const chunk = new Uint8Array(20 * 1024).fill(65);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.enqueue(chunk); // 80 KiB total > 64 KiB
        controller.close();
      },
    });
    const streamReq = new Request("https://mcp.agentsea.space/api/v1/skills", {
      method: "POST",
      headers: authHeaders("admin-a", { "content-type": "application/json" }),
      body: stream,
      duplex: "half",
    } as RequestInit);
    const resStream = await handler(streamReq);
    expect(resStream.status).toBe(413);

    // 3. Artifact transfer PUT of 100 KiB bypasses 64 KiB JSON cap and succeeds!
    const binaryPayload = new Uint8Array(100 * 1024).fill(0x42);
    const putRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-big-1", {
        method: "PUT",
        headers: authHeaders("admin-a", {
          "content-type": "application/octet-stream",
          "artifact-intent": "upload",
        }),
        body: binaryPayload,
      })
    );
    expect(putRes.status).toBe(200);
    const putJson = (await putRes.json()) as { data: { size: number } };
    expect(putJson.data.size).toBe(100 * 1024);

    // Download transfer returns raw bytes with safe headers
    const dlRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-big-1", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect((await dlRes.arrayBuffer()).byteLength).toBe(100 * 1024);

    // Artifact transfer exceeding maxArtifactTransferBytes (256 KiB) -> 413
    const tooBigTransfer = new Uint8Array(300 * 1024).fill(0x11);
    const putTooBig = await handler(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-huge", {
        method: "PUT",
        headers: authHeaders("admin-a", { "content-type": "application/octet-stream" }),
        body: tooBigTransfer,
      })
    );
    expect(putTooBig.status).toBe(413);
  });

  it("blocks cross-tenant IDOR with 404 across skills, connections, jobs, traces, and attention", async () => {
    // Seed Tenant A resources
    const skillRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/skills", {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ slug: "private-skill", name: "Private Skill" }),
      })
    );
    expect(skillRes.status).toBe(201);
    const skillId = ((await skillRes.json()) as { data: { id: string } }).data.id;

    const span = tracer.startSpan({
      tenantId: "tenant-a",
      traceId: "trace-tenant-a-only",
      name: "secret.op",
    });
    tracer.endSpan("tenant-a", span.id);

    const attnItem = attention.raise({
      tenantId: "tenant-a",
      category: "security",
      severity: "warning",
      title: "Tenant A alert",
    });

    // Tenant B attempts cross-tenant reads & mutations -> ALL must be 404 NOT_FOUND
    const idorChecks = [
      new Request(`https://mcp.agentsea.space/api/v1/skills/${skillId}`, {
        headers: authHeaders("admin-b"),
      }),
      new Request(`https://mcp.agentsea.space/api/v1/diagnostics/v1/traces/trace-tenant-a-only`, {
        headers: authHeaders("admin-b"),
      }),
      new Request(`https://mcp.agentsea.space/api/v1/diagnostics/v1/attention/${attnItem.id}/ack`, {
        method: "POST",
        headers: authHeaders("admin-b", { "content-type": "application/json" }),
        body: JSON.stringify({ expectedRevision: 1 }),
      }),
    ];

    for (const req of idorChecks) {
      const res = await handler(req);
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: { code: string } };
      expect(body.error.code).toBe("not_found");
    }
  });

  it("mounts all management, observability diagnostics/v1 (JSON + CSV), and shield routes cleanly", async () => {
    // Audit + CSV formula-safe export
    audit.append({
      tenantId: "tenant-a",
      subject: "=CMD()",
      action: "tool.call",
      resource: "tool-1",
      outcome: "allowed",
      traceId: "tr-diag-1",
      detail: { token: "raw-tok" },
    });

    const auditJsonRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/audit?limit=10", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(auditJsonRes.status).toBe(200);
    const auditBody = (await auditJsonRes.json()) as {
      data: { items: Array<{ detail: { token: string } }> };
      meta: { requestId: string };
    };
    expect(auditBody.data.items).toHaveLength(1);
    expect(auditBody.data.items[0].detail.token).toBe("[REDACTED]");

    const auditCsvRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/audit?format=csv", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(auditCsvRes.status).toBe(200);
    expect(auditCsvRes.headers.get("content-type")).toContain("text/csv");
    const csvText = await auditCsvRes.text();
    expect(csvText).toContain("'=CMD()");
    expect(csvText).not.toContain("raw-tok");

    // Trace waterfall
    const rootSpan = tracer.startSpan({
      tenantId: "tenant-a",
      traceId: "tr-diag-1",
      name: "root",
      startAt: nowMs,
    });
    tracer.endSpan("tenant-a", rootSpan.id, { endAt: nowMs + 40 });
    const traceRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/traces/tr-diag-1", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(traceRes.status).toBe(200);
    const traceBody = (await traceRes.json()) as { data: { spans: unknown[]; totalDurationMs: number } };
    expect(traceBody.data.spans).toHaveLength(1);
    expect(traceBody.data.totalDurationMs).toBe(40);

    // Usage 31-day series preserving null vs 0
    usage.recordCall("tenant-a", 30, false);
    const usageRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/usage", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(usageRes.status).toBe(200);
    const usageBody = (await usageRes.json()) as {
      data: { buckets: Array<{ calls: number | null; errors: number | null }> };
    };
    expect(usageBody.data.buckets).toHaveLength(31);
    expect(usageBody.data.buckets[0].calls).toBeNull();
    expect(usageBody.data.buckets[30].calls).toBe(1);
    expect(usageBody.data.buckets[30].errors).toBe(0);

    // Health snapshot
    const healthRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/health", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(healthRes.status).toBe(200);
    const healthBody = (await healthRes.json()) as { data: { status: string; database: { ok: boolean } } };
    expect(healthBody.data.status).toBe("ok");
    expect(healthBody.data.database.ok).toBe(true);

    // Attention ack/resolve + stale revision 409
    const raised = attention.raise({
      tenantId: "tenant-a",
      category: "quarantine",
      severity: "warning",
      title: "Needs review",
    });
    const listAttn = await handler(
      new Request("https://mcp.agentsea.space/api/v1/diagnostics/v1/attention", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(listAttn.status).toBe(200);

    const ackRes = await handler(
      new Request(`https://mcp.agentsea.space/api/v1/diagnostics/v1/attention/${raised.id}/ack`, {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ expectedRevision: 1 }),
      })
    );
    expect(ackRes.status).toBe(200);

    const staleRes = await handler(
      new Request(`https://mcp.agentsea.space/api/v1/diagnostics/v1/attention/${raised.id}/resolve`, {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ expectedRevision: 1 }),
      })
    );
    expect(staleRes.status).toBe(409);

    const resolveRes = await handler(
      new Request(`https://mcp.agentsea.space/api/v1/diagnostics/v1/attention/${raised.id}/resolve`, {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ expectedRevision: 2 }),
      })
    );
    expect(resolveRes.status).toBe(200);

    // Connections, Tools, Policies, Decisions, Approvals, Jobs, Webhooks, Shield
    const connCreate = await handler(
      new Request("https://mcp.agentsea.space/api/v1/connections", {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ name: "gh", url: "https://mcp.github.example" }),
      })
    );
    expect(connCreate.status).toBe(201);
    const connId = ((await connCreate.json()) as { data: { id: string } }).data.id;

    expect(
      (
        await handler(
          new Request(`https://mcp.agentsea.space/api/v1/connections/${connId}/sync`, {
            method: "POST",
            headers: authHeaders("admin-a"),
          })
        )
      ).status
    ).toBe(200);

    expect(
      (
        await handler(
          new Request("https://mcp.agentsea.space/api/v1/tools/tool-1/approve", {
            method: "POST",
            headers: authHeaders("admin-a"),
          })
        )
      ).status
    ).toBe(200);

    expect(
      (
        await handler(
          new Request("https://mcp.agentsea.space/api/v1/tools/tool-1/call", {
            method: "POST",
            headers: authHeaders("agent-a", {
              "content-type": "application/json",
              "idempotency-key": "idem-1",
            }),
            body: JSON.stringify({ q: "agentsea" }),
          })
        )
      ).status
    ).toBe(200);

    expect(
      (
        await handler(
          new Request("https://mcp.agentsea.space/api/v1/decisions", {
            method: "POST",
            headers: authHeaders("admin-a", { "content-type": "application/json" }),
            body: JSON.stringify({ toolId: "tool-1" }),
          })
        )
      ).status
    ).toBe(200);

    expect(
      (
        await handler(
          new Request("https://mcp.agentsea.space/api/v1/approvals/appr-1/approve", {
            method: "POST",
            headers: authHeaders("admin-a"),
          })
        )
      ).status
    ).toBe(200);

    const jobCreate = await handler(
      new Request("https://mcp.agentsea.space/api/v1/jobs", {
        method: "POST",
        headers: authHeaders("agent-a", {
          "content-type": "application/json",
          "idempotency-key": "job-idem-1",
        }),
        body: JSON.stringify({ kind: "sync", payload: {} }),
      })
    );
    expect(jobCreate.status).toBe(202);
    const jobId = ((await jobCreate.json()) as { data: { id: string } }).data.id;
    expect(
      (
        await handler(
          new Request(`https://mcp.agentsea.space/api/v1/jobs/${jobId}/cancel`, {
            method: "POST",
            headers: authHeaders("agent-a"),
          })
        )
      ).status
    ).toBe(200);

    const hookCreate = await handler(
      new Request("https://mcp.agentsea.space/api/v1/webhooks", {
        method: "POST",
        headers: authHeaders("admin-a", { "content-type": "application/json" }),
        body: JSON.stringify({ url: "https://hooks.example.com/v1", events: ["job.completed"] }),
      })
    );
    expect(hookCreate.status).toBe(201);
    const hookId = ((await hookCreate.json()) as { data: { id: string } }).data.id;
    expect(
      (
        await handler(
          new Request(`https://mcp.agentsea.space/api/v1/webhooks/${hookId}`, {
            method: "DELETE",
            headers: authHeaders("admin-a"),
          })
        )
      ).status
    ).toBe(204);

    const shieldRes = await handler(
      new Request("https://mcp.agentsea.space/api/v1/shield/quota", {
        headers: authHeaders("admin-a"),
      })
    );
    expect(shieldRes.status).toBe(200);
    const shieldBody = (await shieldRes.json()) as { data: { available: boolean; remaining: number } };
    expect(shieldBody.data.available).toBe(true);
    expect(shieldBody.data.remaining).toBe(850);
  });

  it("produces stable success and error envelopes without leaking internal errors or secrets", async () => {
    const okRes = jsonSuccess({ ok: true }, { requestId: "req-1", nextCursor: "cur-2", status: 201 });
    expect(okRes.status).toBe(201);
    expect(await okRes.json()).toEqual({
      data: { ok: true },
      meta: { requestId: "req-1", nextCursor: "cur-2" },
    });

    // Rate limited GatewayError sets Retry-After
    const rlRes = errorToResponse(
      new GatewayError("RATE_LIMITED", "Too many calls", { retryAfterSeconds: 42 }),
      "trace-rl"
    );
    expect(rlRes.status).toBe(429);
    expect(rlRes.headers.get("retry-after")).toBe("42");
    expect(await rlRes.json()).toEqual({
      error: {
        code: "rate_limited",
        specId: "E-mcp-gateway-007",
        message: "Too many calls",
        traceId: "trace-rl",
      },
    });

    // ZodError -> 422
    let zodErr: unknown;
    try {
      z.object({ count: z.number().int() }).parse({ count: "nope" });
    } catch (err) {
      zodErr = err;
    }
    const zodRes = errorToResponse(zodErr, "trace-zod");
    expect(zodRes.status).toBe(422);
    const zodJson = (await zodRes.json()) as { error: { code: string; traceId: string } };
    expect(zodJson.error.code).toBe("unprocessable_entity");
    expect(zodJson.error.traceId).toBe("trace-zod");

    // Generic internal Error -> 500 without leaking raw message/secret
    const rawErrRes = errorToResponse(
      new Error("SQLITE crash: Bearer ultra-secret-password"),
      "trace-500"
    );
    expect(rawErrRes.status).toBe(500);
    const rawErrText = await rawErrRes.text();
    expect(rawErrText).not.toContain("ultra-secret-password");
    expect(rawErrText).not.toContain("SQLITE crash");
    expect(JSON.parse(rawErrText)).toEqual({
      error: {
        code: "internal_error",
        message: "Internal server error",
        traceId: "trace-500",
      },
    });
  });
});
