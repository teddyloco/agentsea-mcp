/**
 * Strict same-origin REST API client for AgentSea MCP Console (/api/v1/*).
 * Security invariants (BR-mcp-gateway-008):
 * - Always sends credentials: "same-origin" (relies on HttpOnly; SameSite=Strict cookie).
 * - Stores X-CSRF-Token strictly in memory; NEVER reads/writes Web Storage for tokens.
 * - Never logs or persists raw credentials.
 */

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    specId?: string;
    message?: string;
    traceId?: string;
    details?: Record<string, unknown>;
  };
}

export interface HealthResponse {
  status: "ok" | "degraded" | "error";
  timestamp?: number;
  authMode?: string;
}

export interface CapabilitiesData {
  version: string;
  auth: {
    mode: "personal" | "disabled" | "required" | "optional";
  };
  plan: {
    tier: "free" | "pro" | "team";
  };
  transports?: readonly string[];
  features?: {
    console?: boolean;
    kitSkills?: boolean;
    shield?: boolean;
  };
  csrfToken?: string;
}

export interface OverviewData {
  totals: {
    connections: number;
    skills: number;
    quarantinedTools: number;
    pendingApprovals: number;
    auditEvents: number;
  };
  incidents?: number;
}

export interface ShieldQuotaData {
  available: boolean;
  source: "ags-gateway-shield";
  checkedAt?: number;
  limit: number | null;
  remaining: number | null;
  resetAt: number | null;
  healthyAccounts?: number | null;
  reservedAccounts?: number | null;
  reason?: string;
}

export interface SkillItem {
  id: string;
  slug: string;
  name: string;
  description: string;
  version: number;
  sha256: string;
  enabled: boolean;
  builtin: boolean;
  kit: boolean;
  updatedAt: number;
}

export interface ConnectionItem {
  id: string;
  name: string;
  url: string;
  exposureProfile: "on_demand" | "hybrid" | "direct";
  enabled: boolean;
  lastSyncAt: number | null;
}

export interface CatalogToolItem {
  id: string;
  connectionId: string;
  name: string;
  description: string;
  digest: string;
  approvedDigest: string | null;
  status: "quarantined" | "approved" | "blocked";
  readOnlyHint?: boolean;
  updatedAt: number;
}

export interface ApprovalItem {
  id: string;
  subject: string;
  toolId: string;
  toolName?: string;
  toolDigest: string;
  requestHash: string;
  expiresAt: number;
  status: "pending" | "approved" | "denied" | "consumed";
  decidedBy: string | null;
  createdAt: number;
}

export interface AuditItem {
  id: string;
  subject: string;
  action: string;
  resource: string;
  outcome: string;
  traceId: string;
  at: number;
}

export interface CreateConnectionInput {
  name: string;
  url: string;
  credential?: string;
  exposureProfile?: "on_demand" | "hybrid" | "direct";
}

export interface ApproveToolInput {
  toolName: string;
  fingerprint: string;
}

export interface DecideApprovalInput {
  decision: "approve" | "deny";
  reason?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly specId?: string;
  readonly traceId?: string;
  readonly details?: Record<string, unknown>;
  readonly retryAfterSeconds?: number;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    specId?: string;
    traceId?: string;
    details?: Record<string, unknown>;
    retryAfterSeconds?: number;
  }) {
    super(params.message);
    this.name = "ApiError";
    this.status = params.status;
    this.code = params.code;
    this.specId = params.specId;
    this.traceId = params.traceId;
    this.details = params.details;
    this.retryAfterSeconds = params.retryAfterSeconds;
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: FetchLike;
  initialCsrfToken?: string | null;
}

export interface ApiClient {
  getCsrfToken(): string | null;
  setCsrfToken(token: string | null): void;
  getHealth(signal?: AbortSignal): Promise<HealthResponse>;
  getCapabilities(signal?: AbortSignal): Promise<CapabilitiesData>;
  getOverview(signal?: AbortSignal): Promise<OverviewData>;
  getShieldQuota(signal?: AbortSignal): Promise<ShieldQuotaData>;
  listSkills(signal?: AbortSignal): Promise<readonly SkillItem[]>;
  listConnections(signal?: AbortSignal): Promise<readonly ConnectionItem[]>;
  createConnection(input: CreateConnectionInput, signal?: AbortSignal): Promise<ConnectionItem>;
  syncConnection(connectionId: string, signal?: AbortSignal): Promise<Record<string, unknown>>;
  listTools(signal?: AbortSignal): Promise<readonly CatalogToolItem[]>;
  approveTool(connectionId: string, input: ApproveToolInput, signal?: AbortSignal): Promise<CatalogToolItem>;
  listApprovals(signal?: AbortSignal): Promise<readonly ApprovalItem[]>;
  decideApproval(approvalId: string, input: DecideApprovalInput, signal?: AbortSignal): Promise<ApprovalItem>;
  listAudit(signal?: AbortSignal): Promise<readonly AuditItem[]>;
  getAuditCsvUrl(): string;
  createConsoleSession(token: string, signal?: AbortSignal): Promise<{ csrfToken?: string }>;
  logoutConsoleSession(signal?: AbortSignal): Promise<void>;
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function normalizeBaseUrl(baseUrl?: string): string {
  if (!baseUrl) {
    return "";
  }
  return baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
}

function extractItems<T>(payload: unknown): readonly T[] {
  if (Array.isArray(payload)) {
    return payload as readonly T[];
  }
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    if (Array.isArray(record.items)) {
      return record.items as readonly T[];
    }
    if (record.data && typeof record.data === "object") {
      return extractItems<T>(record.data);
    }
  }
  return [];
}

function unwrapData<T>(payload: unknown): T {
  if (payload && typeof payload === "object" && "data" in payload) {
    return (payload as { data: T }).data;
  }
  return payload as T;
}

export function createApiClient(options: ApiClientOptions = {}): ApiClient {
  const baseUrl = normalizeBaseUrl(options.baseUrl);
  const fetchFn: FetchLike =
    options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  // Strictly in-memory CSRF token (never written to browser persistent storage).
  let csrfToken: string | null = options.initialCsrfToken ?? null;

  function captureCsrfHeader(response: Response): void {
    const headerToken = response.headers.get("x-csrf-token");
    if (headerToken && headerToken.trim().length > 0) {
      csrfToken = headerToken.trim();
    }
  }

  async function requestJson<T>(
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };

    const isWrite = MUTATING_METHODS.has(method.toUpperCase());
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (isWrite && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }

    const response = await fetchFn(`${baseUrl}${path}`, {
      method,
      credentials: "same-origin",
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });

    captureCsrfHeader(response);

    if (response.status === 204) {
      return undefined as T;
    }

    const text = await response.text();
    let parsed: unknown = undefined;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch (parseErr) {
        if (!response.ok) {
          throw new ApiError({
            status: response.status,
            code: "http_error",
            message: text.slice(0, 200) || `HTTP ${response.status}`,
          });
        }
        throw new ApiError({
          status: response.status,
          code: "invalid_json",
          message: parseErr instanceof Error ? parseErr.message : "Invalid JSON response",
        });
      }
    }

    if (!response.ok) {
      const errEnv = (parsed ?? {}) as ApiErrorEnvelope;
      const retryRaw = response.headers.get("retry-after");
      const retryAfterSeconds = retryRaw ? Number.parseInt(retryRaw, 10) : undefined;
      throw new ApiError({
        status: response.status,
        code: errEnv.error?.code ?? "http_error",
        specId: errEnv.error?.specId,
        traceId: errEnv.error?.traceId,
        message: errEnv.error?.message ?? `Request failed with HTTP ${response.status}`,
        details: errEnv.error?.details,
        retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
      });
    }

    return parsed as T;
  }

  return {
    getCsrfToken(): string | null {
      return csrfToken;
    },

    setCsrfToken(token: string | null): void {
      csrfToken = token && token.trim().length > 0 ? token.trim() : null;
    },

    async getHealth(signal?: AbortSignal): Promise<HealthResponse> {
      return requestJson<HealthResponse>("GET", "/healthz", undefined, signal);
    },

    async getCapabilities(signal?: AbortSignal): Promise<CapabilitiesData> {
      const payload = await requestJson<unknown>("GET", "/api/v1/capabilities", undefined, signal);
      const data = unwrapData<CapabilitiesData>(payload);
      if (data && typeof data.csrfToken === "string" && data.csrfToken.length > 0) {
        csrfToken = data.csrfToken;
      }
      return data;
    },

    async getOverview(signal?: AbortSignal): Promise<OverviewData> {
      const payload = await requestJson<unknown>(
        "GET",
        "/api/v1/observability/overview",
        undefined,
        signal
      );
      return unwrapData<OverviewData>(payload);
    },

    async getShieldQuota(signal?: AbortSignal): Promise<ShieldQuotaData> {
      const payload = await requestJson<unknown>("GET", "/api/v1/shield/quota", undefined, signal);
      return unwrapData<ShieldQuotaData>(payload);
    },

    async listSkills(signal?: AbortSignal): Promise<readonly SkillItem[]> {
      const payload = await requestJson<unknown>("GET", "/api/v1/skills", undefined, signal);
      return extractItems<SkillItem>(payload);
    },

    async listConnections(signal?: AbortSignal): Promise<readonly ConnectionItem[]> {
      const payload = await requestJson<unknown>("GET", "/api/v1/connections", undefined, signal);
      return extractItems<ConnectionItem>(payload);
    },

    async createConnection(
      input: CreateConnectionInput,
      signal?: AbortSignal
    ): Promise<ConnectionItem> {
      const payload = await requestJson<unknown>("POST", "/api/v1/connections", input, signal);
      return unwrapData<ConnectionItem>(payload);
    },

    async syncConnection(
      connectionId: string,
      signal?: AbortSignal
    ): Promise<Record<string, unknown>> {
      const payload = await requestJson<unknown>(
        "POST",
        `/api/v1/connections/${encodeURIComponent(connectionId)}/sync`,
        {},
        signal
      );
      return unwrapData<Record<string, unknown>>(payload);
    },

    async listTools(signal?: AbortSignal): Promise<readonly CatalogToolItem[]> {
      const payload = await requestJson<unknown>("GET", "/api/v1/tools", undefined, signal);
      return extractItems<CatalogToolItem>(payload);
    },

    async approveTool(
      connectionId: string,
      input: ApproveToolInput,
      signal?: AbortSignal
    ): Promise<CatalogToolItem> {
      const payload = await requestJson<unknown>(
        "POST",
        `/api/v1/connections/${encodeURIComponent(connectionId)}/tools/approve`,
        input,
        signal
      );
      return unwrapData<CatalogToolItem>(payload);
    },

    async listApprovals(signal?: AbortSignal): Promise<readonly ApprovalItem[]> {
      const payload = await requestJson<unknown>("GET", "/api/v1/approvals", undefined, signal);
      return extractItems<ApprovalItem>(payload);
    },

    async decideApproval(
      approvalId: string,
      input: DecideApprovalInput,
      signal?: AbortSignal
    ): Promise<ApprovalItem> {
      const payload = await requestJson<unknown>(
        "POST",
        `/api/v1/approvals/${encodeURIComponent(approvalId)}/decide`,
        input,
        signal
      );
      return unwrapData<ApprovalItem>(payload);
    },

    async listAudit(signal?: AbortSignal): Promise<readonly AuditItem[]> {
      const payload = await requestJson<unknown>("GET", "/api/v1/audit", undefined, signal);
      return extractItems<AuditItem>(payload);
    },

    getAuditCsvUrl(): string {
      return `${baseUrl}/api/v1/audit?format=csv`;
    },

    async createConsoleSession(
      token: string,
      signal?: AbortSignal
    ): Promise<{ csrfToken?: string }> {
      const payload = await requestJson<unknown>(
        "POST",
        "/api/v1/console/session",
        { token },
        signal
      );
      const data = unwrapData<{ csrfToken?: string }>(payload) ?? {};
      if (typeof data.csrfToken === "string" && data.csrfToken.length > 0) {
        csrfToken = data.csrfToken;
      }
      return data;
    },

    async logoutConsoleSession(signal?: AbortSignal): Promise<void> {
      try {
        await requestJson<void>("DELETE", "/api/v1/console/session", undefined, signal);
      } finally {
        csrfToken = null;
      }
    },
  };
}
