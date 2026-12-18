/**
 * Frozen shared contracts for @agentsea/mcp-gateway.
 * Owned exclusively by Coordinator (W-MERGE). Read-only for W01..W10.
 */

import { createHash, randomBytes } from "node:crypto";

export type TenantId = string;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };
export type SqlBinding = string | number | null | Uint8Array;

export type AuthMode = "personal" | "disabled" | "required" | "optional";
export type PlanTier = "free" | "pro" | "team";
export type ExposureProfile = "on_demand" | "hybrid" | "direct";
export type DecisionEffect = "allow" | "deny" | "approval";
export type ToolStatus = "quarantined" | "approved" | "blocked";
export type ApprovalStatus = "pending" | "approved" | "denied" | "consumed";
export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";
export type OutboxStatus = "pending" | "delivered" | "failed" | "dead_letter";
export type AttentionStatus = "open" | "acknowledged" | "resolved";
export type AttentionSeverity = "info" | "warning" | "critical";
export type DiscoveryItemKind = "tool" | "skill" | "resource" | "prompt";

export const SUPPORTED_MCP_PROTOCOLS = ["2026-07-28", "2025-11-25"] as const;
export const MCP_MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB
export const REST_MAX_BODY_BYTES = 64 * 1024; // 64 KiB
export const KIT_SKILLS_DEFAULT_LEASE_SECONDS = 900;
export const DEFAULT_JOB_LEASE_MS = 120_000; // 2 minutes

export const SCOPES = {
  SKILLS_READ: "skills:read",
  SKILLS_WRITE: "skills:write",
  MCP_INVOKE: "mcp:invoke",
  MCP_MANAGE: "mcp:manage",
  ARTIFACTS_READ: "artifacts:read",
  ARTIFACTS_WRITE: "artifacts:write",
  JOBS_READ: "jobs:read",
  JOBS_WRITE: "jobs:write",
  OBSERVABILITY_READ: "observability:read",
} as const;

export type Scope = (typeof SCOPES)[keyof typeof SCOPES];

export interface PlanLimits {
  connections: number;
  callsPerDay: number;
  callsPerMinute: number;
  auditRetentionDays: number;
  concurrentJobs: number;
}

export const DEFAULT_PLAN_LIMITS: Record<PlanTier, PlanLimits> = {
  free: {
    connections: 10,
    callsPerDay: 1_000,
    callsPerMinute: 60,
    auditRetentionDays: 30,
    concurrentJobs: 2,
  },
  pro: {
    connections: 50,
    callsPerDay: 10_000,
    callsPerMinute: 300,
    auditRetentionDays: 90,
    concurrentJobs: 10,
  },
  team: {
    connections: 200,
    callsPerDay: 50_000,
    callsPerMinute: 1_000,
    auditRetentionDays: 180,
    concurrentJobs: 40,
  },
};

export const ERROR_CODES = {
  INVALID_TOKEN: { code: "invalid_token", httpStatus: 401, specId: "E-mcp-gateway-001" },
  SEPARATION_OF_DUTIES: { code: "separation_of_duties", httpStatus: 403, specId: "E-mcp-gateway-002" },
  INSUFFICIENT_SCOPE: { code: "insufficient_scope", httpStatus: 403, specId: "E-mcp-gateway-003" },
  SSRF_BLOCKED: { code: "ssrf_blocked", httpStatus: 400, specId: "E-mcp-gateway-004" },
  FINGERPRINT_MISMATCH: { code: "fingerprint_mismatch", httpStatus: 409, specId: "E-mcp-gateway-005" },
  PAYLOAD_TOO_LARGE: { code: "payload_too_large", httpStatus: 413, specId: "E-mcp-gateway-006" },
  RATE_LIMITED: { code: "rate_limited", httpStatus: 429, specId: "E-mcp-gateway-007" },
  SCHEMA_UNSUPPORTED: { code: "schema_unsupported", httpStatus: 400, specId: "E-mcp-gateway-008" },
  APPROVAL_REQUIRED: { code: "approval_required", httpStatus: 409, specId: "BR-mcp-gateway-006" },
  NOT_FOUND: { code: "not_found", httpStatus: 404 },
  CONFLICT: { code: "conflict", httpStatus: 409 },
  BAD_REQUEST: { code: "bad_request", httpStatus: 400 },
  UNPROCESSABLE: { code: "unprocessable_entity", httpStatus: 422 },
  SERVICE_UNAVAILABLE: { code: "service_unavailable", httpStatus: 503 },
  INTERNAL_ERROR: { code: "internal_error", httpStatus: 500 },
} as const;

export type ErrorCodeKey = keyof typeof ERROR_CODES;

export interface ErrorEnvelope {
  error: {
    code: string;
    specId?: string;
    message: string;
    traceId: string;
    details?: JsonObject;
  };
}

export interface SuccessEnvelope<T> {
  data: T;
  meta?: {
    nextCursor?: string;
    requestId: string;
  };
}

export class GatewayError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly specId?: string;
  readonly details?: JsonObject;
  readonly retryAfterSeconds?: number;

  constructor(
    key: ErrorCodeKey,
    message: string,
    opts?: { details?: JsonObject; retryAfterSeconds?: number }
  ) {
    super(message);
    this.name = "GatewayError";
    const meta = ERROR_CODES[key];
    this.code = meta.code;
    this.httpStatus = meta.httpStatus;
    this.specId = "specId" in meta ? meta.specId : undefined;
    this.details = opts?.details;
    this.retryAfterSeconds = opts?.retryAfterSeconds;
  }

  toEnvelope(traceId: string): ErrorEnvelope {
    return {
      error: {
        code: this.code,
        ...(this.specId ? { specId: this.specId } : {}),
        message: this.message,
        traceId,
        ...(this.details ? { details: this.details } : {}),
      },
    };
  }
}

export interface VaultKeyEntry {
  keyId: string;
  /** 32-byte key encoded as base64 or 64-char hex */
  keyMaterial: string;
}

export interface GatewayConfig {
  authMode: AuthMode;
  host: string;
  port: number;
  publicBaseUrl: string;
  databasePath: string;
  artifactsDir: string;
  personalAccessTokenHash?: string;
  gatewayOwnerSubject: string;
  allowedHosts: readonly string[];
  allowedOrigins: readonly string[];
  allowLoopbackUpstream: boolean;
  oauth?: {
    issuer: string;
    audience: string;
    jwksUrl: string;
  };
  planLimits: Record<PlanTier, PlanLimits>;
  kitSkillsEnabled: boolean;
  kitSkillsLeaseSeconds: number;
  vaultKeys: readonly VaultKeyEntry[];
  activeVaultKeyId: string;
  shield?: {
    url: string;
    token?: string;
    timeoutMs: number;
  };
  consoleSessionSecret?: string;
}

export interface Principal {
  tenantId: TenantId;
  subject: string;
  plan: PlanTier;
  scopes: readonly string[];
  roles: readonly string[];
  authMethod: "personal" | "oauth" | "service_principal" | "disabled";
}

export interface RequestContext {
  principal: Principal;
  traceId: string;
  signal: AbortSignal;
  requestIp?: string;
  origin?: string;
}

export interface Clock {
  now(): number;
}

export type IdGenerator = () => string;

export interface Db {
  exec(sql: string): void;
  run(sql: string, params?: readonly SqlBinding[]): { changes: number };
  get<T>(sql: string, params?: readonly SqlBinding[]): T | undefined;
  all<T>(sql: string, params?: readonly SqlBinding[]): T[];
  transaction<T>(fn: () => T): T;
  close(): void;
}

export interface Deps {
  db: Db;
  clock: Clock;
  id: IdGenerator;
}

export type Handler = (request: Request) => Promise<Response>;

export interface SealedSecret {
  keyId: string;
  ciphertext: string;
}

export interface VaultKeyring {
  readonly activeKeyId: string;
  seal(plaintext: Uint8Array, aad: string): Promise<SealedSecret>;
  open(keyId: string, ciphertext: string, aad: string): Promise<Uint8Array>;
  sealString(plaintext: string, aad: string): Promise<SealedSecret>;
  openString(keyId: string, ciphertext: string, aad: string): Promise<string>;
}

export interface SsrfCheckResult {
  allowed: boolean;
  normalizedUrl?: string;
  resolvedIps?: readonly string[];
  reason?: string;
}

export interface SchemaValidationIssue {
  pointer: string;
  message: string;
}

export interface SchemaValidationResult {
  valid: boolean;
  issues: readonly SchemaValidationIssue[];
}

export interface Entity {
  tenantId: TenantId;
  id: string;
}

export interface SkillRecord extends Entity {
  slug: string;
  name: string;
  description: string;
  version: number;
  content: string;
  sha256: string;
  manifest: JsonObject;
  enabled: boolean;
  builtin: boolean;
  kit: boolean;
  kitId?: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface SkillVersionRecord extends Entity {
  skillId: string;
  versionNum: number;
  content: string;
  sha256: string;
  manifest: JsonObject;
  createdAt: number;
}

export interface SkillLeaseRecord extends Entity {
  skillId: string;
  subject: string;
  expiresAt: number;
  createdAt: number;
}

export interface EntitlementProvider {
  checkKitAccess(input: {
    tenantId: TenantId;
    subject: string;
    kitId: string;
    plan: PlanTier;
  }): Promise<{ entitled: boolean; reason?: string }>;
}

export interface UpstreamConnection extends Entity {
  name: string;
  url: string;
  secretId: string | null;
  exposureProfile: ExposureProfile;
  enabled: boolean;
  lastSyncAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface CatalogTool extends Entity {
  connectionId: string;
  name: string;
  description: string;
  inputSchema: JsonObject;
  outputSchema?: JsonObject | null;
  annotations?: JsonObject | null;
  digest: string;
  status: ToolStatus;
  readOnlyHint: boolean;
  approvedDigest: string | null;
  updatedAt: number;
}

export interface ToolFingerprintInput {
  name: string;
  description?: string;
  inputSchema: JsonObject;
  outputSchema?: JsonObject | null;
  annotations?: JsonObject | null;
}

export interface UpstreamSyncReport {
  connectionId: string;
  discovered: number;
  unchanged: number;
  quarantined: number;
  removed: number;
  quarantinedTools: readonly string[];
}

export interface PolicyRule extends Entity {
  priority: number;
  match: JsonObject;
  effect: DecisionEffect;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface PolicyEvaluation {
  effect: DecisionEffect;
  matchedRuleId: string | null;
  reason: string;
}

export interface ApprovalRecord extends Entity {
  subject: string;
  toolId: string;
  toolDigest: string;
  requestHash: string;
  expiresAt: number;
  status: ApprovalStatus;
  decidedBy: string | null;
  consumedAt: number | null;
  createdAt: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

export interface DiscoveryCandidate {
  id: string;
  kind: DiscoveryItemKind;
  name: string;
  description: string;
  tags?: readonly string[];
  sourceId?: string;
  authorized: boolean;
  quarantined?: boolean;
}

export interface DiscoveryMatch {
  id: string;
  kind: DiscoveryItemKind;
  name: string;
  description: string;
  score: number;
  preference: "prefer" | "neutral" | "avoid";
}

export interface DecisionRulePreference {
  target: string;
  action: "prefer" | "avoid";
  weight?: number;
  reason?: string;
}

export interface DecisionConfig {
  tenantId: TenantId;
  revision: number;
  rules: readonly DecisionRulePreference[];
  updatedAt: number;
}

export interface ShieldQuotaStatus {
  available: boolean;
  source: "ags-gateway-shield";
  checkedAt: number;
  limit: number | null;
  remaining: number | null;
  resetAt: number | null;
  healthyAccounts: number | null;
  reservedAccounts: number | null;
  reason?: string;
}

export interface DurableJob extends Entity {
  subject: string;
  kind: string;
  payload: JsonObject;
  result: Json | null;
  status: JobStatus;
  attempts: number;
  maxAttempts: number;
  idempotencyKey: string | null;
  availableAt: number;
  leaseUntil: number | null;
  leaseToken: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface WebhookSubscription extends Entity {
  url: string;
  events: readonly string[];
  secretId: string;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface WebhookOutboxEvent extends Entity {
  subscriptionId: string;
  eventType: string;
  payload: JsonObject;
  status: OutboxStatus;
  attempts: number;
  availableAt: number;
  lastError: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface ArtifactRecord extends Entity {
  subject: string;
  filename: string;
  mimeType: string;
  size: number;
  sha256: string;
  storageKey: string;
  uri: string;
  createdAt: number;
}

export interface AuditEvent extends Entity {
  subject: string;
  action: string;
  resource: string;
  outcome: string;
  traceId: string;
  at: number;
  detail: JsonObject;
}

export interface TraceSpan extends Entity {
  traceId: string;
  parentId: string | null;
  name: string;
  startAt: number;
  endAt: number | null;
  status: string;
  attributes: JsonObject;
}

export interface UsageBucket {
  day: string;
  calls: number | null;
  errors: number | null;
  avgLatencyMs: number | null;
}

export interface AttentionItem extends Entity {
  category: string;
  severity: AttentionSeverity;
  title: string;
  detail: JsonObject;
  status: AttentionStatus;
  revision: number;
  createdAt: number;
  updatedAt: number;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: JsonObject;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: Json;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: Json;
  error?: JsonRpcError;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: JsonObject;
  annotations?: JsonObject;
}

export interface McpToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Json;
  isError?: boolean;
}

export const defaultClock: Clock = {
  now: () => Date.now(),
};

/** Generate a monotonic-friendly UUIDv7 string using UTC unix ms + CSPRNG. */
export function createUuidV7(nowMs: number = Date.now()): string {
  const bytes = randomBytes(16);
  const ts = BigInt(nowMs);
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Deterministic canonical JSON serialization (RFC 8785 key ordering). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

/** Lowercase hex SHA-256 digest of a UTF-8 string or Uint8Array. */
export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}
