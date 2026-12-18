/**
 * SQLite-backed durable job queue with idempotency keys, atomic 2-minute leases,
 * fencing tokens, bounded exponential backoff, and strict state transitions.
 */

import { randomBytes } from "node:crypto";
import {
  DEFAULT_JOB_LEASE_MS,
  GatewayError,
  canonicalJson,
  sha256Hex,
  type Deps,
  type DurableJob,
  type JobStatus,
  type Json,
  type JsonObject,
  type SqlBinding,
  type TenantId,
} from "../contracts.js";

const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_ATTEMPTS = 3;
const DEFAULT_BASE_BACKOFF_MS = 1_000;
const DEFAULT_MAX_BACKOFF_MS = 60_000;
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 200;

export interface JobQueuePorts {
  idempotencyTtlMs?: number;
  defaultMaxAttempts?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  defaultLeaseMs?: number;
  generateLeaseToken?: (workerId: string) => string;
}

export interface EnqueueJobInput {
  tenantId: TenantId;
  subject: string;
  kind: string;
  payload: JsonObject;
  idempotencyKey?: string;
  maxAttempts?: number;
  availableAt?: number;
}

export interface ClaimedJob extends DurableJob {
  status: "running";
  leaseUntil: number;
  leaseToken: string;
  workerId: string;
}

export interface ClaimJobOptions {
  tenantId?: TenantId;
  kinds?: readonly string[];
}

export interface ListJobsOptions {
  status?: JobStatus;
  kind?: string;
  subject?: string;
  limit?: number;
  cursor?: string;
}

export interface JobListResult {
  items: DurableJob[];
  nextCursor?: string;
}

export interface JobCompletionResult {
  ok: boolean;
  applied: boolean;
  changes: number;
  job?: DurableJob;
}

export interface JobFailureResult {
  ok: boolean;
  applied: boolean;
  changes: number;
  retryScheduled: boolean;
  nextAvailableAt?: number;
  job?: DurableJob;
}

export interface JobHeartbeatResult {
  renewed: boolean;
  changes: number;
  leaseUntil?: number;
}

export interface FailJobOptions {
  retryable?: boolean;
}

export interface JobQueue {
  enqueue(input: EnqueueJobInput): DurableJob;
  get(tenantId: TenantId, jobId: string): DurableJob | null;
  list(tenantId: TenantId, opts?: ListJobsOptions): JobListResult;
  claimNext(workerId: string, leaseMs?: number, opts?: ClaimJobOptions): ClaimedJob | null;
  heartbeat(
    tenantId: TenantId,
    jobId: string,
    leaseToken: string,
    leaseMs?: number
  ): JobHeartbeatResult;
  complete(
    tenantId: TenantId,
    jobId: string,
    leaseToken: string,
    result: Json
  ): JobCompletionResult;
  fail(
    tenantId: TenantId,
    jobId: string,
    leaseToken: string,
    error: string | Error | JsonObject,
    opts?: FailJobOptions
  ): JobFailureResult;
  cancel(tenantId: TenantId, jobId: string): DurableJob;
  retry(tenantId: TenantId, jobId: string): DurableJob;
}

interface JobRow {
  tenant_id: string;
  id: string;
  subject: string;
  kind: string;
  payload: string;
  result: string | null;
  status: JobStatus;
  attempts: number;
  max_attempts: number;
  idempotency_key: string | null;
  available_at: number;
  lease_until: number | null;
  lease_token: string | null;
  created_at: number;
  updated_at: number;
}

interface IdempotencyRow {
  request_hash: string;
  response: string | null;
  expires_at: number;
}

interface CursorPayload {
  createdAt: number;
  id: string;
}

function isPlainJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", `${field} must be a non-empty string`);
  }
  return value;
}

function mapJobRow(row: JobRow): DurableJob {
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    subject: String(row.subject),
    kind: String(row.kind),
    payload: JSON.parse(String(row.payload)) as JsonObject,
    result: row.result === null ? null : (JSON.parse(String(row.result)) as Json),
    status: row.status,
    attempts: Number(row.attempts),
    maxAttempts: Number(row.max_attempts),
    idempotencyKey: row.idempotency_key === null ? null : String(row.idempotency_key),
    availableAt: Number(row.available_at),
    leaseUntil: row.lease_until === null ? null : Number(row.lease_until),
    leaseToken: row.lease_token === null ? null : String(row.lease_token),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function encodeCursor(cursor: CursorPayload): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

function decodeCursor(raw: string): CursorPayload {
  try {
    const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as unknown;
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      typeof (parsed as CursorPayload).createdAt === "number" &&
      Number.isFinite((parsed as CursorPayload).createdAt) &&
      typeof (parsed as CursorPayload).id === "string" &&
      (parsed as CursorPayload).id.length > 0
    ) {
      return {
        createdAt: (parsed as CursorPayload).createdAt,
        id: (parsed as CursorPayload).id,
      };
    }
  } catch {
    // fall through to BAD_REQUEST
  }
  throw new GatewayError("BAD_REQUEST", "Invalid jobs pagination cursor");
}

function normalizeErrorPayload(error: string | Error | JsonObject): JsonObject {
  if (typeof error === "string") {
    return { error };
  }
  if (error instanceof Error) {
    const out: JsonObject = {
      error: error.message,
      name: error.name,
    };
    if (error instanceof GatewayError) {
      out.code = error.code;
      out.httpStatus = error.httpStatus;
    }
    return out;
  }
  if (isPlainJsonObject(error)) {
    return error;
  }
  return { error: String(error) };
}

function defaultGenerateLeaseToken(workerId: string): string {
  return `${workerId}:${randomBytes(16).toString("hex")}`;
}

export function createJobQueue(deps: Deps & JobQueuePorts): JobQueue {
  const { db, clock, id } = deps;
  const idempotencyTtlMs = deps.idempotencyTtlMs ?? DEFAULT_IDEMPOTENCY_TTL_MS;
  const defaultMaxAttempts = deps.defaultMaxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const baseBackoffMs = deps.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
  const maxBackoffMs = deps.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
  const defaultLeaseMs = deps.defaultLeaseMs ?? DEFAULT_JOB_LEASE_MS;
  const generateLeaseToken = deps.generateLeaseToken ?? defaultGenerateLeaseToken;

  function computeBackoffMs(attempts: number): number {
    const exponent = Math.max(0, attempts - 1);
    const delay = baseBackoffMs * Math.pow(2, exponent);
    return Math.min(maxBackoffMs, Math.max(0, Math.trunc(delay)));
  }

  function fetchJobRow(tenantId: TenantId, jobId: string): JobRow | undefined {
    return db.get<JobRow>(`SELECT * FROM jobs WHERE tenant_id = ? AND id = ?`, [tenantId, jobId]);
  }

  return {
    enqueue(input: EnqueueJobInput): DurableJob {
      const tenantId = assertNonEmptyString(input.tenantId, "tenantId");
      const subject = assertNonEmptyString(input.subject, "subject");
      const kind = assertNonEmptyString(input.kind, "kind");
      if (!isPlainJsonObject(input.payload)) {
        throw new GatewayError("BAD_REQUEST", "payload must be a JSON object");
      }

      const maxAttempts = input.maxAttempts ?? defaultMaxAttempts;
      if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) {
        throw new GatewayError("BAD_REQUEST", "maxAttempts must be an integer between 1 and 100");
      }

      let idempotencyKey: string | null = null;
      if (input.idempotencyKey !== undefined) {
        idempotencyKey = assertNonEmptyString(input.idempotencyKey, "idempotencyKey");
      }

      const now = clock.now();
      const availableAt = input.availableAt ?? now;
      if (!Number.isFinite(availableAt)) {
        throw new GatewayError("BAD_REQUEST", "availableAt must be a finite timestamp");
      }

      const payloadJson = canonicalJson(input.payload);
      const requestHash = sha256Hex(
        canonicalJson({
          kind,
          payload: input.payload,
          maxAttempts,
        })
      );

      return db.transaction<DurableJob>(() => {
        if (idempotencyKey !== null) {
          const existingKey = db.get<IdempotencyRow>(
            `SELECT request_hash, response, expires_at
             FROM idempotency_keys
             WHERE tenant_id = ? AND subject = ? AND key = ?`,
            [tenantId, subject, idempotencyKey]
          );

          if (existingKey !== undefined) {
            if (Number(existingKey.expires_at) > now) {
              if (String(existingKey.request_hash) !== requestHash) {
                throw new GatewayError(
                  "CONFLICT",
                  "Idempotency key already used with a different request payload",
                  { details: { idempotencyKey } }
                );
              }
              if (existingKey.response !== null) {
                const parsed = JSON.parse(String(existingKey.response)) as { jobId?: string };
                if (typeof parsed.jobId === "string") {
                  const existingJob = fetchJobRow(tenantId, parsed.jobId);
                  if (existingJob !== undefined) {
                    return mapJobRow(existingJob);
                  }
                }
              }
              throw new GatewayError(
                "CONFLICT",
                "Idempotency key exists without an associated job record",
                { details: { idempotencyKey } }
              );
            }

            // Expired idempotency key: purge before inserting fresh record
            db.run(
              `DELETE FROM idempotency_keys WHERE tenant_id = ? AND subject = ? AND key = ?`,
              [tenantId, subject, idempotencyKey]
            );
          }
        }

        const jobId = id();
        db.run(
          `INSERT INTO jobs (
             tenant_id, id, subject, kind, payload, result, status,
             attempts, max_attempts, idempotency_key, available_at,
             lease_until, lease_token, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, NULL, 'queued', 0, ?, ?, ?, NULL, NULL, ?, ?)`,
          [
            tenantId,
            jobId,
            subject,
            kind,
            payloadJson,
            maxAttempts,
            idempotencyKey,
            Math.trunc(availableAt),
            now,
            now,
          ]
        );

        if (idempotencyKey !== null) {
          db.run(
            `INSERT INTO idempotency_keys (
               tenant_id, subject, key, request_hash, response, expires_at
             ) VALUES (?, ?, ?, ?, ?, ?)`,
            [
              tenantId,
              subject,
              idempotencyKey,
              requestHash,
              JSON.stringify({ jobId }),
              now + idempotencyTtlMs,
            ]
          );
        }

        const inserted = fetchJobRow(tenantId, jobId);
        if (inserted === undefined) {
          throw new GatewayError("INTERNAL_ERROR", "Failed to read newly enqueued job");
        }
        return mapJobRow(inserted);
      });
    },

    get(tenantId: TenantId, jobId: string): DurableJob | null {
      const row = fetchJobRow(tenantId, jobId);
      return row === undefined ? null : mapJobRow(row);
    },

    list(tenantId: TenantId, opts: ListJobsOptions = {}): JobListResult {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const rawLimit = opts.limit ?? DEFAULT_LIST_LIMIT;
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > MAX_LIST_LIMIT) {
        throw new GatewayError(
          "BAD_REQUEST",
          `limit must be an integer between 1 and ${MAX_LIST_LIMIT}`
        );
      }

      const conditions: string[] = ["tenant_id = ?"];
      const params: SqlBinding[] = [safeTenant];

      if (opts.status !== undefined) {
        conditions.push("status = ?");
        params.push(opts.status);
      }
      if (opts.kind !== undefined) {
        conditions.push("kind = ?");
        params.push(opts.kind);
      }
      if (opts.subject !== undefined) {
        conditions.push("subject = ?");
        params.push(opts.subject);
      }
      if (opts.cursor !== undefined) {
        const decoded = decodeCursor(opts.cursor);
        conditions.push("(created_at < ? OR (created_at = ? AND id < ?))");
        params.push(decoded.createdAt, decoded.createdAt, decoded.id);
      }

      params.push(rawLimit + 1);

      const rows = db.all<JobRow>(
        `SELECT * FROM jobs
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
        params
      );

      const hasMore = rows.length > rawLimit;
      const pageRows = hasMore ? rows.slice(0, rawLimit) : rows;
      const items = pageRows.map(mapJobRow);

      let nextCursor: string | undefined;
      if (hasMore && items.length > 0) {
        const last = items[items.length - 1];
        nextCursor = encodeCursor({ createdAt: last.createdAt, id: last.id });
      }

      return { items, ...(nextCursor ? { nextCursor } : {}) };
    },

    claimNext(
      workerId: string,
      leaseMs: number = defaultLeaseMs,
      opts: ClaimJobOptions = {}
    ): ClaimedJob | null {
      const safeWorkerId = assertNonEmptyString(workerId, "workerId");
      if (!Number.isFinite(leaseMs) || leaseMs <= 0) {
        throw new GatewayError("BAD_REQUEST", "leaseMs must be a positive finite number");
      }

      const now = clock.now();
      const leaseUntil = now + Math.trunc(leaseMs);

      return db.transaction<ClaimedJob | null>(() => {
        // Reap any expired running jobs that have already exhausted max_attempts
        const exhaustedPayload = JSON.stringify({
          error: "lease_expired_max_attempts",
        });
        db.run(
          `UPDATE jobs
           SET status = 'failed',
               result = COALESCE(result, ?),
               lease_until = NULL,
               lease_token = NULL,
               updated_at = ?
           WHERE status = 'running'
             AND lease_until IS NOT NULL
             AND lease_until <= ?
             AND attempts >= max_attempts`,
          [exhaustedPayload, now, now]
        );

        const whereParts: string[] = [
          `(
            (status = 'queued' AND available_at <= ?)
            OR (status = 'running' AND lease_until IS NOT NULL AND lease_until <= ? AND attempts < max_attempts)
          )`,
        ];
        const params: SqlBinding[] = [now, now];

        if (opts.tenantId !== undefined) {
          whereParts.push("tenant_id = ?");
          params.push(opts.tenantId);
        }
        if (opts.kinds !== undefined && opts.kinds.length > 0) {
          const placeholders = opts.kinds.map(() => "?").join(", ");
          whereParts.push(`kind IN (${placeholders})`);
          for (const k of opts.kinds) {
            params.push(k);
          }
        }

        const candidate = db.get<JobRow>(
          `SELECT * FROM jobs
           WHERE ${whereParts.join(" AND ")}
           ORDER BY available_at ASC, created_at ASC, id ASC
           LIMIT 1`,
          params
        );

        if (candidate === undefined) {
          return null;
        }

        const leaseToken = generateLeaseToken(safeWorkerId);
        const updateRes = db.run(
          `UPDATE jobs
           SET status = 'running',
               attempts = attempts + 1,
               lease_until = ?,
               lease_token = ?,
               updated_at = ?
           WHERE tenant_id = ? AND id = ?
             AND (
               (status = 'queued' AND available_at <= ?)
               OR (status = 'running' AND lease_until IS NOT NULL AND lease_until <= ? AND attempts < max_attempts)
             )`,
          [
            leaseUntil,
            leaseToken,
            now,
            String(candidate.tenant_id),
            String(candidate.id),
            now,
            now,
          ]
        );

        if (updateRes.changes !== 1) {
          return null;
        }

        const updated = fetchJobRow(String(candidate.tenant_id), String(candidate.id));
        if (updated === undefined) {
          return null;
        }
        const job = mapJobRow(updated);
        return {
          ...job,
          status: "running",
          leaseUntil,
          leaseToken,
          workerId: safeWorkerId,
        };
      });
    },

    heartbeat(
      tenantId: TenantId,
      jobId: string,
      leaseToken: string,
      leaseMs: number = defaultLeaseMs
    ): JobHeartbeatResult {
      if (!Number.isFinite(leaseMs) || leaseMs <= 0) {
        throw new GatewayError("BAD_REQUEST", "leaseMs must be a positive finite number");
      }
      const now = clock.now();
      const newLeaseUntil = now + Math.trunc(leaseMs);
      const res = db.run(
        `UPDATE jobs
         SET lease_until = ?,
             updated_at = ?
         WHERE tenant_id = ? AND id = ? AND status = 'running' AND lease_token = ?`,
        [newLeaseUntil, now, tenantId, jobId, leaseToken]
      );
      if (res.changes === 0) {
        return { renewed: false, changes: 0 };
      }
      return { renewed: true, changes: res.changes, leaseUntil: newLeaseUntil };
    },

    complete(
      tenantId: TenantId,
      jobId: string,
      leaseToken: string,
      result: Json
    ): JobCompletionResult {
      const now = clock.now();
      const resultJson = JSON.stringify(result === undefined ? null : result);

      return db.transaction<JobCompletionResult>(() => {
        const res = db.run(
          `UPDATE jobs
           SET status = 'succeeded',
               result = ?,
               lease_until = NULL,
               lease_token = NULL,
               updated_at = ?
           WHERE tenant_id = ? AND id = ? AND status = 'running' AND lease_token = ?`,
          [resultJson, now, tenantId, jobId, leaseToken]
        );

        if (res.changes === 0) {
          return { ok: false, applied: false, changes: 0 };
        }

        const row = fetchJobRow(tenantId, jobId);
        return {
          ok: true,
          applied: true,
          changes: res.changes,
          job: row ? mapJobRow(row) : undefined,
        };
      });
    },

    fail(
      tenantId: TenantId,
      jobId: string,
      leaseToken: string,
      error: string | Error | JsonObject,
      opts: FailJobOptions = {}
    ): JobFailureResult {
      const now = clock.now();
      const errorJson = JSON.stringify(normalizeErrorPayload(error));
      const retryable = opts.retryable !== false;

      return db.transaction<JobFailureResult>(() => {
        const current = db.get<JobRow>(
          `SELECT * FROM jobs
           WHERE tenant_id = ? AND id = ? AND status = 'running' AND lease_token = ?`,
          [tenantId, jobId, leaseToken]
        );

        if (current === undefined) {
          return { ok: false, applied: false, changes: 0, retryScheduled: false };
        }

        const attempts = Number(current.attempts);
        const maxAttempts = Number(current.max_attempts);

        if (retryable && attempts < maxAttempts) {
          const delayMs = computeBackoffMs(attempts);
          const nextAvailableAt = now + delayMs;
          const res = db.run(
            `UPDATE jobs
             SET status = 'queued',
                 result = ?,
                 available_at = ?,
                 lease_until = NULL,
                 lease_token = NULL,
                 updated_at = ?
             WHERE tenant_id = ? AND id = ? AND status = 'running' AND lease_token = ?`,
            [errorJson, nextAvailableAt, now, tenantId, jobId, leaseToken]
          );

          if (res.changes === 0) {
            return { ok: false, applied: false, changes: 0, retryScheduled: false };
          }

          const updated = fetchJobRow(tenantId, jobId);
          return {
            ok: true,
            applied: true,
            changes: res.changes,
            retryScheduled: true,
            nextAvailableAt,
            job: updated ? mapJobRow(updated) : undefined,
          };
        }

        const res = db.run(
          `UPDATE jobs
           SET status = 'failed',
               result = ?,
               lease_until = NULL,
               lease_token = NULL,
               updated_at = ?
           WHERE tenant_id = ? AND id = ? AND status = 'running' AND lease_token = ?`,
          [errorJson, now, tenantId, jobId, leaseToken]
        );

        if (res.changes === 0) {
          return { ok: false, applied: false, changes: 0, retryScheduled: false };
        }

        const updated = fetchJobRow(tenantId, jobId);
        return {
          ok: true,
          applied: true,
          changes: res.changes,
          retryScheduled: false,
          job: updated ? mapJobRow(updated) : undefined,
        };
      });
    },

    cancel(tenantId: TenantId, jobId: string): DurableJob {
      const now = clock.now();
      return db.transaction<DurableJob>(() => {
        const current = fetchJobRow(tenantId, jobId);
        if (current === undefined) {
          throw new GatewayError("NOT_FOUND", "Job not found");
        }
        if (current.status !== "queued" && current.status !== "running") {
          throw new GatewayError(
            "CONFLICT",
            `Cannot cancel job in '${current.status}' state`,
            { details: { jobId, status: current.status } }
          );
        }

        const res = db.run(
          `UPDATE jobs
           SET status = 'cancelled',
               lease_until = NULL,
               lease_token = NULL,
               updated_at = ?
           WHERE tenant_id = ? AND id = ? AND status IN ('queued', 'running')`,
          [now, tenantId, jobId]
        );

        if (res.changes !== 1) {
          throw new GatewayError("CONFLICT", "Job state changed concurrently during cancel");
        }

        const updated = fetchJobRow(tenantId, jobId);
        if (updated === undefined) {
          throw new GatewayError("INTERNAL_ERROR", "Failed to read cancelled job");
        }
        return mapJobRow(updated);
      });
    },

    retry(tenantId: TenantId, jobId: string): DurableJob {
      const now = clock.now();
      return db.transaction<DurableJob>(() => {
        const current = fetchJobRow(tenantId, jobId);
        if (current === undefined) {
          throw new GatewayError("NOT_FOUND", "Job not found");
        }
        if (current.status !== "failed" && current.status !== "cancelled") {
          throw new GatewayError(
            "CONFLICT",
            `Cannot retry job in '${current.status}' state`,
            { details: { jobId, status: current.status } }
          );
        }

        const res = db.run(
          `UPDATE jobs
           SET status = 'queued',
               attempts = 0,
               result = NULL,
               available_at = ?,
               lease_until = NULL,
               lease_token = NULL,
               updated_at = ?
           WHERE tenant_id = ? AND id = ? AND status IN ('failed', 'cancelled')`,
          [now, now, tenantId, jobId]
        );

        if (res.changes !== 1) {
          throw new GatewayError("CONFLICT", "Job state changed concurrently during retry");
        }

        const updated = fetchJobRow(tenantId, jobId);
        if (updated === undefined) {
          throw new GatewayError("INTERNAL_ERROR", "Failed to read retried job");
        }
        return mapJobRow(updated);
      });
    },
  };
}
