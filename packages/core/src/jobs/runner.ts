/**
 * Durable job runner dispatching claimed jobs to registered kind handlers
 * (including built-in `mcp_refresh_catalog`), with fenced completion/failure.
 */

import {
  DEFAULT_JOB_LEASE_MS,
  GatewayError,
  type DurableJob,
  type Json,
  type JsonObject,
  type TenantId,
} from "../contracts.js";
import type { ClaimJobOptions, JobHeartbeatResult, JobQueue } from "./queue.js";

export const MCP_REFRESH_CATALOG_KIND = "mcp_refresh_catalog";

export class NonRetryableJobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NonRetryableJobError";
  }
}

export interface JobHandlerContext {
  job: DurableJob;
  leaseToken: string;
  workerId: string;
  signal: AbortSignal;
  heartbeat(leaseMs?: number): JobHeartbeatResult;
}

export type JobHandler = (
  payload: JsonObject,
  ctx: JobHandlerContext
) => Promise<Json> | Json;

export interface RefreshCatalogPortInput {
  tenantId: TenantId;
  connectionId: string;
  subject: string;
  signal: AbortSignal;
}

export interface JobRunnerPorts {
  queue: JobQueue;
  workerId?: string;
  leaseMs?: number;
  handlers?: Readonly<Record<string, JobHandler>>;
  refreshCatalog?: (input: RefreshCatalogPortInput) => Promise<Json>;
  claimFilter?: ClaimJobOptions;
}

export type JobTickOutcome = "idle" | "succeeded" | "requeued" | "failed" | "stale_lease";

export interface JobTickResult {
  processed: boolean;
  outcome: JobTickOutcome;
  jobId?: string;
  tenantId?: TenantId;
  kind?: string;
  attempts?: number;
  result?: Json;
  error?: string;
}

export interface JobRunner {
  readonly workerId: string;
  register(kind: string, handler: JobHandler): void;
  unregister(kind: string): boolean;
  hasHandler(kind: string): boolean;
  listKinds(): string[];
  tick(opts?: ClaimJobOptions): Promise<JobTickResult>;
  drain(maxJobs?: number, opts?: ClaimJobOptions): Promise<JobTickResult[]>;
  start(intervalMs?: number): void;
  stop(): void;
}

export function createJobRunner(ports: JobRunnerPorts): JobRunner {
  const { queue } = ports;
  const workerId = ports.workerId ?? "worker-default";
  const leaseMs = ports.leaseMs ?? DEFAULT_JOB_LEASE_MS;
  const handlers = new Map<string, JobHandler>();

  // Built-in handler for catalog synchronization jobs (`mcp_refresh_catalog`)
  handlers.set(MCP_REFRESH_CATALOG_KIND, async (payload, ctx) => {
    const connectionId = payload.connectionId;
    if (typeof connectionId !== "string" || connectionId.trim().length === 0) {
      throw new NonRetryableJobError(
        "mcp_refresh_catalog requires a non-empty string payload.connectionId"
      );
    }
    if (!ports.refreshCatalog) {
      throw new GatewayError(
        "SERVICE_UNAVAILABLE",
        "Catalog refresh handler port is not configured"
      );
    }
    return ports.refreshCatalog({
      tenantId: ctx.job.tenantId,
      connectionId,
      subject: ctx.job.subject,
      signal: ctx.signal,
    });
  });

  if (ports.handlers) {
    for (const [kind, handler] of Object.entries(ports.handlers)) {
      handlers.set(kind, handler);
    }
  }

  let timer: ReturnType<typeof setInterval> | null = null;
  let ticking = false;

  async function tick(opts?: ClaimJobOptions): Promise<JobTickResult> {
    const claimed = queue.claimNext(workerId, leaseMs, opts ?? ports.claimFilter);
    if (claimed === null) {
      return { processed: false, outcome: "idle" };
    }

    const handler = handlers.get(claimed.kind);
    if (!handler) {
      const errorMsg = `No job handler registered for kind '${claimed.kind}'`;
      const failRes = queue.fail(
        claimed.tenantId,
        claimed.id,
        claimed.leaseToken,
        { error: "unknown_job_kind", message: errorMsg, kind: claimed.kind },
        { retryable: false }
      );
      return {
        processed: true,
        outcome: failRes.applied ? "failed" : "stale_lease",
        jobId: claimed.id,
        tenantId: claimed.tenantId,
        kind: claimed.kind,
        attempts: claimed.attempts,
        error: errorMsg,
      };
    }

    const controller = new AbortController();
    const ctx: JobHandlerContext = {
      job: claimed,
      leaseToken: claimed.leaseToken,
      workerId,
      signal: controller.signal,
      heartbeat(nextLeaseMs?: number): JobHeartbeatResult {
        return queue.heartbeat(
          claimed.tenantId,
          claimed.id,
          claimed.leaseToken,
          nextLeaseMs ?? leaseMs
        );
      },
    };

    try {
      const output = await handler(claimed.payload, ctx);
      const result: Json = output === undefined ? null : output;
      const completion = queue.complete(claimed.tenantId, claimed.id, claimed.leaseToken, result);
      return {
        processed: true,
        outcome: completion.applied ? "succeeded" : "stale_lease",
        jobId: claimed.id,
        tenantId: claimed.tenantId,
        kind: claimed.kind,
        attempts: claimed.attempts,
        result,
      };
    } catch (err) {
      const retryable = !(err instanceof NonRetryableJobError);
      const message = err instanceof Error ? err.message : String(err);
      const failure = queue.fail(
        claimed.tenantId,
        claimed.id,
        claimed.leaseToken,
        err instanceof Error ? err : message,
        { retryable }
      );

      let outcome: JobTickOutcome = "stale_lease";
      if (failure.applied) {
        outcome = failure.retryScheduled ? "requeued" : "failed";
      }

      return {
        processed: true,
        outcome,
        jobId: claimed.id,
        tenantId: claimed.tenantId,
        kind: claimed.kind,
        attempts: claimed.attempts,
        error: message,
      };
    }
  }

  return {
    workerId,

    register(kind: string, handler: JobHandler): void {
      if (typeof kind !== "string" || kind.trim().length === 0) {
        throw new GatewayError("BAD_REQUEST", "Job kind must be a non-empty string");
      }
      handlers.set(kind, handler);
    },

    unregister(kind: string): boolean {
      return handlers.delete(kind);
    },

    hasHandler(kind: string): boolean {
      return handlers.has(kind);
    },

    listKinds(): string[] {
      return Array.from(handlers.keys()).sort();
    },

    tick,

    async drain(maxJobs: number = 100, opts?: ClaimJobOptions): Promise<JobTickResult[]> {
      const results: JobTickResult[] = [];
      for (let i = 0; i < maxJobs; i += 1) {
        const res = await tick(opts);
        if (!res.processed) {
          break;
        }
        results.push(res);
      }
      return results;
    },

    start(intervalMs: number = 1_000): void {
      if (timer !== null) {
        return;
      }
      timer = setInterval(() => {
        if (ticking) {
          return;
        }
        ticking = true;
        void tick().finally(() => {
          ticking = false;
        });
      }, intervalMs);
      if (typeof timer.unref === "function") {
        timer.unref();
      }
    },

    stop(): void {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
