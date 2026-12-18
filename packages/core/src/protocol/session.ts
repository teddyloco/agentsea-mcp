/**
 * Principal-bound MCP Streamable HTTP session store with TTL expiry
 * and strict cross-tenant / cross-subject hijack protection.
 */

import { randomBytes } from "node:crypto";
import {
  defaultClock,
  type Clock,
  type IdGenerator,
  type JsonObject,
  type Principal,
  type TenantId,
} from "../contracts.js";

export const DEFAULT_MCP_SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const DEFAULT_MAX_MCP_SESSIONS = 10_000;

export interface McpSession {
  readonly id: string;
  readonly tenantId: TenantId;
  readonly subject: string;
  readonly protocolVersion: string;
  readonly createdAt: number;
  lastAccessedAt: number;
  expiresAt: number;
  initialized: boolean;
  readonly clientInfo?: JsonObject;
}

export interface CreateSessionInput {
  tenantId: TenantId;
  subject: string;
  protocolVersion: string;
  clientInfo?: JsonObject;
}

export type SessionFailureReason =
  | "not_found"
  | "expired"
  | "tenant_mismatch"
  | "subject_mismatch";

export type SessionLookupResult =
  | { ok: true; session: McpSession }
  | {
      ok: false;
      reason: SessionFailureReason;
      httpStatus: 403 | 404;
      message: string;
    };

export interface McpSessionStoreOptions {
  clock?: Clock;
  id?: IdGenerator;
  ttlMs?: number;
  maxSessions?: number;
  slidingTtl?: boolean;
}

export interface McpSessionStore {
  create(input: CreateSessionInput): McpSession;
  verify(
    sessionId: string,
    principal: Pick<Principal, "tenantId" | "subject">
  ): SessionLookupResult;
  markInitialized(
    sessionId: string,
    principal: Pick<Principal, "tenantId" | "subject">
  ): SessionLookupResult;
  terminate(
    sessionId: string,
    principal: Pick<Principal, "tenantId" | "subject">
  ): SessionLookupResult;
  pruneExpired(): number;
  size(): number;
}

function defaultSessionId(): string {
  return randomBytes(24).toString("base64url");
}

export function createMcpSessionStore(
  options: McpSessionStoreOptions = {}
): McpSessionStore {
  const clock = options.clock ?? defaultClock;
  const generateId = options.id ?? defaultSessionId;
  const ttlMs = options.ttlMs ?? DEFAULT_MCP_SESSION_TTL_MS;
  const maxSessions = options.maxSessions ?? DEFAULT_MAX_MCP_SESSIONS;
  const slidingTtl = options.slidingTtl ?? false;

  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new Error("McpSessionStore ttlMs must be a positive number");
  }
  if (!Number.isInteger(maxSessions) || maxSessions <= 0) {
    throw new Error("McpSessionStore maxSessions must be a positive integer");
  }

  const sessions = new Map<string, McpSession>();

  function pruneExpired(): number {
    const now = clock.now();
    let removed = 0;
    for (const [id, session] of sessions.entries()) {
      if (now >= session.expiresAt) {
        sessions.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  function evictOldestIfFull(): void {
    if (sessions.size < maxSessions) {
      return;
    }
    pruneExpired();
    while (sessions.size >= maxSessions) {
      let oldestId: string | null = null;
      let oldestAccessed = Infinity;
      for (const [id, session] of sessions.entries()) {
        if (session.lastAccessedAt < oldestAccessed) {
          oldestAccessed = session.lastAccessedAt;
          oldestId = id;
        }
      }
      if (oldestId === null) {
        break;
      }
      sessions.delete(oldestId);
    }
  }

  function lookupBound(
    sessionId: string,
    principal: Pick<Principal, "tenantId" | "subject">,
    touch: boolean
  ): SessionLookupResult {
    const trimmed = sessionId.trim();
    if (trimmed.length === 0) {
      return {
        ok: false,
        reason: "not_found",
        httpStatus: 404,
        message: "MCP session not found",
      };
    }

    const session = sessions.get(trimmed);
    if (!session) {
      return {
        ok: false,
        reason: "not_found",
        httpStatus: 404,
        message: "MCP session not found",
      };
    }

    const now = clock.now();
    if (now >= session.expiresAt) {
      sessions.delete(trimmed);
      return {
        ok: false,
        reason: "expired",
        httpStatus: 404,
        message: "MCP session has expired",
      };
    }

    // Cross-tenant lookups return 404 to prevent session existence disclosure.
    if (session.tenantId !== principal.tenantId) {
      return {
        ok: false,
        reason: "tenant_mismatch",
        httpStatus: 404,
        message: "MCP session not found",
      };
    }

    // Same-tenant cross-subject hijack attempts are rejected with 403.
    if (session.subject !== principal.subject) {
      return {
        ok: false,
        reason: "subject_mismatch",
        httpStatus: 403,
        message: "MCP session is bound to a different principal",
      };
    }

    if (touch) {
      session.lastAccessedAt = now;
      if (slidingTtl) {
        session.expiresAt = now + ttlMs;
      }
    }

    return { ok: true, session };
  }

  return {
    create(input: CreateSessionInput): McpSession {
      evictOldestIfFull();
      const now = clock.now();
      const id = generateId();
      const session: McpSession = {
        id,
        tenantId: input.tenantId,
        subject: input.subject,
        protocolVersion: input.protocolVersion,
        createdAt: now,
        lastAccessedAt: now,
        expiresAt: now + ttlMs,
        initialized: false,
        ...(input.clientInfo !== undefined ? { clientInfo: input.clientInfo } : {}),
      };
      sessions.set(id, session);
      return session;
    },

    verify(
      sessionId: string,
      principal: Pick<Principal, "tenantId" | "subject">
    ): SessionLookupResult {
      return lookupBound(sessionId, principal, true);
    },

    markInitialized(
      sessionId: string,
      principal: Pick<Principal, "tenantId" | "subject">
    ): SessionLookupResult {
      const result = lookupBound(sessionId, principal, true);
      if (result.ok) {
        result.session.initialized = true;
      }
      return result;
    },

    terminate(
      sessionId: string,
      principal: Pick<Principal, "tenantId" | "subject">
    ): SessionLookupResult {
      const result = lookupBound(sessionId, principal, false);
      if (result.ok) {
        sessions.delete(result.session.id);
      }
      return result;
    },

    pruneExpired,

    size(): number {
      pruneExpired();
      return sessions.size;
    },
  };
}
