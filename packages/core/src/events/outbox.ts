/**
 * Transactional Outbox for MCP Events webhooks.
 * - Tenant-scoped subscription CRUD returning `/REDACTED` masked URLs.
 * - Atomic `publish()` into `webhook_outbox` (safe inside caller transactions).
 * - Out-of-transaction HTTP delivery (`deliverPending`) with bounded exponential
 *   backoff retry and transition to `dead_letter` on exhaustion.
 */

import {
  GatewayError,
  type Deps,
  type JsonObject,
  type OutboxStatus,
  type SqlBinding,
  type TenantId,
  type WebhookOutboxEvent,
  type WebhookSubscription,
} from "../contracts.js";
import {
  maskWebhookUrl,
  type WebhookChallengeResult,
  type WebhookSender,
} from "./webhook.js";

const DEFAULT_OUTBOX_MAX_ATTEMPTS = 5;
const DEFAULT_OUTBOX_BASE_BACKOFF_MS = 1_000;
const DEFAULT_OUTBOX_MAX_BACKOFF_MS = 300_000; // 5 minutes
const DEFAULT_DELIVER_BATCH_LIMIT = 50;

export interface OutboxPorts {
  maxAttempts?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  validateUrl?: (url: string) => void;
}

export interface SubscribeWebhookInput {
  tenantId: TenantId;
  url: string;
  events: readonly string[];
  secretId: string;
  enabled?: boolean;
}

export interface ListSubscriptionsOptions {
  enabledOnly?: boolean;
}

export interface ListOutboxOptions {
  status?: OutboxStatus;
  subscriptionId?: string;
  limit?: number;
}

export interface DeliverPendingOptions {
  tenantId?: TenantId;
  limit?: number;
}

export interface OutboxDeliveryItem {
  eventId: string;
  tenantId: TenantId;
  subscriptionId: string;
  eventType: string;
  status: OutboxStatus;
  attempts: number;
  maskedUrl: string;
  httpStatus: number;
  error?: string;
}

export interface OutboxDeliveryReport {
  attempted: number;
  delivered: number;
  retrying: number;
  deadLettered: number;
  items: OutboxDeliveryItem[];
}

export interface WebhookOutbox {
  subscribe(input: SubscribeWebhookInput): WebhookSubscription;
  unsubscribe(tenantId: TenantId, subscriptionId: string): { deleted: true; id: string };
  setEnabled(tenantId: TenantId, subscriptionId: string, enabled: boolean): WebhookSubscription;
  getSubscription(tenantId: TenantId, subscriptionId: string): WebhookSubscription | null;
  listSubscriptions(tenantId: TenantId, opts?: ListSubscriptionsOptions): WebhookSubscription[];
  verifySubscription(
    tenantId: TenantId,
    subscriptionId: string,
    sender: WebhookSender,
    opts?: { challenge?: string }
  ): Promise<WebhookChallengeResult>;
  publish(tenantId: TenantId, eventType: string, payload: JsonObject): WebhookOutboxEvent[];
  listOutbox(tenantId: TenantId, opts?: ListOutboxOptions): WebhookOutboxEvent[];
  deliverPending(
    sender: WebhookSender,
    opts?: DeliverPendingOptions
  ): Promise<OutboxDeliveryReport>;
}

interface SubscriptionRow {
  tenant_id: string;
  id: string;
  url: string;
  events: string;
  secret_id: string;
  enabled: number;
  created_at: number;
  updated_at: number;
}

interface OutboxRow {
  tenant_id: string;
  id: string;
  subscription_id: string;
  event_type: string;
  payload: string;
  status: OutboxStatus;
  attempts: number;
  available_at: number;
  last_error: string | null;
  created_at: number;
  updated_at: number;
}

interface PendingJoinRow extends OutboxRow {
  sub_url: string;
  sub_events: string;
  sub_secret_id: string;
  sub_enabled: number;
  sub_created_at: number;
  sub_updated_at: number;
}

function assertNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", `${field} must be a non-empty string`);
  }
  return value;
}

function isPlainJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function mapSubscriptionRow(row: SubscriptionRow, maskUrl: boolean): WebhookSubscription {
  const rawUrl = String(row.url);
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    url: maskUrl ? maskWebhookUrl(rawUrl) : rawUrl,
    events: JSON.parse(String(row.events)) as string[],
    secretId: String(row.secret_id),
    enabled: Number(row.enabled) === 1,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function mapOutboxRow(row: OutboxRow): WebhookOutboxEvent {
  return {
    tenantId: String(row.tenant_id),
    id: String(row.id),
    subscriptionId: String(row.subscription_id),
    eventType: String(row.event_type),
    payload: JSON.parse(String(row.payload)) as JsonObject,
    status: row.status,
    attempts: Number(row.attempts),
    availableAt: Number(row.available_at),
    lastError: row.last_error === null ? null : String(row.last_error),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function matchesEventPattern(patterns: readonly string[], eventType: string): boolean {
  for (const pattern of patterns) {
    if (pattern === "*" || pattern === eventType) {
      return true;
    }
    if (pattern.endsWith(".*")) {
      const prefix = pattern.slice(0, -1); // keeps trailing '.'
      if (eventType.startsWith(prefix)) {
        return true;
      }
    }
  }
  return false;
}

export function createOutbox(deps: Deps & OutboxPorts): WebhookOutbox {
  const { db, clock, id } = deps;
  const maxAttempts = deps.maxAttempts ?? DEFAULT_OUTBOX_MAX_ATTEMPTS;
  const baseBackoffMs = deps.baseBackoffMs ?? DEFAULT_OUTBOX_BASE_BACKOFF_MS;
  const maxBackoffMs = deps.maxBackoffMs ?? DEFAULT_OUTBOX_MAX_BACKOFF_MS;

  if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
    throw new GatewayError("BAD_REQUEST", "Outbox maxAttempts must be a positive integer");
  }

  function computeBackoffMs(attempts: number): number {
    const exponent = Math.max(0, attempts - 1);
    const delay = baseBackoffMs * Math.pow(2, exponent);
    return Math.min(maxBackoffMs, Math.max(0, Math.trunc(delay)));
  }

  function fetchRawSubscription(tenantId: TenantId, subscriptionId: string): SubscriptionRow | undefined {
    return db.get<SubscriptionRow>(
      `SELECT * FROM webhook_subscriptions WHERE tenant_id = ? AND id = ?`,
      [tenantId, subscriptionId]
    );
  }

  return {
    subscribe(input: SubscribeWebhookInput): WebhookSubscription {
      const tenantId = assertNonEmptyString(input.tenantId, "tenantId");
      const url = assertNonEmptyString(input.url, "url");
      const secretId = assertNonEmptyString(input.secretId, "secretId");

      // Validates scheme/origin and ensures URL is parseable
      maskWebhookUrl(url);
      if (deps.validateUrl) {
        deps.validateUrl(url);
      }

      if (!Array.isArray(input.events) || input.events.length === 0) {
        throw new GatewayError("BAD_REQUEST", "events must be a non-empty array of event patterns");
      }
      const normalizedEvents: string[] = [];
      const seen = new Set<string>();
      for (const rawEvent of input.events) {
        const evt = assertNonEmptyString(rawEvent, "event").trim();
        if (!seen.has(evt)) {
          seen.add(evt);
          normalizedEvents.push(evt);
        }
      }

      const enabled = input.enabled !== false;
      const now = clock.now();
      const subId = id();

      db.run(
        `INSERT INTO webhook_subscriptions (
           tenant_id, id, url, events, secret_id, enabled, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          tenantId,
          subId,
          url,
          JSON.stringify(normalizedEvents),
          secretId,
          enabled ? 1 : 0,
          now,
          now,
        ]
      );

      const inserted = fetchRawSubscription(tenantId, subId);
      if (inserted === undefined) {
        throw new GatewayError("INTERNAL_ERROR", "Failed to read newly created subscription");
      }
      return mapSubscriptionRow(inserted, true);
    },

    unsubscribe(tenantId: TenantId, subscriptionId: string): { deleted: true; id: string } {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const safeSubId = assertNonEmptyString(subscriptionId, "subscriptionId");

      const res = db.run(
        `DELETE FROM webhook_subscriptions WHERE tenant_id = ? AND id = ?`,
        [safeTenant, safeSubId]
      );
      if (res.changes === 0) {
        throw new GatewayError("NOT_FOUND", "Webhook subscription not found");
      }
      return { deleted: true, id: safeSubId };
    },

    setEnabled(
      tenantId: TenantId,
      subscriptionId: string,
      enabled: boolean
    ): WebhookSubscription {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const safeSubId = assertNonEmptyString(subscriptionId, "subscriptionId");
      const now = clock.now();

      const res = db.run(
        `UPDATE webhook_subscriptions
         SET enabled = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ?`,
        [enabled ? 1 : 0, now, safeTenant, safeSubId]
      );
      if (res.changes === 0) {
        throw new GatewayError("NOT_FOUND", "Webhook subscription not found");
      }

      const updated = fetchRawSubscription(safeTenant, safeSubId);
      if (updated === undefined) {
        throw new GatewayError("NOT_FOUND", "Webhook subscription not found");
      }
      return mapSubscriptionRow(updated, true);
    },

    getSubscription(tenantId: TenantId, subscriptionId: string): WebhookSubscription | null {
      const row = fetchRawSubscription(tenantId, subscriptionId);
      return row === undefined ? null : mapSubscriptionRow(row, true);
    },

    listSubscriptions(
      tenantId: TenantId,
      opts: ListSubscriptionsOptions = {}
    ): WebhookSubscription[] {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const conditions = ["tenant_id = ?"];
      const params: SqlBinding[] = [safeTenant];
      if (opts.enabledOnly) {
        conditions.push("enabled = 1");
      }
      const rows = db.all<SubscriptionRow>(
        `SELECT * FROM webhook_subscriptions
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at DESC, id DESC`,
        params
      );
      return rows.map((row) => mapSubscriptionRow(row, true));
    },

    async verifySubscription(
      tenantId: TenantId,
      subscriptionId: string,
      sender: WebhookSender,
      opts?: { challenge?: string }
    ): Promise<WebhookChallengeResult> {
      const row = fetchRawSubscription(tenantId, subscriptionId);
      if (row === undefined) {
        throw new GatewayError("NOT_FOUND", "Webhook subscription not found");
      }
      const rawSubscription = mapSubscriptionRow(row, false);
      return sender.verifyEndpoint({
        tenantId,
        subscription: rawSubscription,
        challenge: opts?.challenge,
      });
    },

    publish(tenantId: TenantId, eventType: string, payload: JsonObject): WebhookOutboxEvent[] {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const safeEventType = assertNonEmptyString(eventType, "eventType");
      if (!isPlainJsonObject(payload)) {
        throw new GatewayError("BAD_REQUEST", "Webhook event payload must be a JSON object");
      }

      const now = clock.now();
      const payloadJson = JSON.stringify(payload);

      return db.transaction<WebhookOutboxEvent[]>(() => {
        const subs = db.all<SubscriptionRow>(
          `SELECT * FROM webhook_subscriptions
           WHERE tenant_id = ? AND enabled = 1
           ORDER BY created_at ASC, id ASC`,
          [safeTenant]
        );

        const created: WebhookOutboxEvent[] = [];
        for (const sub of subs) {
          const patterns = JSON.parse(String(sub.events)) as string[];
          if (!matchesEventPattern(patterns, safeEventType)) {
            continue;
          }

          const eventId = id();
          const subId = String(sub.id);
          db.run(
            `INSERT INTO webhook_outbox (
               tenant_id, id, subscription_id, event_type, payload,
               status, attempts, available_at, last_error, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, NULL, ?, ?)`,
            [safeTenant, eventId, subId, safeEventType, payloadJson, now, now, now]
          );

          created.push({
            tenantId: safeTenant,
            id: eventId,
            subscriptionId: subId,
            eventType: safeEventType,
            payload,
            status: "pending",
            attempts: 0,
            availableAt: now,
            lastError: null,
            createdAt: now,
            updatedAt: now,
          });
        }

        return created;
      });
    },

    listOutbox(tenantId: TenantId, opts: ListOutboxOptions = {}): WebhookOutboxEvent[] {
      const safeTenant = assertNonEmptyString(tenantId, "tenantId");
      const limit = opts.limit ?? 100;
      if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
        throw new GatewayError("BAD_REQUEST", "Outbox list limit must be between 1 and 500");
      }

      const conditions = ["tenant_id = ?"];
      const params: SqlBinding[] = [safeTenant];

      if (opts.status !== undefined) {
        conditions.push("status = ?");
        params.push(opts.status);
      }
      if (opts.subscriptionId !== undefined) {
        conditions.push("subscription_id = ?");
        params.push(opts.subscriptionId);
      }
      params.push(limit);

      const rows = db.all<OutboxRow>(
        `SELECT * FROM webhook_outbox
         WHERE ${conditions.join(" AND ")}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
        params
      );
      return rows.map(mapOutboxRow);
    },

    async deliverPending(
      sender: WebhookSender,
      opts: DeliverPendingOptions = {}
    ): Promise<OutboxDeliveryReport> {
      const limit = opts.limit ?? DEFAULT_DELIVER_BATCH_LIMIT;
      if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
        throw new GatewayError("BAD_REQUEST", "deliverPending limit must be between 1 and 500");
      }

      const fetchNow = clock.now();
      const whereParts = [
        "o.status IN ('pending', 'failed')",
        "o.available_at <= ?",
        "s.enabled = 1",
      ];
      const params: SqlBinding[] = [fetchNow];

      if (opts.tenantId !== undefined) {
        whereParts.push("o.tenant_id = ?");
        params.push(opts.tenantId);
      }
      params.push(limit);

      // Read due rows OUTSIDE any transaction so SQLite locks are never held during network I/O
      const dueRows = db.all<PendingJoinRow>(
        `SELECT
           o.tenant_id, o.id, o.subscription_id, o.event_type, o.payload,
           o.status, o.attempts, o.available_at, o.last_error, o.created_at, o.updated_at,
           s.url AS sub_url, s.events AS sub_events, s.secret_id AS sub_secret_id,
           s.enabled AS sub_enabled, s.created_at AS sub_created_at, s.updated_at AS sub_updated_at
         FROM webhook_outbox o
         JOIN webhook_subscriptions s
           ON s.tenant_id = o.tenant_id AND s.id = o.subscription_id
         WHERE ${whereParts.join(" AND ")}
         ORDER BY o.available_at ASC, o.created_at ASC, o.id ASC
         LIMIT ?`,
        params
      );

      let delivered = 0;
      let retrying = 0;
      let deadLettered = 0;
      const items: OutboxDeliveryItem[] = [];

      for (const row of dueRows) {
        const tenantId = String(row.tenant_id);
        const eventId = String(row.id);
        const subscriptionId = String(row.subscription_id);
        const eventType = String(row.event_type);
        const currentAttempts = Number(row.attempts);
        const payload = JSON.parse(String(row.payload)) as JsonObject;

        const subscription: WebhookSubscription = {
          tenantId,
          id: subscriptionId,
          url: String(row.sub_url),
          events: JSON.parse(String(row.sub_events)) as string[],
          secretId: String(row.sub_secret_id),
          enabled: Number(row.sub_enabled) === 1,
          createdAt: Number(row.sub_created_at),
          updatedAt: Number(row.sub_updated_at),
        };

        const sendRes = await sender.send({
          tenantId,
          subscription,
          eventId,
          eventType,
          payload,
        });

        const nextAttempts = currentAttempts + 1;
        const updateNow = clock.now();

        let nextStatus: OutboxStatus;
        if (sendRes.ok) {
          nextStatus = "delivered";
          db.transaction(() => {
            db.run(
              `UPDATE webhook_outbox
               SET status = 'delivered',
                   attempts = ?,
                   last_error = NULL,
                   updated_at = ?
               WHERE tenant_id = ? AND id = ?
                 AND status IN ('pending', 'failed')
                 AND attempts = ?`,
              [nextAttempts, updateNow, tenantId, eventId, currentAttempts]
            );
          });
          delivered += 1;
        } else if (nextAttempts >= maxAttempts) {
          nextStatus = "dead_letter";
          const errText = (sendRes.error ?? `HTTP ${sendRes.status}`).slice(0, 512);
          db.transaction(() => {
            db.run(
              `UPDATE webhook_outbox
               SET status = 'dead_letter',
                   attempts = ?,
                   last_error = ?,
                   updated_at = ?
               WHERE tenant_id = ? AND id = ?
                 AND status IN ('pending', 'failed')
                 AND attempts = ?`,
              [nextAttempts, errText, updateNow, tenantId, eventId, currentAttempts]
            );
          });
          deadLettered += 1;
        } else {
          nextStatus = "failed";
          const delayMs = computeBackoffMs(nextAttempts);
          const nextAvailableAt = updateNow + delayMs;
          const errText = (sendRes.error ?? `HTTP ${sendRes.status}`).slice(0, 512);
          db.transaction(() => {
            db.run(
              `UPDATE webhook_outbox
               SET status = 'failed',
                   attempts = ?,
                   available_at = ?,
                   last_error = ?,
                   updated_at = ?
               WHERE tenant_id = ? AND id = ?
                 AND status IN ('pending', 'failed')
                 AND attempts = ?`,
              [nextAttempts, nextAvailableAt, errText, updateNow, tenantId, eventId, currentAttempts]
            );
          });
          retrying += 1;
        }

        items.push({
          eventId,
          tenantId,
          subscriptionId,
          eventType,
          status: nextStatus,
          attempts: nextAttempts,
          maskedUrl: sendRes.maskedUrl,
          httpStatus: sendRes.status,
          ...(sendRes.error ? { error: sendRes.error } : {}),
        });
      }

      return {
        attempted: items.length,
        delivered,
        retrying,
        deadLettered,
        items,
      };
    },
  };
}
