/**
 * Standard Webhooks HMAC-SHA256 signing, constant-time verification with 5-minute
 * replay tolerance, `/REDACTED` URL masking, and injectable webhook sender with
 * `webhook.verify` challenge echo support.
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  GatewayError,
  createUuidV7,
  defaultClock,
  type Clock,
  type IdGenerator,
  type JsonObject,
  type TenantId,
  type WebhookSubscription,
} from "../contracts.js";

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300; // 5 minutes
export const DEFAULT_WEBHOOK_TIMEOUT_MS = 10_000;
export const WEBHOOK_VERIFY_EVENT_TYPE = "webhook.verify";

export interface StandardWebhookHeaders {
  "webhook-id": string;
  "webhook-timestamp": string;
  "webhook-signature": string;
}

export interface VerifyStandardWebhookInput {
  secret: string | Uint8Array;
  headers: StandardWebhookHeaders | Headers | Readonly<Record<string, string | undefined>>;
  body: string;
  nowMs?: number;
  toleranceSeconds?: number;
}

export type WebhookVerificationFailureReason =
  | "missing_headers"
  | "invalid_timestamp"
  | "timestamp_out_of_window"
  | "invalid_signature";

export interface WebhookVerificationResult {
  valid: boolean;
  reason?: WebhookVerificationFailureReason;
  msgId?: string;
  timestampSec?: number;
}

export type SafeFetch = (
  url: string,
  init: {
    method: "POST";
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  }
) => Promise<Response>;

export interface WebhookSenderPorts {
  safeFetch: SafeFetch;
  getSecret: (tenantId: TenantId, secretId: string) => Promise<string | Uint8Array>;
  clock?: Clock;
  id?: IdGenerator;
  timeoutMs?: number;
  userAgent?: string;
}

export interface WebhookSendInput {
  tenantId: TenantId;
  subscription: WebhookSubscription;
  eventId: string;
  eventType: string;
  payload: JsonObject;
}

export interface WebhookSendResult {
  ok: boolean;
  status: number;
  maskedUrl: string;
  msgId: string;
  timestampSec: number;
  responseBody?: string;
  error?: string;
}

export interface WebhookVerifyEndpointInput {
  tenantId: TenantId;
  subscription: WebhookSubscription;
  challenge?: string;
}

export interface WebhookChallengeResult {
  verified: boolean;
  status: number;
  maskedUrl: string;
  challenge: string;
  msgId: string;
  error?: string;
}

export interface WebhookSender {
  send(input: WebhookSendInput): Promise<WebhookSendResult>;
  verifyEndpoint(input: WebhookVerifyEndpointInput): Promise<WebhookChallengeResult>;
}

/**
 * Mask a webhook URL for safe logs and API responses:
 * preserves scheme + host (+ non-default port) and replaces path/query/hash
 * with `/REDACTED`, stripping any embedded userinfo credentials.
 */
export function maskWebhookUrl(url: string): string {
  if (typeof url !== "string" || url.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Webhook URL must be a non-empty string");
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new GatewayError("BAD_REQUEST", "Invalid webhook URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new GatewayError("BAD_REQUEST", "Webhook URL must use http or https protocol");
  }
  if (!parsed.origin || parsed.origin === "null") {
    throw new GatewayError("BAD_REQUEST", "Webhook URL must have a valid origin");
  }
  return `${parsed.origin}/REDACTED`;
}

function decodeWebhookSecret(secret: string | Uint8Array): Buffer {
  if (secret instanceof Uint8Array) {
    if (secret.byteLength === 0) {
      throw new GatewayError("BAD_REQUEST", "Webhook secret must not be empty");
    }
    return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
  }
  if (typeof secret !== "string" || secret.length === 0) {
    throw new GatewayError("BAD_REQUEST", "Webhook secret must not be empty");
  }
  if (secret.startsWith("whsec_")) {
    const raw = Buffer.from(secret.slice("whsec_".length), "base64");
    if (raw.byteLength === 0) {
      throw new GatewayError("BAD_REQUEST", "Webhook whsec_ secret payload is empty");
    }
    return raw;
  }
  return Buffer.from(secret, "utf8");
}

function computeSignatureBase64(
  keyBytes: Buffer,
  msgId: string,
  timestampStr: string,
  body: string
): string {
  return createHmac("sha256", keyBytes)
    .update(`${msgId}.${timestampStr}.${body}`, "utf8")
    .digest("base64");
}

/**
 * Compute Standard Webhooks HMAC-SHA256 signature (`v1,<base64>`) over
 * `${msgId}.${timestampSec}.${body}` and emit standard headers.
 */
export function signStandardWebhook(
  secret: string | Uint8Array,
  msgId: string,
  timestampSec: number,
  body: string
): StandardWebhookHeaders {
  if (typeof msgId !== "string" || msgId.trim().length === 0) {
    throw new GatewayError("BAD_REQUEST", "Webhook msgId must be a non-empty string");
  }
  if (typeof timestampSec !== "number" || !Number.isFinite(timestampSec) || timestampSec < 0) {
    throw new GatewayError("BAD_REQUEST", "Webhook timestampSec must be a non-negative number");
  }
  if (typeof body !== "string") {
    throw new GatewayError("BAD_REQUEST", "Webhook body must be a string");
  }

  const keyBytes = decodeWebhookSecret(secret);
  const tsStr = String(Math.trunc(timestampSec));
  const macBase64 = computeSignatureBase64(keyBytes, msgId, tsStr, body);

  return {
    "webhook-id": msgId,
    "webhook-timestamp": tsStr,
    "webhook-signature": `v1,${macBase64}`,
  };
}

function readHeaderCaseInsensitive(
  headers: StandardWebhookHeaders | Headers | Readonly<Record<string, string | undefined>>,
  name: string
): string | undefined {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const val = headers.get(name);
    return val === null ? undefined : val;
  }
  const target = name.toLowerCase();
  const record = headers as Readonly<Record<string, string | undefined>>;
  for (const key of Object.keys(record)) {
    if (key.toLowerCase() === target) {
      return record[key];
    }
  }
  return undefined;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Verify Standard Webhooks HMAC-SHA256 headers in constant time with a
 * 5-minute replay tolerance window (configurable via `toleranceSeconds`).
 */
export function verifyStandardWebhook(
  input: VerifyStandardWebhookInput
): WebhookVerificationResult {
  const msgId = readHeaderCaseInsensitive(input.headers, "webhook-id")?.trim();
  const tsRaw = readHeaderCaseInsensitive(input.headers, "webhook-timestamp")?.trim();
  const sigHeader = readHeaderCaseInsensitive(input.headers, "webhook-signature")?.trim();

  if (!msgId || !tsRaw || !sigHeader) {
    return { valid: false, reason: "missing_headers" };
  }

  if (!/^\d+$/.test(tsRaw)) {
    return { valid: false, reason: "invalid_timestamp", msgId };
  }

  const timestampSec = Number(tsRaw);
  if (!Number.isSafeInteger(timestampSec)) {
    return { valid: false, reason: "invalid_timestamp", msgId };
  }

  const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1000);
  const tolerance = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (Math.abs(nowSec - timestampSec) > tolerance) {
    return {
      valid: false,
      reason: "timestamp_out_of_window",
      msgId,
      timestampSec,
    };
  }

  const keyBytes = decodeWebhookSecret(input.secret);
  const expectedMac = computeSignatureBase64(keyBytes, msgId, tsRaw, input.body);

  const candidates = sigHeader.split(/\s+/);
  let matched = false;
  for (const candidate of candidates) {
    const commaIdx = candidate.indexOf(",");
    if (commaIdx <= 0) {
      continue;
    }
    const version = candidate.slice(0, commaIdx);
    const providedMac = candidate.slice(commaIdx + 1);
    if (version !== "v1" || providedMac.length === 0) {
      continue;
    }
    if (constantTimeStringEqual(providedMac, expectedMac)) {
      matched = true;
    }
  }

  if (!matched) {
    return {
      valid: false,
      reason: "invalid_signature",
      msgId,
      timestampSec,
    };
  }

  return {
    valid: true,
    msgId,
    timestampSec,
  };
}

function sanitizeErrorMessage(raw: string, rawUrl: string, maskedUrl: string): string {
  let sanitized = rawUrl.length > 0 ? raw.split(rawUrl).join(maskedUrl) : raw;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.pathname.length > 1) {
      sanitized = sanitized.split(parsed.pathname).join("/REDACTED");
    }
    if (parsed.search.length > 1) {
      sanitized = sanitized.split(parsed.search).join("");
    }
  } catch {
    // ignore unparseable rawUrl
  }
  return sanitized.slice(0, 512);
}

async function readBoundedText(response: Response, maxChars: number = 2048): Promise<string> {
  try {
    const text = await response.text();
    return text.length > maxChars ? text.slice(0, maxChars) : text;
  } catch {
    return "";
  }
}

export function createWebhookSender(ports: WebhookSenderPorts): WebhookSender {
  const clock = ports.clock ?? defaultClock;
  const idGen = ports.id ?? (() => createUuidV7(clock.now()));
  const timeoutMs = ports.timeoutMs ?? DEFAULT_WEBHOOK_TIMEOUT_MS;
  const userAgent = ports.userAgent ?? "AgentSea-MCP-Gateway/1.0";

  async function send(input: WebhookSendInput): Promise<WebhookSendResult> {
    const maskedUrl = maskWebhookUrl(input.subscription.url);
    const nowMs = clock.now();
    const timestampSec = Math.floor(nowMs / 1000);
    const msgId = input.eventId;

    let secret: string | Uint8Array;
    try {
      secret = await ports.getSecret(input.tenantId, input.subscription.secretId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: 0,
        maskedUrl,
        msgId,
        timestampSec,
        error: sanitizeErrorMessage(`Secret retrieval failed: ${msg}`, input.subscription.url, maskedUrl),
      };
    }

    const body = JSON.stringify({
      id: msgId,
      type: input.eventType,
      tenantId: input.tenantId,
      timestamp: nowMs,
      data: input.payload,
    });

    const sigHeaders = signStandardWebhook(secret, msgId, timestampSec, body);
    const headers: Record<string, string> = {
      "content-type": "application/json; charset=utf-8",
      "user-agent": userAgent,
      "webhook-id": sigHeaders["webhook-id"],
      "webhook-timestamp": sigHeaders["webhook-timestamp"],
      "webhook-signature": sigHeaders["webhook-signature"],
    };

    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => {
      controller.abort(new Error(`Webhook delivery timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    try {
      const response = await ports.safeFetch(input.subscription.url, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      });

      const responseBody = await readBoundedText(response);
      if (response.ok) {
        return {
          ok: true,
          status: response.status,
          maskedUrl,
          msgId,
          timestampSec,
          responseBody,
        };
      }

      return {
        ok: false,
        status: response.status,
        maskedUrl,
        msgId,
        timestampSec,
        responseBody,
        error: `Webhook endpoint ${maskedUrl} responded with HTTP ${response.status}`,
      };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        status: 0,
        maskedUrl,
        msgId,
        timestampSec,
        error: sanitizeErrorMessage(rawMsg, input.subscription.url, maskedUrl),
      };
    } finally {
      clearTimeout(timeoutHandle);
    }
  }

  return {
    send,

    async verifyEndpoint(input: WebhookVerifyEndpointInput): Promise<WebhookChallengeResult> {
      const challenge = input.challenge ?? randomBytes(24).toString("base64url");
      const msgId = idGen();
      const sendRes = await send({
        tenantId: input.tenantId,
        subscription: input.subscription,
        eventId: msgId,
        eventType: WEBHOOK_VERIFY_EVENT_TYPE,
        payload: { challenge },
      });

      if (!sendRes.ok) {
        return {
          verified: false,
          status: sendRes.status,
          maskedUrl: sendRes.maskedUrl,
          challenge,
          msgId,
          error: sendRes.error ?? `Verification request failed with HTTP ${sendRes.status}`,
        };
      }

      let echoed: unknown;
      try {
        const parsed = JSON.parse(sendRes.responseBody ?? "") as unknown;
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
          echoed = (parsed as Record<string, unknown>).challenge;
        }
      } catch {
        return {
          verified: false,
          status: sendRes.status,
          maskedUrl: sendRes.maskedUrl,
          challenge,
          msgId,
          error: "Verification response body is not valid JSON",
        };
      }

      if (typeof echoed !== "string" || !constantTimeStringEqual(echoed, challenge)) {
        return {
          verified: false,
          status: sendRes.status,
          maskedUrl: sendRes.maskedUrl,
          challenge,
          msgId,
          error: "Verification challenge mismatch",
        };
      }

      return {
        verified: true,
        status: sendRes.status,
        maskedUrl: sendRes.maskedUrl,
        challenge,
        msgId,
      };
    },
  };
}
