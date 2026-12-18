import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  GatewayError,
  type Clock,
  type Db,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  WEBHOOK_VERIFY_EVENT_TYPE,
  createOutbox,
  createWebhookSender,
  maskWebhookUrl,
  signStandardWebhook,
  verifyStandardWebhook,
  type SafeFetch,
  type WebhookOutbox,
} from "../src/events/index.js";

function createTestClock(startMs = 1_760_000_000_000): Clock & { advance(ms: number): void } {
  let current = startMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

function createCounterId(prefix = "evt"): () => string {
  let seq = 0;
  return () => {
    seq += 1;
    return `${prefix}-${String(seq).padStart(4, "0")}`;
  };
}

function seedVaultSecret(db: Db, tenantId: string, secretId: string, now: number): void {
  db.run(
    `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
     VALUES (?, ?, 'k1', 'enc:test-ciphertext', ?, ?)`,
    [tenantId, secretId, now, now]
  );
}

describe("W08 — Transactional Outbox & Standard Webhooks HMAC-SHA256", () => {
  let db: Db;
  let clock: Clock & { advance(ms: number): void };
  let outbox: WebhookOutbox;
  let secrets: Map<string, string>;

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    clock = createTestClock();
    ensureTenant(db, "tenant-a", "pro", clock.now());
    ensureTenant(db, "tenant-b", "free", clock.now());
    seedVaultSecret(db, "tenant-a", "sec-a1", clock.now());
    seedVaultSecret(db, "tenant-b", "sec-b1", clock.now());

    secrets = new Map<string, string>([
      ["tenant-a:sec-a1", "whsec_" + Buffer.from("super-secret-key-a-32-bytes-0001").toString("base64")],
      ["tenant-b:sec-b1", "plain-webhook-secret-b"],
    ]);

    outbox = createOutbox({
      db,
      clock,
      id: createCounterId("wh"),
      maxAttempts: 3,
      baseBackoffMs: 1_000,
      maxBackoffMs: 10_000,
    });
  });

  afterEach(() => {
    db.close();
  });

  it("masks webhook URLs to origin + /REDACTED and strips credentials, path, query, and hash", () => {
    expect(
      maskWebhookUrl("https://hooks.agentsea.space/v1/incoming/top-secret-token?auth=abc#frag")
    ).toBe("https://hooks.agentsea.space/REDACTED");

    expect(
      maskWebhookUrl("https://user:pass@receiver.example.com:8443/private/hook?key=secret")
    ).toBe("https://receiver.example.com:8443/REDACTED");

    expect(maskWebhookUrl("http://localhost:9000")).toBe("http://localhost:9000/REDACTED");

    expect(() => maskWebhookUrl("not-a-url")).toThrowError(GatewayError);
    expect(() => maskWebhookUrl("ftp://hooks.example.com/path")).toThrowError(GatewayError);
  });

  it("signs and verifies Standard Webhooks HMAC-SHA256 in constant time and rejects replays outside 5-minute window", () => {
    const rawKey = Buffer.from("standard-webhooks-signing-key-32");
    const whsec = `whsec_${rawKey.toString("base64")}`;
    const msgId = "msg_019b1234";
    const nowMs = clock.now();
    const timestampSec = Math.floor(nowMs / 1000);
    const body = JSON.stringify({ id: msgId, type: "tool.approved", data: { toolId: "t-1" } });

    const headers = signStandardWebhook(whsec, msgId, timestampSec, body);
    expect(headers["webhook-id"]).toBe(msgId);
    expect(headers["webhook-timestamp"]).toBe(String(timestampSec));

    // Independently verify exact Standard Webhooks formula: HMAC-SHA256(key, `${msgId}.${ts}.${body}`)
    const expectedSig =
      "v1," +
      createHmac("sha256", rawKey)
        .update(`${msgId}.${timestampSec}.${body}`, "utf8")
        .digest("base64");
    expect(headers["webhook-signature"]).toBe(expectedSig);

    // Valid verification within window
    const ok = verifyStandardWebhook({
      secret: whsec,
      headers,
      body,
      nowMs,
    });
    expect(ok).toEqual({ valid: true, msgId, timestampSec });

    // Supports rotated multi-signature header and Fetch Headers instance
    const rotatedHeaders = new Headers({
      "Webhook-Id": headers["webhook-id"],
      "Webhook-Timestamp": headers["webhook-timestamp"],
      "Webhook-Signature": `v1,aW52YWxpZHNpZ25hdHVyZQ== ${headers["webhook-signature"]}`,
    });
    expect(
      verifyStandardWebhook({ secret: whsec, headers: rotatedHeaders, body, nowMs }).valid
    ).toBe(true);

    // Tampered body -> invalid_signature
    const tampered = verifyStandardWebhook({
      secret: whsec,
      headers,
      body: body.replace("t-1", "t-2"),
      nowMs,
    });
    expect(tampered.valid).toBe(false);
    expect(tampered.reason).toBe("invalid_signature");

    // Wrong secret -> invalid_signature
    const wrongSecret = verifyStandardWebhook({
      secret: "wrong-secret",
      headers,
      body,
      nowMs,
    });
    expect(wrongSecret.valid).toBe(false);
    expect(wrongSecret.reason).toBe("invalid_signature");

    // Exactly at 5-minute (300s) boundary -> accepted
    expect(
      verifyStandardWebhook({
        secret: whsec,
        headers,
        body,
        nowMs: nowMs + 300_000,
      }).valid
    ).toBe(true);

    // Replay 301 seconds old -> rejected with timestamp_out_of_window
    const replayed = verifyStandardWebhook({
      secret: whsec,
      headers,
      body,
      nowMs: nowMs + 301_000,
    });
    expect(replayed.valid).toBe(false);
    expect(replayed.reason).toBe("timestamp_out_of_window");

    // Future timestamp >300s ahead -> rejected with timestamp_out_of_window
    const future = verifyStandardWebhook({
      secret: whsec,
      headers,
      body,
      nowMs: nowMs - 301_000,
    });
    expect(future.valid).toBe(false);
    expect(future.reason).toBe("timestamp_out_of_window");
  });

  it("masks URLs in subscribe/listSubscriptions and enforces tenant isolation", () => {
    const subA = outbox.subscribe({
      tenantId: "tenant-a",
      url: "https://hooks.customer-a.example/ingest/secret-path-999?token=xyz",
      events: ["tool.*", "job.succeeded"],
      secretId: "sec-a1",
    });

    expect(subA.url).toBe("https://hooks.customer-a.example/REDACTED");

    const listA = outbox.listSubscriptions("tenant-a");
    expect(listA).toHaveLength(1);
    expect(listA[0].url).toBe("https://hooks.customer-a.example/REDACTED");
    expect(listA[0].url).not.toContain("secret-path-999");
    expect(listA[0].url).not.toContain("token=xyz");

    // Tenant B cannot see or unsubscribe Tenant A's subscription
    expect(outbox.listSubscriptions("tenant-b")).toHaveLength(0);
    expect(outbox.getSubscription("tenant-b", subA.id)).toBeNull();
    try {
      outbox.unsubscribe("tenant-b", subA.id);
      expect.unreachable("Expected 404 NOT_FOUND for cross-tenant unsubscribe");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    // Tenant A can unsubscribe cleanly
    expect(outbox.unsubscribe("tenant-a", subA.id)).toEqual({ deleted: true, id: subA.id });
    expect(outbox.listSubscriptions("tenant-a")).toHaveLength(0);
  });

  it("delivers signed MCP events via transactional outbox and supports webhook.verify challenge echo", async () => {
    const realUrl = "https://receiver.agentsea.space/hooks/private-987?apiKey=secret";
    const sub = outbox.subscribe({
      tenantId: "tenant-a",
      url: realUrl,
      events: ["tool.*"],
      secretId: "sec-a1",
    });

    const receivedCalls: Array<{
      url: string;
      headers: Record<string, string>;
      body: string;
    }> = [];

    const safeFetch: SafeFetch = async (url, init) => {
      receivedCalls.push({ url, headers: init.headers, body: init.body });
      const parsed = JSON.parse(init.body) as { type: string; data: { challenge?: string } };
      if (parsed.type === WEBHOOK_VERIFY_EVENT_TYPE) {
        return new Response(JSON.stringify({ challenge: parsed.data.challenge }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const sender = createWebhookSender({
      safeFetch,
      getSecret: async (tenantId, secretId) => {
        const val = secrets.get(`${tenantId}:${secretId}`);
        if (!val) {
          throw new Error("secret not found");
        }
        return val;
      },
      clock,
      id: createCounterId("verify"),
    });

    // 1. Verification challenge echo succeeds
    const challengeRes = await outbox.verifySubscription("tenant-a", sub.id, sender, {
      challenge: "chal_test_12345",
    });
    expect(challengeRes.verified).toBe(true);
    expect(challengeRes.status).toBe(200);
    expect(challengeRes.maskedUrl).toBe("https://receiver.agentsea.space/REDACTED");

    // Verify challenge request itself was signed with valid Standard Webhooks HMAC-SHA256
    const verifyReq = receivedCalls[0];
    expect(verifyReq.url).toBe(realUrl);
    const verifySig = verifyStandardWebhook({
      secret: secrets.get("tenant-a:sec-a1")!,
      headers: verifyReq.headers,
      body: verifyReq.body,
      nowMs: clock.now(),
    });
    expect(verifySig.valid).toBe(true);

    // 2. Verification challenge fails if endpoint echoes wrong challenge
    const badSender = createWebhookSender({
      safeFetch: async () =>
        new Response(JSON.stringify({ challenge: "wrong-echo" }), { status: 200 }),
      getSecret: async (t, s) => secrets.get(`${t}:${s}`)!,
      clock,
    });
    const badVerify = await outbox.verifySubscription("tenant-a", sub.id, badSender, {
      challenge: "expected-echo",
    });
    expect(badVerify.verified).toBe(false);
    expect(badVerify.error).toContain("mismatch");

    // 3. Atomic transactional publish + deliverPending
    const published = outbox.publish("tenant-a", "tool.quarantined", {
      toolId: "tool-1",
      reason: "digest_changed",
    });
    expect(published).toHaveLength(1);
    expect(published[0].status).toBe("pending");

    // Non-matching event is not queued
    expect(outbox.publish("tenant-a", "job.succeeded", { jobId: "j-1" })).toHaveLength(0);

    const report = await outbox.deliverPending(sender);
    expect(report.attempted).toBe(1);
    expect(report.delivered).toBe(1);
    expect(report.retrying).toBe(0);
    expect(report.deadLettered).toBe(0);
    expect(report.items[0].maskedUrl).toBe("https://receiver.agentsea.space/REDACTED");

    // Verify receiver got authentic HMAC signature
    const eventCall = receivedCalls[1];
    const sigCheck = verifyStandardWebhook({
      secret: secrets.get("tenant-a:sec-a1")!,
      headers: eventCall.headers,
      body: eventCall.body,
      nowMs: clock.now(),
    });
    expect(sigCheck.valid).toBe(true);

    const rows = outbox.listOutbox("tenant-a", { status: "delivered" });
    expect(rows).toHaveLength(1);
    expect(rows[0].attempts).toBe(1);
  });

  it("retries failed deliveries with exponential backoff and transitions to dead_letter after max retries", async () => {
    const secretUrl = "https://down.example.com/secret/endpoint?token=leak-me-not";
    outbox.subscribe({
      tenantId: "tenant-a",
      url: secretUrl,
      events: ["*"],
      secretId: "sec-a1",
    });

    outbox.publish("tenant-a", "approval.requested", { approvalId: "apr-1" });

    let attempts = 0;
    const failingSender = createWebhookSender({
      safeFetch: async () => {
        attempts += 1;
        return new Response("upstream down", { status: 503 });
      },
      getSecret: async (t, s) => secrets.get(`${t}:${s}`)!,
      clock,
    });

    // Attempt 1 -> failed, scheduled for retry in 1000ms
    const r1 = await outbox.deliverPending(failingSender);
    expect(r1.attempted).toBe(1);
    expect(r1.retrying).toBe(1);
    expect(r1.deadLettered).toBe(0);
    expect(r1.items[0].status).toBe("failed");
    expect(r1.items[0].error).not.toContain("leak-me-not");
    expect(r1.items[0].error).toContain("/REDACTED");

    // Before backoff expires -> 0 attempted
    clock.advance(999);
    const rEarly = await outbox.deliverPending(failingSender);
    expect(rEarly.attempted).toBe(0);

    // Attempt 2 -> failed, scheduled for retry in 2000ms
    clock.advance(1);
    const r2 = await outbox.deliverPending(failingSender);
    expect(r2.attempted).toBe(1);
    expect(r2.retrying).toBe(1);
    expect(r2.items[0].attempts).toBe(2);

    clock.advance(1_999);
    expect((await outbox.deliverPending(failingSender)).attempted).toBe(0);

    // Attempt 3 (maxAttempts = 3) -> transitions to dead_letter
    clock.advance(1);
    const r3 = await outbox.deliverPending(failingSender);
    expect(r3.attempted).toBe(1);
    expect(r3.retrying).toBe(0);
    expect(r3.deadLettered).toBe(1);
    expect(r3.items[0].status).toBe("dead_letter");
    expect(r3.items[0].attempts).toBe(3);

    // Dead-letter events are never retried automatically
    clock.advance(600_000);
    const r4 = await outbox.deliverPending(failingSender);
    expect(r4.attempted).toBe(0);
    expect(attempts).toBe(3);

    const deadRows = outbox.listOutbox("tenant-a", { status: "dead_letter" });
    expect(deadRows).toHaveLength(1);
    expect(deadRows[0].lastError).not.toContain("leak-me-not");
  });

  it("rolls back outbox events when an enclosing SQLite transaction rolls back", () => {
    outbox.subscribe({
      tenantId: "tenant-a",
      url: "https://hooks.example.com/events",
      events: ["*"],
      secretId: "sec-a1",
    });

    expect(() => {
      db.transaction(() => {
        outbox.publish("tenant-a", "skill.updated", { skillId: "s-1" });
        throw new Error("simulated domain rollback");
      });
    }).toThrow("simulated domain rollback");

    expect(outbox.listOutbox("tenant-a")).toHaveLength(0);
  });
});
