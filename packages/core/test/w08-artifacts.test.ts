import { mkdtempSync, rmSync, symlinkSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  GatewayError,
  sha256Hex,
  type Clock,
  type Db,
} from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  ARTIFACT_INTENT_HEADER,
  ARTIFACT_URI_PREFIX,
  DEFAULT_ARTIFACT_MAX_BYTES,
  createArtifactGateway,
  createFilesystemStore,
  formatArtifactUri,
  inspectArtifactSafety,
  parseArtifactUri,
  signArtifactIntent,
  verifyArtifactIntent,
  type ArtifactGateway,
  type FilesystemArtifactStore,
} from "../src/artifacts/index.js";

function createTestClock(startMs = 1_760_000_000_000): Clock & { advance(ms: number): void } {
  let current = startMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

function createCounterId(prefix = "art"): () => string {
  let seq = 0;
  return () => {
    seq += 1;
    return `${prefix}-${String(seq).padStart(4, "0")}`;
  };
}

describe("W08 — Filesystem Artifact Gateway & Safety Inspection", () => {
  let db: Db;
  let clock: Clock & { advance(ms: number): void };
  let tempRoot: string;
  let artifactsDir: string;
  let store: FilesystemArtifactStore;
  let gateway: ArtifactGateway;
  const intentSecret = "artifact-intent-hmac-secret-key-2026";

  beforeEach(() => {
    db = createSqliteDb(":memory:");
    clock = createTestClock();
    ensureTenant(db, "tenant-a", "pro", clock.now());
    ensureTenant(db, "tenant-b", "free", clock.now());

    tempRoot = mkdtempSync(join(tmpdir(), "ags-w08-artifacts-"));
    artifactsDir = join(tempRoot, "artifacts");
    store = createFilesystemStore({ artifactsDir });
    gateway = createArtifactGateway({
      db,
      clock,
      id: createCounterId("art"),
      store,
      intentSecret,
      maxBytes: 1024 * 1024, // 1 MiB for fast oversize tests
      intentTtlMs: 60_000,
    });
  });

  afterEach(() => {
    db.close();
    rmSync(tempRoot, { recursive: true, force: true });
  });

  it("separates SQLite metadata (agentsea-mcp://gateway/artifacts/{id}) from raw bytes on disk and verifies integrity", async () => {
    expect(DEFAULT_ARTIFACT_MAX_BYTES).toBe(10 * 1024 * 1024);

    const payload = new TextEncoder().encode(JSON.stringify({ report: "quarterly", ok: true }));
    const digest = sha256Hex(payload);

    const record = await gateway.put({
      tenantId: "tenant-a",
      subject: "owner",
      filename: "report.json",
      mimeType: "application/json",
      bytes: payload,
      expectedSha256: digest,
    });

    expect(record.uri).toBe(`${ARTIFACT_URI_PREFIX}${record.id}`);
    expect(formatArtifactUri(record.id)).toBe(record.uri);
    expect(parseArtifactUri(record.uri)).toBe(record.id);
    expect(parseArtifactUri("agentsea-mcp://gateway/artifacts/../../etc/passwd")).toBeNull();
    expect(record.storageKey).toBe(`tenant-a/${record.id}`);
    expect(record.sha256).toBe(digest);
    expect(record.size).toBe(payload.byteLength);

    // Raw bytes are stored on disk under ${artifactsDir}/${tenantId}/${id}
    expect(await store.exists("tenant-a", record.id)).toBe(true);

    const fetched = await gateway.get("tenant-a", record.id);
    expect(Buffer.from(fetched.bytes).equals(Buffer.from(payload))).toBe(true);
    expect(fetched.record.uri).toBe(record.uri);

    // Detect silent on-disk tampering via SHA-256 verification on read
    const diskPath = store.resolveSafePath("tenant-a", record.id);
    writeFileSync(diskPath, Buffer.from('{"report":"tampered","ok":false}'));
    await expect(gateway.get("tenant-a", record.id)).rejects.toThrowError(GatewayError);

    // Delete removes metadata and disk bytes
    const deleted = await gateway.delete("tenant-a", record.id);
    expect(deleted).toEqual({ deleted: true, id: record.id });
    expect(await store.exists("tenant-a", record.id)).toBe(false);
    expect(() => gateway.getMetadata("tenant-a", record.id)).toThrowError(GatewayError);
  });

  it("signs/verifies short-lived Artifact-Intent headers, rejects expiry/tampering, and serves PUT/GET /api/v1/artifact-transfers/:id", async () => {
    const content = new TextEncoder().encode("id,metric\n1,99.5\n");
    const digest = sha256Hex(content);

    // Issue upload intent
    const uploadIntent = gateway.createIntent({
      tenantId: "tenant-a",
      artifactId: "art-transfer-1",
      action: "upload",
      expectedSha256: digest,
      filename: "metrics.csv",
      mimeType: "text/csv",
      ttlMs: 30_000,
    });
    expect(uploadIntent.headerName).toBe(ARTIFACT_INTENT_HEADER);
    expect(uploadIntent.transferPath).toBe("/api/v1/artifact-transfers/art-transfer-1");

    // Standalone verify works before expiry
    const claims = verifyArtifactIntent(uploadIntent.token, intentSecret, {
      tenantId: "tenant-a",
      artifactId: "art-transfer-1",
      action: "upload",
      nowMs: clock.now(),
    });
    expect(claims.expectedSha256).toBe(digest);

    // Tampered token rejected with 401
    try {
      verifyArtifactIntent(`${uploadIntent.token}tamper`, intentSecret, {
        tenantId: "tenant-a",
        artifactId: "art-transfer-1",
        action: "upload",
        nowMs: clock.now(),
      });
      expect.unreachable("Expected tampered token rejection");
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(401);
    }

    // Wrong action rejected with 401
    try {
      verifyArtifactIntent(uploadIntent.token, intentSecret, {
        tenantId: "tenant-a",
        artifactId: "art-transfer-1",
        action: "download",
        nowMs: clock.now(),
      });
      expect.unreachable("Expected wrong action rejection");
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(401);
    }

    // Missing Artifact-Intent header on PUT returns 401
    const missingHeaderRes = await gateway.handleTransferRequest(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-transfer-1", {
        method: "PUT",
        body: content,
        headers: { "content-type": "text/csv" },
      }),
      { tenantId: "tenant-a", subject: "owner" },
      "art-transfer-1"
    );
    expect(missingHeaderRes.status).toBe(401);

    // Valid PUT upload with Artifact-Intent succeeds with 201
    const putRes = await gateway.handleTransferRequest(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-transfer-1", {
        method: "PUT",
        body: content,
        headers: {
          "content-type": "text/csv",
          [ARTIFACT_INTENT_HEADER]: uploadIntent.token,
        },
      }),
      { tenantId: "tenant-a", subject: "owner" },
      "art-transfer-1"
    );
    expect(putRes.status).toBe(201);
    const putBody = (await putRes.json()) as { data: { id: string; uri: string; sha256: string } };
    expect(putBody.data.id).toBe("art-transfer-1");
    expect(putBody.data.uri).toBe("agentsea-mcp://gateway/artifacts/art-transfer-1");
    expect(putBody.data.sha256).toBe(digest);

    // Download intent works via GET /api/v1/artifact-transfers/:id
    const downloadIntent = gateway.createIntent({
      tenantId: "tenant-a",
      artifactId: "art-transfer-1",
      action: "download",
      ttlMs: 15_000,
    });

    const getRes = await gateway.handleTransferRequest(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-transfer-1", {
        method: "GET",
        headers: { [ARTIFACT_INTENT_HEADER]: downloadIntent.token },
      }),
      { tenantId: "tenant-a", subject: "owner" },
      "art-transfer-1"
    );
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(getRes.headers.get("x-artifact-sha256")).toBe(digest);
    expect(await getRes.text()).toBe("id,metric\n1,99.5\n");

    // Advance clock past intent expiry -> GET returns 401
    clock.advance(15_000);
    const expiredRes = await gateway.handleTransferRequest(
      new Request("https://mcp.agentsea.space/api/v1/artifact-transfers/art-transfer-1", {
        method: "GET",
        headers: { [ARTIFACT_INTENT_HEADER]: downloadIntent.token },
      }),
      { tenantId: "tenant-a", subject: "owner" },
      "art-transfer-1"
    );
    expect(expiredRes.status).toBe(401);
  });

  it("rejects SHA-256 digest mismatch (400) and oversize payloads (413) cleanly without leaving files on disk", async () => {
    const content = new TextEncoder().encode("hello agentsea");
    const wrongSha = sha256Hex("completely different data");

    try {
      await gateway.put({
        tenantId: "tenant-a",
        subject: "owner",
        artifactId: "art-bad-sha",
        filename: "note.txt",
        mimeType: "text/plain",
        bytes: content,
        expectedSha256: wrongSha,
      });
      expect.unreachable("Expected 400 BAD_REQUEST on SHA-256 mismatch");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(400);
    }
    expect(await store.exists("tenant-a", "art-bad-sha")).toBe(false);

    // Oversize payload (> 1 MiB configured in beforeEach) -> 413 PAYLOAD_TOO_LARGE
    const oversize = new Uint8Array(1024 * 1024 + 1);
    oversize.fill(0x41); // 'A'
    try {
      await gateway.put({
        tenantId: "tenant-a",
        subject: "owner",
        artifactId: "art-too-big",
        filename: "big.txt",
        mimeType: "text/plain",
        bytes: oversize,
      });
      expect.unreachable("Expected 413 PAYLOAD_TOO_LARGE");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(413);
      expect((err as GatewayError).code).toBe("payload_too_large");
    }
    expect(await store.exists("tenant-a", "art-too-big")).toBe(false);
  });

  it("blocks executables (ELF, Mach-O, PE/MZ, shebang) and active markup (HTML, SVG, <script>, javascript:, onerror=) with 400", async () => {
    const unsafeSamples: Array<{ name: string; filename: string; mimeType: string; bytes: Uint8Array }> = [
      {
        name: "ELF executable",
        filename: "payload.bin",
        mimeType: "application/octet-stream",
        bytes: new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
      },
      {
        name: "Mach-O 64-bit LE",
        filename: "tool.bin",
        mimeType: "application/octet-stream",
        bytes: new Uint8Array([0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01]),
      },
      {
        name: "Mach-O 64-bit BE",
        filename: "tool-be.bin",
        mimeType: "application/octet-stream",
        bytes: new Uint8Array([0xfe, 0xed, 0xfa, 0xcf, 0x00, 0x00, 0x00, 0x07]),
      },
      {
        name: "PE/MZ Windows executable",
        filename: "dropper.dat",
        mimeType: "application/octet-stream",
        bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),
      },
      {
        name: "Shebang script",
        filename: "run.txt",
        mimeType: "text/plain",
        bytes: new TextEncoder().encode("#!/usr/bin/env bash\necho pwned\n"),
      },
      {
        name: "HTML MIME type",
        filename: "page.txt",
        mimeType: "text/html; charset=utf-8",
        bytes: new TextEncoder().encode("plain text disguised as html"),
      },
      {
        name: "SVG MIME type",
        filename: "icon.dat",
        mimeType: "image/svg+xml",
        bytes: new TextEncoder().encode("plain bytes with svg mime"),
      },
      {
        name: "Embedded <script> tag",
        filename: "notes.txt",
        mimeType: "text/plain",
        bytes: new TextEncoder().encode("hello <script>alert(1)</script>"),
      },
      {
        name: "javascript: URI",
        filename: "links.md",
        mimeType: "text/markdown",
        bytes: new TextEncoder().encode("[click](javascript:alert(1))"),
      },
      {
        name: "Inline onerror= handler",
        filename: "snippet.txt",
        mimeType: "text/plain",
        bytes: new TextEncoder().encode('<img src="x" onerror=alert(1)>'),
      },
      {
        name: "Embedded <svg> markup",
        filename: "vector.txt",
        mimeType: "text/plain",
        bytes: new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>'),
      },
    ];

    for (const sample of unsafeSamples) {
      try {
        inspectArtifactSafety({
          filename: sample.filename,
          mimeType: sample.mimeType,
          bytes: sample.bytes,
        });
        expect.unreachable(`Expected inspectArtifactSafety to block: ${sample.name}`);
      } catch (err) {
        expect(err).toBeInstanceOf(GatewayError);
        expect((err as GatewayError).httpStatus).toBe(400);
      }

      // Gateway put() must also reject with 400 and never persist bytes
      await expect(
        gateway.put({
          tenantId: "tenant-a",
          subject: "owner",
          filename: sample.filename,
          mimeType: sample.mimeType,
          bytes: sample.bytes,
        })
      ).rejects.toMatchObject({ httpStatus: 400 });
    }

    // Benign files pass inspection cleanly
    expect(
      inspectArtifactSafety({
        filename: "doc.md",
        mimeType: "text/markdown",
        bytes: new TextEncoder().encode("# AgentSea Notes\n\nSafe markdown content.\n"),
      })
    ).toEqual({ safe: true });

    expect(
      inspectArtifactSafety({
        filename: "chart.png",
        mimeType: "image/png",
        bytes: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]),
      })
    ).toEqual({ safe: true });

    // Active markup padded beyond 256 KiB prefix is still detected and blocked
    const paddedScript = new TextEncoder().encode(
      `${" ".repeat(260 * 1024)}<script>alert("late")</script>`
    );
    expect(() =>
      inspectArtifactSafety({
        filename: "padded.txt",
        mimeType: "text/plain",
        bytes: paddedScript,
      })
    ).toThrowError(GatewayError);
  });

  it("blocks path traversal (../../etc/passwd, null bytes) and symlink escapes", async () => {
    const traversalIds = [
      "../../etc/passwd",
      "../tenant-b/secret",
      "nested/file",
      "win\\path",
      "null\0byte",
      "..",
      ".",
    ];

    for (const badId of traversalIds) {
      expect(() => store.resolveSafePath("tenant-a", badId)).toThrowError(GatewayError);
      expect(() => store.resolveSafePath(badId, "valid-id")).toThrowError(GatewayError);
      await expect(
        gateway.put({
          tenantId: "tenant-a",
          subject: "owner",
          artifactId: badId,
          filename: "safe.txt",
          mimeType: "text/plain",
          bytes: new TextEncoder().encode("test"),
        })
      ).rejects.toMatchObject({ httpStatus: 400 });
    }

    // Traversal in filename rejected too
    await expect(
      gateway.put({
        tenantId: "tenant-a",
        subject: "owner",
        filename: "../../etc/passwd",
        mimeType: "text/plain",
        bytes: new TextEncoder().encode("test"),
      })
    ).rejects.toMatchObject({ httpStatus: 400 });

    // Symlink file pointing outside tenant root must be rejected on read/write/delete/exists
    const outsideSecret = join(tempRoot, "outside-secret.txt");
    writeFileSync(outsideSecret, "TOP_SECRET_HOST_FILE");

    const tenantDir = join(artifactsDir, "tenant-a");
    mkdirSync(tenantDir, { recursive: true });
    symlinkSync(outsideSecret, join(tenantDir, "symlink-art"));

    await expect(store.read("tenant-a", "symlink-art")).rejects.toMatchObject({ httpStatus: 400 });
    await expect(
      store.write("tenant-a", "symlink-art", new TextEncoder().encode("overwrite"))
    ).rejects.toMatchObject({ httpStatus: 400 });
    await expect(store.delete("tenant-a", "symlink-art")).rejects.toMatchObject({
      httpStatus: 400,
    });

    // Symlinked tenant directory escaping artifactsDir must also be rejected
    const outsideDir = join(tempRoot, "outside-dir");
    mkdirSync(outsideDir, { recursive: true });
    symlinkSync(outsideDir, join(artifactsDir, "tenant-symlink"));
    await expect(
      store.write("tenant-symlink", "art-1", new TextEncoder().encode("hello"))
    ).rejects.toMatchObject({ httpStatus: 400 });
  });

  it("enforces strict cross-tenant artifact isolation (404)", async () => {
    const payload = new TextEncoder().encode("tenant-a private artifact");
    const created = await gateway.put({
      tenantId: "tenant-a",
      subject: "alice",
      filename: "private.txt",
      mimeType: "text/plain",
      bytes: payload,
    });

    // Tenant B metadata lookup -> 404
    try {
      gateway.getMetadata("tenant-b", created.id);
      expect.unreachable("Expected 404 NOT_FOUND for cross-tenant metadata");
    } catch (err) {
      expect(err).toBeInstanceOf(GatewayError);
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    // Tenant B byte download -> 404
    await expect(gateway.get("tenant-b", created.id)).rejects.toMatchObject({ httpStatus: 404 });

    // Tenant B delete -> 404 and Tenant A artifact remains intact
    await expect(gateway.delete("tenant-b", created.id)).rejects.toMatchObject({ httpStatus: 404 });
    expect((await gateway.get("tenant-a", created.id)).record.id).toBe(created.id);

    // Tenant B cannot mint a download intent for Tenant A's artifact -> 404
    try {
      gateway.createIntent({
        tenantId: "tenant-b",
        artifactId: created.id,
        action: "download",
      });
      expect.unreachable("Expected 404 NOT_FOUND for cross-tenant download intent");
    } catch (err) {
      expect((err as GatewayError).httpStatus).toBe(404);
    }

    // Even if Tenant B holds a signed download token scoped to tenant-b for that ID, GET transfer returns 404
    const tenantBToken = signArtifactIntent(
      {
        tenantId: "tenant-b",
        artifactId: created.id,
        action: "download",
        exp: clock.now() + 60_000,
      },
      intentSecret
    );
    const crossTenantGet = await gateway.handleTransferRequest(
      new Request(`https://mcp.agentsea.space/api/v1/artifact-transfers/${created.id}`, {
        method: "GET",
        headers: { [ARTIFACT_INTENT_HEADER]: tenantBToken },
      }),
      { tenantId: "tenant-b", subject: "bob" },
      created.id
    );
    expect(crossTenantGet.status).toBe(404);

    // And Tenant B cannot replay Tenant A's valid download intent -> 401
    const tenantAIntent = gateway.createIntent({
      tenantId: "tenant-a",
      artifactId: created.id,
      action: "download",
    });
    const replayedAcrossTenant = await gateway.handleTransferRequest(
      new Request(`https://mcp.agentsea.space/api/v1/artifact-transfers/${created.id}`, {
        method: "GET",
        headers: { [ARTIFACT_INTENT_HEADER]: tenantAIntent.token },
      }),
      { tenantId: "tenant-b", subject: "bob" },
      created.id
    );
    expect(replayedAcrossTenant.status).toBe(401);

    // Tenant B list does not expose Tenant A's artifacts
    expect(gateway.list("tenant-b").items).toHaveLength(0);
    expect(gateway.list("tenant-a").items).toHaveLength(1);
  });
});
