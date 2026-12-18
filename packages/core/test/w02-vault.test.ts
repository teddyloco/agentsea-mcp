import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { GatewayError, type Clock } from "../src/contracts.js";
import { createSqliteDb, ensureTenant } from "../src/store/sqlite.js";
import {
  createVault,
  createVaultRepository,
  VaultAuthenticationError,
} from "../src/security/index.js";

function hexKey(): string {
  return randomBytes(32).toString("hex");
}

function base64Key(): string {
  return randomBytes(32).toString("base64");
}

function makeFixedClock(startMs = 1_760_000_000_000): Clock & { advance(ms: number): void } {
  let current = startMs;
  return {
    now: () => current,
    advance(ms: number) {
      current += ms;
    },
  };
}

describe("W02 Vault — AES-256-GCM keyring & tenant-scoped repository", () => {
  it("encrypts and decrypts strings and binary payloads with both hex and base64 32-byte keys", async () => {
    const vault = createVault({
      activeKeyId: "k1",
      keys: [
        { keyId: "k1", keyMaterial: hexKey() },
        { keyId: "k2", keyMaterial: base64Key() },
      ],
    });

    expect(vault.activeKeyId).toBe("k1");
    expect(vault.keyIds).toEqual(["k1", "k2"]);

    const sealedStr = await vault.sealString("super-secret-token-🚀", "tenant-a:sec-1");
    expect(sealedStr.keyId).toBe("k1");
    expect(sealedStr.ciphertext).not.toContain("super-secret-token");
    expect(await vault.openString(sealedStr.keyId, sealedStr.ciphertext, "tenant-a:sec-1")).toBe(
      "super-secret-token-🚀"
    );

    const rawBytes = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);
    const sealedBytes = await vault.seal(rawBytes, "tenant-a:bin-1");
    const openedBytes = await vault.open(sealedBytes.keyId, sealedBytes.ciphertext, "tenant-a:bin-1");
    expect(Array.from(openedBytes)).toEqual(Array.from(rawBytes));

    // Empty plaintext round-trips cleanly
    const sealedEmpty = await vault.sealString("", "tenant-a:empty");
    expect(await vault.openString(sealedEmpty.keyId, sealedEmpty.ciphertext, "tenant-a:empty")).toBe(
      ""
    );
  });

  it("generates a cryptographically unique 96-bit (12-byte) IV and 128-bit (16-byte) auth tag on every seal()", async () => {
    const vault = createVault({
      activeKeyId: "k1",
      keys: [{ keyId: "k1", keyMaterial: hexKey() }],
    });

    const ivs = new Set<string>();
    const ciphertexts = new Set<string>();

    for (let i = 0; i < 64; i += 1) {
      const sealed = await vault.sealString("identical-secret", "tenant-a:same");
      const parts = sealed.ciphertext.split(".");
      expect(parts).toHaveLength(4);
      expect(parts[0]).toBe("v1");
      expect(Buffer.from(parts[1], "base64url").length).toBe(12); // 96-bit IV
      expect(Buffer.from(parts[2], "base64url").length).toBe(16); // 128-bit auth tag
      ivs.add(parts[1]);
      ciphertexts.add(sealed.ciphertext);
    }

    expect(ivs.size).toBe(64);
    expect(ciphertexts.size).toBe(64);
  });

  it("supports seamless key rotation: opens old key ciphertexts and reencrypts onto activeKeyId", async () => {
    const k1Material = hexKey();
    const k2Material = base64Key();

    const vaultV1 = createVault({
      activeKeyId: "k1",
      keys: [{ keyId: "k1", keyMaterial: k1Material }],
    });

    const sealedV1 = await vaultV1.sealString("upstream-bearer-xyz", "tenant-a:conn-1");
    expect(sealedV1.keyId).toBe("k1");

    const vaultV2 = createVault({
      activeKeyId: "k2",
      keys: [
        { keyId: "k1", keyMaterial: k1Material },
        { keyId: "k2", keyMaterial: k2Material },
      ],
    });

    // Old keyId still decrypts seamlessly during rotation window
    expect(await vaultV2.openString(sealedV1.keyId, sealedV1.ciphertext, "tenant-a:conn-1")).toBe(
      "upstream-bearer-xyz"
    );

    // reencrypt moves ciphertext onto active key k2 with a brand-new IV
    const rotated = await vaultV2.reencrypt(sealedV1.keyId, sealedV1.ciphertext, "tenant-a:conn-1");
    expect(rotated.keyId).toBe("k2");
    expect(rotated.ciphertext).not.toBe(sealedV1.ciphertext);
    expect(await vaultV2.openString(rotated.keyId, rotated.ciphertext, "tenant-a:conn-1")).toBe(
      "upstream-bearer-xyz"
    );

    // After decommissioning k1, rotated ciphertext still opens with k2-only keyring
    const vaultV2Only = createVault({
      activeKeyId: "k2",
      keys: [{ keyId: "k2", keyMaterial: k2Material }],
    });
    expect(
      await vaultV2Only.openString(rotated.keyId, rotated.ciphertext, "tenant-a:conn-1")
    ).toBe("upstream-bearer-xyz");
    await expect(
      vaultV2Only.openString(sealedV1.keyId, sealedV1.ciphertext, "tenant-a:conn-1")
    ).rejects.toThrow(VaultAuthenticationError);
  });

  it("rejects tampered ciphertext, wrong auth tag, wrong IV, wrong AAD, and malformed envelopes", async () => {
    const vault = createVault({
      activeKeyId: "k1",
      keys: [
        { keyId: "k1", keyMaterial: hexKey() },
        { keyId: "k2", keyMaterial: hexKey() },
      ],
    });

    const sealed = await vault.sealString("sensitive-api-key-999", "tenant-a:secret-1");
    const [ver, ivSeg, tagSeg, payloadSeg] = sealed.ciphertext.split(".");

    const flipFirstBit = (b64url: string): string => {
      const buf = Buffer.from(b64url, "base64url");
      buf[0] ^= 0x01;
      return buf.toString("base64url");
    };

    const tamperedPayload = [ver, ivSeg, tagSeg, flipFirstBit(payloadSeg)].join(".");
    const tamperedTag = [ver, ivSeg, flipFirstBit(tagSeg), payloadSeg].join(".");
    const tamperedIv = [ver, flipFirstBit(ivSeg), tagSeg, payloadSeg].join(".");
    const wrongVersion = ["v2", ivSeg, tagSeg, payloadSeg].join(".");
    const shortIv = [ver, randomBytes(8).toString("base64url"), tagSeg, payloadSeg].join(".");
    const shortTag = [ver, ivSeg, randomBytes(12).toString("base64url"), payloadSeg].join(".");

    await expect(vault.openString("k1", tamperedPayload, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", tamperedTag, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", tamperedIv, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", sealed.ciphertext, "tenant-b:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", sealed.ciphertext, "tenant-a:secret-2")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k2", sealed.ciphertext, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", wrongVersion, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", shortIv, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", shortTag, "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
    await expect(vault.openString("k1", "not-a-valid-envelope", "tenant-a:secret-1")).rejects.toThrow(
      VaultAuthenticationError
    );
  });

  it("rejects invalid vault keyring configurations and empty AAD", async () => {
    expect(() => createVault({ activeKeyId: "k1", keys: [] })).toThrow(GatewayError);
    expect(() =>
      createVault({
        activeKeyId: "missing",
        keys: [{ keyId: "k1", keyMaterial: hexKey() }],
      })
    ).toThrow(GatewayError);
    expect(() =>
      createVault({
        activeKeyId: "k1",
        keys: [{ keyId: "k1", keyMaterial: "too-short" }],
      })
    ).toThrow(GatewayError);
    expect(() =>
      createVault({
        activeKeyId: "k1",
        keys: [
          { keyId: "k1", keyMaterial: hexKey() },
          { keyId: "k1", keyMaterial: hexKey() },
        ],
      })
    ).toThrow(GatewayError);

    const vault = createVault({
      activeKeyId: "k1",
      keys: [{ keyId: "k1", keyMaterial: hexKey() }],
    });
    await expect(vault.sealString("data", "")).rejects.toThrow(GatewayError);
  });

  it("enforces strict tenant isolation, AAD binding, CRUD, and rotation on SQLite vault_secrets", async () => {
    const db = createSqliteDb(":memory:");
    const clock = makeFixedClock(1_760_000_000_000);
    const k1 = hexKey();
    const k2 = base64Key();

    ensureTenant(db, "tenant-a", "pro", clock.now());
    ensureTenant(db, "tenant-b", "free", clock.now());

    const vaultV1 = createVault({
      activeKeyId: "k1",
      keys: [{ keyId: "k1", keyMaterial: k1 }],
    });
    const repoV1 = createVaultRepository({
      db,
      clock,
      id: () => "unused",
      vault: vaultV1,
    });

    const meta1 = await repoV1.putSecret("tenant-a", "upstream-1", "tok_live_alpha");
    expect(meta1).toEqual({
      tenantId: "tenant-a",
      id: "upstream-1",
      keyId: "k1",
      createdAt: 1_760_000_000_000,
      updatedAt: 1_760_000_000_000,
    });

    await repoV1.putSecret("tenant-a", "webhook-1", "whsec_alpha_123");
    await repoV1.putSecret("tenant-b", "upstream-1", "tok_live_beta");

    // Plaintext must never appear in raw SQLite storage
    const rawRow = db.get<{ ciphertext: string; key_id: string }>(
      `SELECT ciphertext, key_id FROM vault_secrets WHERE tenant_id = ? AND id = ?`,
      ["tenant-a", "upstream-1"]
    );
    expect(rawRow).toBeDefined();
    expect(rawRow?.key_id).toBe("k1");
    expect(rawRow?.ciphertext).not.toContain("tok_live_alpha");

    // Tenant A reads its own secret; Tenant B reads its own secret
    expect(await repoV1.getSecret("tenant-a", "upstream-1")).toBe("tok_live_alpha");
    expect(await repoV1.getSecret("tenant-b", "upstream-1")).toBe("tok_live_beta");

    // Cross-tenant lookup throws GatewayError(NOT_FOUND) and never decrypts
    let caught: unknown;
    try {
      await repoV1.getSecret("tenant-b", "webhook-1");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(GatewayError);
    expect((caught as GatewayError).code).toBe("not_found");
    expect((caught as GatewayError).httpStatus).toBe(404);

    // Cross-tenant ciphertext transplant attack in SQLite MUST fail AAD authentication
    db.run(
      `INSERT INTO vault_secrets (tenant_id, id, key_id, ciphertext, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      ["tenant-b", "stolen-copy", rawRow!.key_id, rawRow!.ciphertext, clock.now(), clock.now()]
    );
    await expect(repoV1.getSecret("tenant-b", "stolen-copy")).rejects.toThrow(
      VaultAuthenticationError
    );
    expect(await repoV1.deleteSecret("tenant-b", "stolen-copy")).toBe(true);

    // Cross-tenant delete cannot remove Tenant A's secret
    expect(await repoV1.deleteSecret("tenant-b", "webhook-1")).toBe(false);
    expect(await repoV1.getSecret("tenant-a", "webhook-1")).toBe("whsec_alpha_123");

    // Rotate keyring to k2 and rotate ONLY tenant-a's secrets
    clock.advance(5_000);
    const vaultV2 = createVault({
      activeKeyId: "k2",
      keys: [
        { keyId: "k1", keyMaterial: k1 },
        { keyId: "k2", keyMaterial: k2 },
      ],
    });
    const repoV2 = createVaultRepository({
      db,
      clock,
      id: () => "unused",
      vault: vaultV2,
    });

    const report = await repoV2.rotateTenantSecrets("tenant-a");
    expect(report).toEqual({
      tenantId: "tenant-a",
      activeKeyId: "k2",
      total: 2,
      rotated: 2,
      skipped: 0,
    });

    // Running rotation again skips already-active keys
    const secondReport = await repoV2.rotateTenantSecrets("tenant-a");
    expect(secondReport).toEqual({
      tenantId: "tenant-a",
      activeKeyId: "k2",
      total: 2,
      rotated: 0,
      skipped: 2,
    });

    // Tenant A rows are now on k2; Tenant B remains untouched on k1
    const tenantARow = db.get<{ key_id: string }>(
      `SELECT key_id FROM vault_secrets WHERE tenant_id = ? AND id = ?`,
      ["tenant-a", "upstream-1"]
    );
    const tenantBRow = db.get<{ key_id: string }>(
      `SELECT key_id FROM vault_secrets WHERE tenant_id = ? AND id = ?`,
      ["tenant-b", "upstream-1"]
    );
    expect(tenantARow?.key_id).toBe("k2");
    expect(tenantBRow?.key_id).toBe("k1");

    // Both tenants still decrypt accurately
    expect(await repoV2.getSecret("tenant-a", "upstream-1")).toBe("tok_live_alpha");
    expect(await repoV2.getSecret("tenant-a", "webhook-1")).toBe("whsec_alpha_123");
    expect(await repoV2.getSecret("tenant-b", "upstream-1")).toBe("tok_live_beta");

    // Upsert preserves createdAt and updates updatedAt
    clock.advance(10_000);
    const updatedMeta = await repoV2.putSecret("tenant-a", "upstream-1", "tok_live_alpha_v2");
    expect(updatedMeta.createdAt).toBe(1_760_000_000_000);
    expect(updatedMeta.updatedAt).toBe(1_760_000_015_000);
    expect(await repoV2.getSecret("tenant-a", "upstream-1")).toBe("tok_live_alpha_v2");

    // Delete removes only target tenant's secret
    expect(await repoV2.deleteSecret("tenant-a", "upstream-1")).toBe(true);
    await expect(repoV2.getSecret("tenant-a", "upstream-1")).rejects.toThrow(GatewayError);
    expect(await repoV2.getSecret("tenant-b", "upstream-1")).toBe("tok_live_beta");

    db.close();
  });
});
