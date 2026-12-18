import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_PLAN_LIMITS,
  KIT_SKILLS_DEFAULT_LEASE_SECONDS,
  sha256Hex,
} from "../src/contracts.js";
import {
  ConfigValidationError,
  createConfig,
  createDevTestVaultKeyring,
  decodeVaultKeyMaterial,
  isLoopbackHost,
  parseEnvConfig,
  validateConfig,
} from "../src/config/index.js";

const VALID_KEY_B64 = Buffer.alloc(32, 0x42).toString("base64");
const VALID_KEY_HEX = Buffer.alloc(32, 0xab).toString("hex");
const VALID_KEYRING_JSON = JSON.stringify([
  { keyId: "k1", keyMaterial: VALID_KEY_B64 },
  { keyId: "k2", keyMaterial: VALID_KEY_HEX },
]);
const VALID_PAT = "ags-personal-secret-token-32-chars-minimum";

function baseModeAEnv(overrides: Record<string, string | undefined> = {}) {
  return {
    PERSONAL_ACCESS_TOKEN: VALID_PAT,
    VAULT_KEYRING_JSON: VALID_KEYRING_JSON,
    VAULT_ACTIVE_KEY_ID: "k1",
    ...overrides,
  };
}

function baseModeBEnv(overrides: Record<string, string | undefined> = {}) {
  return {
    AUTH_MODE: "required",
    HOST: "0.0.0.0",
    PORT: "8787",
    PUBLIC_BASE_URL: "https://mcp.agentsea.space",
    OAUTH_ISSUER: "https://auth.agentsea.space",
    OAUTH_AUDIENCE: "https://mcp.agentsea.space/mcp",
    OAUTH_JWKS_URL: "https://auth.agentsea.space/.well-known/jwks.json",
    VAULT_KEYRING_JSON: VALID_KEYRING_JSON,
    VAULT_ACTIVE_KEY_ID: "k2",
    ...overrides,
  };
}

describe("W01 Config — Dual-Mode Loader & Strict Validation", () => {
  it("loads Mode A personal defaults and stores only SHA-256 hash of PAT", () => {
    const config = createConfig(baseModeAEnv());

    expect(config.authMode).toBe("personal");
    expect(config.host).toBe("127.0.0.1");
    expect(config.port).toBe(8787);
    expect(config.publicBaseUrl).toBe("http://127.0.0.1:8787");
    expect(config.databasePath).toBe("./data/gateway.db");
    expect(config.artifactsDir).toBe("./data/artifacts");
    expect(config.gatewayOwnerSubject).toBe("owner");
    expect(config.kitSkillsEnabled).toBe(false);
    expect(config.kitSkillsLeaseSeconds).toBe(KIT_SKILLS_DEFAULT_LEASE_SECONDS);
    expect(config.allowLoopbackUpstream).toBe(false);
    expect(config.personalAccessTokenHash).toBe(sha256Hex(VALID_PAT));
    expect(config.vaultKeys).toHaveLength(2);
    expect(config.activeVaultKeyId).toBe("k1");
    expect(config.planLimits).toEqual(DEFAULT_PLAN_LIMITS);
    expect(config.shield).toBeUndefined();
    expect(Object.isFrozen(config)).toBe(true);

    // Plaintext PAT must NEVER be retained on GatewayConfig
    expect("personalAccessToken" in config).toBe(false);
    expect(JSON.stringify(config)).not.toContain(VALID_PAT);
  });

  it("rejects AUTH_MODE=personal when PERSONAL_ACCESS_TOKEN is missing or < 16 chars", () => {
    expect(() =>
      createConfig(baseModeAEnv({ PERSONAL_ACCESS_TOKEN: undefined }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(baseModeAEnv({ PERSONAL_ACCESS_TOKEN: "short-15-chars!" }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(baseModeAEnv({ PERSONAL_ACCESS_TOKEN: "                " }))
    ).toThrow(ConfigValidationError);
  });

  it("allows AUTH_MODE=disabled exclusively on loopback hosts and rejects non-loopback", () => {
    for (const host of ["127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"]) {
      expect(isLoopbackHost(host)).toBe(true);
      const cfg = createConfig(
        baseModeAEnv({
          AUTH_MODE: "disabled",
          HOST: host,
          PERSONAL_ACCESS_TOKEN: undefined,
        })
      );
      expect(cfg.authMode).toBe("disabled");
      expect(cfg.host).toBe(host);
    }

    for (const badHost of ["0.0.0.0", "::", "192.168.1.50", "mcp.agentsea.space"]) {
      expect(isLoopbackHost(badHost)).toBe(false);
      expect(() =>
        createConfig(
          baseModeAEnv({
            AUTH_MODE: "disabled",
            HOST: badHost,
            PERSONAL_ACCESS_TOKEN: undefined,
          })
        )
      ).toThrow(ConfigValidationError);
    }
  });

  it("validates Mode B (AUTH_MODE=required) with HTTPS OAuth settings and ignores PAT", () => {
    const config = createConfig(
      baseModeBEnv({
        PERSONAL_ACCESS_TOKEN: "ignored-in-mode-b",
        KIT_SKILLS_ENABLED: "true",
        KIT_SKILLS_LEASE_SECONDS: "600",
      })
    );

    expect(config.authMode).toBe("required");
    expect(config.host).toBe("0.0.0.0");
    expect(config.publicBaseUrl).toBe("https://mcp.agentsea.space");
    expect(config.oauth).toEqual({
      issuer: "https://auth.agentsea.space",
      audience: "https://mcp.agentsea.space/mcp",
      jwksUrl: "https://auth.agentsea.space/.well-known/jwks.json",
    });
    expect(config.personalAccessTokenHash).toBeUndefined();
    expect(config.kitSkillsEnabled).toBe(true);
    expect(config.kitSkillsLeaseSeconds).toBe(600);
  });

  it("rejects AUTH_MODE=required with missing or non-HTTPS OAuth issuer/JWKS", () => {
    expect(() =>
      createConfig(baseModeBEnv({ OAUTH_ISSUER: undefined }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(baseModeBEnv({ OAUTH_AUDIENCE: undefined }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(baseModeBEnv({ OAUTH_JWKS_URL: undefined }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(baseModeBEnv({ OAUTH_ISSUER: "http://auth.agentsea.space" }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(
        baseModeBEnv({
          OAUTH_JWKS_URL: "http://auth.agentsea.space/.well-known/jwks.json",
        })
      )
    ).toThrow(ConfigValidationError);
  });

  it("validates VAULT_KEYRING_JSON encodings strictly and enforces active key presence", () => {
    // Base64, base64url, .env.example sample key, and 64-char hex 32-byte keys all decode cleanly
    const randomKey = randomBytes(32);
    expect(decodeVaultKeyMaterial(randomKey.toString("base64"))?.length).toBe(32);
    expect(decodeVaultKeyMaterial(randomKey.toString("base64url"))?.length).toBe(32);
    expect(decodeVaultKeyMaterial(randomKey.toString("hex"))?.length).toBe(32);
    expect(
      decodeVaultKeyMaterial("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        ?.length
    ).toBe(32);

    // Malformed key materials are rejected
    expect(decodeVaultKeyMaterial("short")).toBeNull();
    expect(decodeVaultKeyMaterial(randomBytes(16).toString("base64"))).toBeNull();
    expect(decodeVaultKeyMaterial(randomBytes(31).toString("hex"))).toBeNull();
    expect(decodeVaultKeyMaterial("!".repeat(44))).toBeNull();

    // Missing keyring fails closed by default
    expect(() =>
      createConfig({
        PERSONAL_ACCESS_TOKEN: VALID_PAT,
      })
    ).toThrow(ConfigValidationError);

    // Explicit Mode A dev fallback succeeds when opted in
    const devCfg = createConfig(
      { PERSONAL_ACCESS_TOKEN: VALID_PAT },
      { allowDevKeyringFallback: true }
    );
    expect(devCfg.vaultKeys).toHaveLength(1);
    expect(devCfg.activeVaultKeyId).toBe("dev-k1");
    expect(decodeVaultKeyMaterial(devCfg.vaultKeys[0].keyMaterial)?.length).toBe(32);

    // Dev fallback helper works cleanly when passed explicitly
    const helper = createDevTestVaultKeyring("test-k9");
    const explicitCfg = createConfig({
      PERSONAL_ACCESS_TOKEN: VALID_PAT,
      VAULT_KEYRING_JSON: helper.vaultKeyringJson,
      VAULT_ACTIVE_KEY_ID: helper.activeVaultKeyId,
    });
    expect(explicitCfg.activeVaultKeyId).toBe("test-k9");

    // Mode B NEVER allows dev fallback even if allowDevKeyringFallback=true
    expect(() =>
      createConfig(
        baseModeBEnv({
          VAULT_KEYRING_JSON: undefined,
          VAULT_ACTIVE_KEY_ID: undefined,
        }),
        { allowDevKeyringFallback: true }
      )
    ).toThrow(ConfigValidationError);

    // Unknown VAULT_ACTIVE_KEY_ID or duplicate keyId is rejected
    expect(() =>
      createConfig(baseModeAEnv({ VAULT_ACTIVE_KEY_ID: "missing-key" }))
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(
        baseModeAEnv({
          VAULT_KEYRING_JSON: JSON.stringify([
            { keyId: "k1", keyMaterial: VALID_KEY_B64 },
            { keyId: "k1", keyMaterial: VALID_KEY_HEX },
          ]),
        })
      )
    ).toThrow(ConfigValidationError);
  });

  it("merges PLAN_LIMITS_JSON with defaults and rejects negative or non-integer limits", () => {
    const config = createConfig(
      baseModeAEnv({
        PLAN_LIMITS_JSON: JSON.stringify({
          free: { callsPerDay: 0, connections: 5 },
          team: { concurrentJobs: 100 },
        }),
      })
    );

    expect(config.planLimits.free.callsPerDay).toBe(0);
    expect(config.planLimits.free.connections).toBe(5);
    expect(config.planLimits.free.callsPerMinute).toBe(
      DEFAULT_PLAN_LIMITS.free.callsPerMinute
    );
    expect(config.planLimits.pro).toEqual(DEFAULT_PLAN_LIMITS.pro);
    expect(config.planLimits.team.concurrentJobs).toBe(100);

    expect(() =>
      createConfig(
        baseModeAEnv({
          PLAN_LIMITS_JSON: JSON.stringify({ free: { callsPerDay: -1 } }),
        })
      )
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(
        baseModeAEnv({
          PLAN_LIMITS_JSON: JSON.stringify({ free: { callsPerDay: 12.5 } }),
        })
      )
    ).toThrow(ConfigValidationError);

    expect(() =>
      createConfig(
        baseModeAEnv({
          PLAN_LIMITS_JSON: JSON.stringify({ enterprise: { callsPerDay: 999 } }),
        })
      )
    ).toThrow(ConfigValidationError);
  });

  it("parses Shield config, ALLOWED_HOSTS, ALLOWED_ORIGINS, and rejects malformed values", () => {
    const config = createConfig(
      baseModeAEnv({
        AGS_SHIELD_URL: "http://127.0.0.1:8080/",
        AGS_SHIELD_TOKEN: "shield-ro-token",
        AGS_SHIELD_TIMEOUT_MS: "4500",
        ALLOWED_HOSTS: "mcp.agentsea.space, 127.0.0.1, , MCP.AGENTSEA.SPACE",
        ALLOWED_ORIGINS: "https://mcp.agentsea.space/, http://localhost:3000",
        CONSOLE_SESSION_SECRET: "a".repeat(32),
      })
    );

    expect(config.shield).toEqual({
      url: "http://127.0.0.1:8080",
      token: "shield-ro-token",
      timeoutMs: 4500,
    });
    expect(config.allowedHosts).toEqual(["mcp.agentsea.space", "127.0.0.1"]);
    expect(config.allowedOrigins).toEqual([
      "https://mcp.agentsea.space",
      "http://localhost:3000",
    ]);
    expect(config.consoleSessionSecret).toBe("a".repeat(32));

    // Invalid Shield URL / timeout / port / origin / auth mode
    expect(() =>
      createConfig(baseModeAEnv({ AGS_SHIELD_URL: "ftp://bad.host" }))
    ).toThrow(ConfigValidationError);
    expect(() =>
      createConfig(baseModeAEnv({ AGS_SHIELD_TIMEOUT_MS: "0" }))
    ).toThrow(ConfigValidationError);
    expect(() => createConfig(baseModeAEnv({ PORT: "70000" }))).toThrow(
      ConfigValidationError
    );
    expect(() => createConfig(baseModeAEnv({ PORT: "not-a-port" }))).toThrow(
      ConfigValidationError
    );
    expect(() =>
      createConfig(baseModeAEnv({ ALLOWED_ORIGINS: "not-a-url" }))
    ).toThrow(ConfigValidationError);
    expect(() =>
      createConfig(baseModeAEnv({ AUTH_MODE: "magic" }))
    ).toThrow(ConfigValidationError);
    expect(() =>
      createConfig(baseModeAEnv({ CONSOLE_SESSION_SECRET: "too-short" }))
    ).toThrow(ConfigValidationError);

    // parseEnvConfig + validateConfig split works identically
    const raw = parseEnvConfig(baseModeAEnv({ AUTH_MODE: "optional" }));
    const validated = validateConfig(raw);
    expect(validated.authMode).toBe("optional");
  });
});
