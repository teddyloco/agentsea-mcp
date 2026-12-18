import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { GatewayError, SCOPES, type Principal } from "../src/contracts.js";
import { createConfig, createDevTestVaultKeyring } from "../src/config/index.js";
import {
  assertSeparationOfDuties,
  buildClearConsoleSessionCookie,
  buildOAuthProtectedResourceMetadata,
  CONSOLE_ADMIN_SCOPES,
  CONSOLE_CSRF_HEADER_NAME,
  CONSOLE_SESSION_COOKIE_NAME,
  createAuth,
  createDbServicePrincipalStore,
  createMemoryServicePrincipalStore,
  hashPersonalToken,
  hasSeparationOfDutiesConflict,
  issueServicePrincipalKey,
  openConsoleSession,
  requireScope,
  sealConsoleSession,
  SERVICE_PRINCIPAL_MAX_SCOPES,
  toConsolePrincipal,
  verifyPersonalToken,
} from "../src/auth/index.js";
import { createSqliteDb } from "../src/store/sqlite.js";
import { createSchemaMigrator } from "../src/store/schema.js";

const VALID_PAT = "ags-pat-production-grade-secret-value-001";
const KEYRING = createDevTestVaultKeyring("k1");
const BASE_TIME_MS = 1_760_000_000_000;

function makePersonalConfig(overrides: Record<string, string | undefined> = {}) {
  return createConfig({
    AUTH_MODE: "personal",
    HOST: "127.0.0.1",
    PORT: "8787",
    PUBLIC_BASE_URL: "http://127.0.0.1:8787",
    PERSONAL_ACCESS_TOKEN: VALID_PAT,
    VAULT_KEYRING_JSON: KEYRING.vaultKeyringJson,
    VAULT_ACTIVE_KEY_ID: KEYRING.activeVaultKeyId,
    ...overrides,
  });
}

function makeDisabledConfig(overrides: Record<string, string | undefined> = {}) {
  return createConfig({
    AUTH_MODE: "disabled",
    HOST: "127.0.0.1",
    PORT: "8787",
    PUBLIC_BASE_URL: "http://127.0.0.1:8787",
    VAULT_KEYRING_JSON: KEYRING.vaultKeyringJson,
    VAULT_ACTIVE_KEY_ID: KEYRING.activeVaultKeyId,
    ...overrides,
  });
}

function makeRequiredConfig(overrides: Record<string, string | undefined> = {}) {
  return createConfig({
    AUTH_MODE: "required",
    HOST: "0.0.0.0",
    PORT: "8787",
    PUBLIC_BASE_URL: "https://mcp.agentsea.space",
    OAUTH_ISSUER: "https://auth.agentsea.space",
    OAUTH_AUDIENCE: "https://mcp.agentsea.space/mcp",
    OAUTH_JWKS_URL: "https://auth.agentsea.space/.well-known/jwks.json",
    VAULT_KEYRING_JSON: KEYRING.vaultKeyringJson,
    VAULT_ACTIVE_KEY_ID: KEYRING.activeVaultKeyId,
    ...overrides,
  });
}

async function expectGatewayError(
  fn: () => Promise<unknown> | unknown,
  expectedCode: string,
  expectedStatus: number
): Promise<GatewayError> {
  try {
    await fn();
  } catch (err) {
    expect(err).toBeInstanceOf(GatewayError);
    const ge = err as GatewayError;
    expect(ge.code).toBe(expectedCode);
    expect(ge.httpStatus).toBe(expectedStatus);
    return ge;
  }
  throw new Error(`Expected GatewayError(${expectedCode}), but call succeeded`);
}

describe("W01 Auth — Personal PAT, Disabled Loopback, OAuth 2.1 JWKS, Service Principals & Console Sessions", () => {
  it("verifies Personal Access Tokens using constant-time SHA-256 comparison", async () => {
    const expectedHash = hashPersonalToken(VALID_PAT);
    expect(verifyPersonalToken(VALID_PAT, expectedHash)).toBe(true);
    expect(verifyPersonalToken(`${VALID_PAT}x`, expectedHash)).toBe(false);
    expect(verifyPersonalToken("", expectedHash)).toBe(false);
    expect(verifyPersonalToken(VALID_PAT, "not-a-valid-hex-hash")).toBe(false);

    const auth = createAuth({ config: makePersonalConfig() });
    const req = new Request("http://127.0.0.1:8787/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${VALID_PAT}`,
        // Spoofed client headers must NEVER influence Principal
        "X-Tenant-Id": "victim-tenant",
        "X-User-Plan": "team",
      },
    });

    const principal = await auth.authenticate(req);
    expect(principal.tenantId).toBe("personal");
    expect(principal.subject).toBe("owner");
    expect(principal.plan).toBe("free");
    expect(principal.authMethod).toBe("personal");
    expect(principal.roles).toContain("owner");
    expect(principal.scopes).toContain(SCOPES.MCP_INVOKE);
    expect(principal.scopes).toContain(SCOPES.SKILLS_READ);

    // Invalid, missing, or non-Bearer credentials fail closed with 401 E-mcp-gateway-001
    const badErr = await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: { Authorization: "Bearer wrong-token-value-12345" },
          })
        ),
      "invalid_token",
      401
    );
    expect(badErr.specId).toBe("E-mcp-gateway-001");

    await expectGatewayError(
      () => auth.authenticate(new Request("http://127.0.0.1:8787/mcp")),
      "invalid_token",
      401
    );

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: { Authorization: `Basic ${Buffer.from("a:b").toString("base64")}` },
          })
        ),
      "invalid_token",
      401
    );
  });

  it("rejects credentials passed in URL query strings across every auth mode", async () => {
    const personalAuth = createAuth({ config: makePersonalConfig() });
    const disabledAuth = createAuth({ config: makeDisabledConfig() });
    const requiredAuth = createAuth({ config: makeRequiredConfig() });
    const optionalAuth = createAuth({
      config: makePersonalConfig({ AUTH_MODE: "optional" }),
    });

    const urls = [
      `http://127.0.0.1:8787/mcp?token=${VALID_PAT}`,
      `http://127.0.0.1:8787/mcp?access_token=${VALID_PAT}`,
      `http://127.0.0.1:8787/api/v1/skills?ACCESS_TOKEN=abc`,
      `http://127.0.0.1:8787/mcp?api_key=ags_sp_test.secret`,
    ];

    for (const auth of [personalAuth, disabledAuth, requiredAuth, optionalAuth]) {
      for (const url of urls) {
        const err = await expectGatewayError(
          () =>
            auth.authenticate(
              new Request(url, {
                headers: { Authorization: `Bearer ${VALID_PAT}` },
              })
            ),
          "invalid_token",
          401
        );
        expect(err.specId).toBe("E-mcp-gateway-001");
      }
    }
  });

  it("enforces loopback-only access in disabled mode and rejects forwarded external access", async () => {
    const auth = createAuth({ config: makeDisabledConfig() });

    const localPrincipal = await auth.authenticate(
      new Request("http://127.0.0.1:8787/mcp", {
        headers: { "X-Tenant-Id": "spoofed", "X-User-Plan": "team" },
      })
    );
    expect(localPrincipal.tenantId).toBe("personal");
    expect(localPrincipal.plan).toBe("free");
    expect(localPrincipal.authMethod).toBe("disabled");

    // Loopback forwarded headers remain permitted
    const loopbackXff = await auth.authenticate(
      new Request("http://127.0.0.1:8787/mcp", {
        headers: {
          "X-Forwarded-For": "127.0.0.1, ::1",
          Forwarded: 'for="[::1]:4711";proto=http',
        },
      })
    );
    expect(loopbackXff.authMethod).toBe("disabled");

    // Any external or unverifiable forwarded header is strictly rejected
    const hostileHeaders: Record<string, string>[] = [
      { "X-Forwarded-For": "203.0.113.42" },
      { "X-Forwarded-For": "127.0.0.1, 10.0.0.5" },
      { Forwarded: "for=198.51.100.7;proto=https" },
      { Forwarded: "for=unknown" },
      { Forwarded: "proto=https" },
      { "X-Real-IP": "192.168.1.20" },
      { "CF-Connecting-IP": "1.1.1.1" },
    ];

    for (const headers of hostileHeaders) {
      await expectGatewayError(
        () => auth.authenticate(new Request("http://127.0.0.1:8787/mcp", { headers })),
        "invalid_token",
        401
      );
    }
  });

  it("authenticates Service Principals from memory and SQLite vault_secrets with strict scope cap", async () => {
    let now = BASE_TIME_MS;
    const db = createSqliteDb(":memory:", { initSchema: false });
    createSchemaMigrator({ db, clock: { now: () => now } }).migrate();

    const dbStore = createDbServicePrincipalStore(db, { now: () => now });
    // Even if caller asks for mcp:manage and skills:write, Service Principal scopes MUST be capped
    const issued = issueServicePrincipalKey({
      tenantId: "personal",
      subject: "ci-agent-bot",
      plan: "pro",
      scopes: [
        SCOPES.SKILLS_READ,
        SCOPES.MCP_INVOKE,
        SCOPES.MCP_MANAGE,
        SCOPES.SKILLS_WRITE,
      ],
      expiresAt: now + 60_000,
    });
    expect(issued.record.scopes).toEqual(SERVICE_PRINCIPAL_MAX_SCOPES);
    expect(issued.record.scopes).not.toContain(SCOPES.MCP_MANAGE);
    dbStore.put(issued.record);

    // Ensure plaintext secret is NEVER stored in SQLite
    const rawRow = db.get<{ ciphertext: string }>(
      `SELECT ciphertext FROM vault_secrets WHERE id = ?`,
      [`sp:${issued.record.id}`]
    );
    expect(rawRow?.ciphertext).toBeDefined();
    expect(rawRow?.ciphertext).not.toContain(issued.token.split(".")[1]);

    const auth = createAuth({
      config: makePersonalConfig(),
      clock: { now: () => now },
      db,
    });

    const principal = await auth.authenticate(
      new Request("http://127.0.0.1:8787/mcp", {
        headers: { Authorization: `Bearer ${issued.token}` },
      })
    );
    expect(principal.authMethod).toBe("service_principal");
    expect(principal.tenantId).toBe("personal");
    expect(principal.subject).toBe("ci-agent-bot");
    expect(principal.plan).toBe("pro");
    expect(principal.scopes).toEqual([SCOPES.SKILLS_READ, SCOPES.MCP_INVOKE]);
    expect(principal.scopes).not.toContain(SCOPES.MCP_MANAGE);

    // Tampered DB record attempting to escalate scopes to mcp:manage is still capped at read-time
    db.run(
      `UPDATE vault_secrets SET ciphertext = ? WHERE id = ?`,
      [
        JSON.stringify({
          subject: "ci-agent-bot",
          plan: "pro",
          secretHash: issued.record.secretHash,
          scopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
          revoked: false,
          expiresAt: now + 60_000,
        }),
        `sp:${issued.record.id}`,
      ]
    );
    const capped = await auth.authenticate(
      new Request("http://127.0.0.1:8787/mcp", {
        headers: { Authorization: `Bearer ${issued.token}` },
      })
    );
    expect(capped.scopes).toEqual([SCOPES.MCP_INVOKE]);
    expect(capped.scopes).not.toContain(SCOPES.MCP_MANAGE);

    // Wrong secret fails closed
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: {
              Authorization: `Bearer ags_sp_${issued.record.id}.wrong-secret-padding-12345`,
            },
          })
        ),
      "invalid_token",
      401
    );

    // Expired service principal fails closed
    now += 61_000;
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: { Authorization: `Bearer ${issued.token}` },
          })
        ),
      "invalid_token",
      401
    );

    // Revoked service principal in memory store fails closed
    now = BASE_TIME_MS;
    const memStore = createMemoryServicePrincipalStore([issued.record]);
    const memAuth = createAuth({
      config: makePersonalConfig(),
      clock: { now: () => now },
      servicePrincipals: memStore,
    });
    expect(memStore.revoke(issued.record.id)).toBe(true);
    await expectGatewayError(
      () =>
        memAuth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: { Authorization: `Bearer ${issued.token}` },
          })
        ),
      "invalid_token",
      401
    );

    db.close();
  });

  it("verifies Mode B OAuth 2.1 JWTs with real jose keypairs and rejects invalid tokens", async () => {
    let now = BASE_TIME_MS;
    const nowSec = Math.floor(now / 1000);

    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const { privateKey: roguePrivateKey } = await generateKeyPair("ES256");
    const pubJwk = await exportJWK(publicKey);
    pubJwk.kid = "ags-es256-1";
    pubJwk.alg = "ES256";
    pubJwk.use = "sig";

    const jwksResolver = createLocalJWKSet({ keys: [pubJwk] });
    const config = makeRequiredConfig();
    const auth = createAuth({
      config,
      clock: { now: () => now },
      jwksResolver,
    });

    // 1. Valid OAuth 2.1 JWT with tenant_id, plan, space-delimited scope + scp array
    const validJwt = await new SignJWT({
      tenant_id: "org-alpha",
      plan: "team",
      scope: "skills:read mcp:invoke",
      scp: ["artifacts:read", "skills:read"],
      roles: ["developer"],
    })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("user-42")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(privateKey);

    const principal = await auth.authenticate(
      new Request("https://mcp.agentsea.space/mcp", {
        headers: {
          Authorization: `Bearer ${validJwt}`,
          "X-Tenant-Id": "evil-tenant",
          "X-User-Plan": "free",
        },
      })
    );
    expect(principal).toEqual({
      tenantId: "org-alpha",
      subject: "user-42",
      plan: "team",
      scopes: ["skills:read", "mcp:invoke", "artifacts:read"],
      roles: ["developer"],
      authMethod: "oauth",
    });

    // 2. Fallback tenantId -> sub and default plan -> free
    const minimalJwt = await new SignJWT({ scope: "mcp:manage" })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("solo-user-9")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(privateKey);

    const minimalPrincipal = await auth.authenticate(
      new Request("https://mcp.agentsea.space/api/v1/skills", {
        headers: { Authorization: `Bearer ${minimalJwt}` },
      })
    );
    expect(minimalPrincipal.tenantId).toBe("solo-user-9");
    expect(minimalPrincipal.plan).toBe("free");
    expect(minimalPrincipal.scopes).toEqual(["mcp:manage"]);

    // 3. Wrong audience (RFC 8707 violation)
    const wrongAudJwt = await new SignJWT({ scope: "mcp:invoke" })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://other-service.example/mcp")
      .setSubject("user-42")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(privateKey);

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${wrongAudJwt}` },
          })
        ),
      "invalid_token",
      401
    );

    // 4. Wrong issuer
    const wrongIssJwt = await new SignJWT({ scope: "mcp:invoke" })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://evil-idp.example")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("user-42")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(privateKey);

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${wrongIssJwt}` },
          })
        ),
      "invalid_token",
      401
    );

    // 5. Tampered signature (signed by rogue key / bit-flipped payload)
    const rogueJwt = await new SignJWT({ scope: "mcp:invoke" })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("user-42")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(roguePrivateKey);

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${rogueJwt}` },
          })
        ),
      "invalid_token",
      401
    );

    const tamperedJwt = `${validJwt.slice(0, -4)}AAAA`;
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${tamperedJwt}` },
          })
        ),
      "invalid_token",
      401
    );

    // 6. Algorithm confusion (HS256 rejected by allowlist)
    const hs256Jwt = await new SignJWT({ scope: "mcp:invoke" })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("user-42")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(new TextEncoder().encode("super-secret-hmac-key-32-bytes!!"));

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${hs256Jwt}` },
          })
        ),
      "invalid_token",
      401
    );

    // 7. Missing sub claim rejected
    const noSubJwt = await new SignJWT({ scope: "mcp:invoke" })
      .setProtectedHeader({ alg: "ES256", kid: "ags-es256-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(privateKey);

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${noSubJwt}` },
          })
        ),
      "invalid_token",
      401
    );

    // 8. Expired token rejected via injected clock
    now += 305_000;
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${validJwt}` },
          })
        ),
      "invalid_token",
      401
    );
  });

  it("handles optional auth mode cleanly: anonymous when unauthenticated, fail-closed on bad token", async () => {
    const auth = createAuth({
      config: makePersonalConfig({ AUTH_MODE: "optional" }),
    });

    const anon = await auth.authenticate(
      new Request("http://127.0.0.1:8787/api/v1/capabilities")
    );
    expect(anon.tenantId).toBe("anonymous");
    expect(anon.subject).toBe("anonymous");
    expect(anon.scopes).toEqual([]);

    const authed = await auth.authenticate(
      new Request("http://127.0.0.1:8787/mcp", {
        headers: { Authorization: `Bearer ${VALID_PAT}` },
      })
    );
    expect(authed.authMethod).toBe("personal");
    expect(authed.tenantId).toBe("personal");

    // Bad Authorization header MUST NOT fall back to anonymous
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/mcp", {
            headers: { Authorization: "Bearer invalid-bad-token" },
          })
        ),
      "invalid_token",
      401
    );
  });

  it("seals and opens AES-256-GCM console session cookies with CSRF binding and strict SoD enforcement", async () => {
    let now = BASE_TIME_MS;
    const secret = "console-session-master-secret-at-least-32-chars";

    const invokePrincipal: Principal = {
      tenantId: "personal",
      subject: "owner",
      plan: "free",
      scopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
      roles: ["owner"],
      authMethod: "personal",
    };

    // SoD (E-mcp-gateway-002): sealing console session for principal carrying mcp:invoke MUST fail with 403
    const sodErr = await expectGatewayError(
      () => sealConsoleSession(invokePrincipal, secret, { nowMs: now }),
      "separation_of_duties",
      403
    );
    expect(sodErr.specId).toBe("E-mcp-gateway-002");

    // Service principals are also rejected from console sessions
    await expectGatewayError(
      () =>
        sealConsoleSession(
          {
            tenantId: "personal",
            subject: "sp-bot",
            plan: "free",
            scopes: [SCOPES.SKILLS_READ],
            roles: ["service_principal"],
            authMethod: "service_principal",
          },
          secret,
          { nowMs: now }
        ),
      "separation_of_duties",
      403
    );

    // Stripping mcp:invoke via toConsolePrincipal yields a valid SoD-compliant console session
    const consolePrincipal = toConsolePrincipal(invokePrincipal);
    expect(consolePrincipal.scopes).not.toContain(SCOPES.MCP_INVOKE);
    expect(consolePrincipal.scopes).toContain(SCOPES.MCP_MANAGE);

    const sealed = sealConsoleSession(consolePrincipal, secret, {
      nowMs: now,
      ttlSeconds: 3600,
      secure: true,
    });
    expect(sealed.setCookieHeader).toContain(`${CONSOLE_SESSION_COOKIE_NAME}=`);
    expect(sealed.setCookieHeader).toContain("HttpOnly");
    expect(sealed.setCookieHeader).toContain("SameSite=Strict");
    expect(sealed.setCookieHeader).toContain("Path=/console");
    expect(sealed.setCookieHeader).toContain("Secure");

    const opened = openConsoleSession(sealed.token, secret, {
      nowMs: now + 10_000,
      csrfToken: sealed.csrfToken,
    });
    expect(opened.tenantId).toBe("personal");
    expect(opened.subject).toBe("owner");
    expect(opened.scopes).toEqual([SCOPES.MCP_MANAGE]);

    // Tampered token or wrong secret or wrong CSRF or expired token all fail closed
    const parts = sealed.token.split(".");
    const tamperedCt = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA.${parts[3]}`;
    await expectGatewayError(
      () => openConsoleSession(tamperedCt, secret, { nowMs: now }),
      "invalid_token",
      401
    );
    await expectGatewayError(
      () =>
        openConsoleSession(sealed.token, "different-wrong-secret-at-least-32-chars", {
          nowMs: now,
        }),
      "invalid_token",
      401
    );
    await expectGatewayError(
      () =>
        openConsoleSession(sealed.token, secret, {
          nowMs: now,
          csrfToken: "wrong-csrf-token",
        }),
      "invalid_token",
      401
    );
    await expectGatewayError(
      () =>
        openConsoleSession(sealed.token, secret, {
          nowMs: now + 3_600_001,
        }),
      "invalid_token",
      401
    );

    // Integration through AuthEngine: GET works with cookie, POST requires matching X-CSRF-Token
    const auth = createAuth({
      config: makePersonalConfig({ CONSOLE_SESSION_SECRET: secret }),
      clock: { now: () => now },
    });
    const engineSession = auth.createConsoleSession({
      tenantId: "personal",
      subject: "owner",
      plan: "free",
      scopes: [...CONSOLE_ADMIN_SCOPES],
      roles: ["owner"],
      authMethod: "personal",
    });

    const getRes = await auth.authenticateConsoleCookie(
      new Request("http://127.0.0.1:8787/api/v1/skills", {
        method: "GET",
        headers: {
          Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${engineSession.token}`,
        },
      })
    );
    expect(getRes.principal.scopes).toContain(SCOPES.MCP_MANAGE);
    expect(getRes.principal.scopes).not.toContain(SCOPES.MCP_INVOKE);

    // Mutating POST without X-CSRF-Token fails closed
    await expectGatewayError(
      () =>
        auth.authenticateConsoleCookie(
          new Request("http://127.0.0.1:8787/api/v1/connections", {
            method: "POST",
            headers: {
              Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${engineSession.token}`,
            },
          })
        ),
      "invalid_token",
      401
    );

    // Mutating POST with matching X-CSRF-Token succeeds
    const postRes = await auth.authenticateConsoleCookie(
      new Request("http://127.0.0.1:8787/api/v1/connections", {
        method: "POST",
        headers: {
          Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${engineSession.token}`,
          [CONSOLE_CSRF_HEADER_NAME]: engineSession.csrfToken,
        },
      })
    );
    expect(postRes.principal.subject).toBe("owner");

    // Duplicate session cookies rejected as cookie smuggling
    await expectGatewayError(
      () =>
        auth.authenticateConsoleCookie(
          new Request("http://127.0.0.1:8787/api/v1/skills", {
            method: "GET",
            headers: {
              Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${engineSession.token}; ${CONSOLE_SESSION_COOKIE_NAME}=${engineSession.token}`,
            },
          })
        ),
      "invalid_token",
      401
    );
  });

  it("builds RFC 9728 OAuth Protected Resource Metadata accurately for Mode A and Mode B", () => {
    const modeBMeta = buildOAuthProtectedResourceMetadata(makeRequiredConfig());
    expect(modeBMeta).toEqual({
      resource: "https://mcp.agentsea.space/mcp",
      authorization_servers: ["https://auth.agentsea.space"],
      jwks_uri: "https://auth.agentsea.space/.well-known/jwks.json",
      bearer_methods_supported: ["header"],
      scopes_supported: expect.arrayContaining([
        SCOPES.SKILLS_READ,
        SCOPES.MCP_INVOKE,
        SCOPES.MCP_MANAGE,
      ]),
      resource_documentation: "https://mcp.agentsea.space/llms.txt",
    });

    const modeAMeta = buildOAuthProtectedResourceMetadata(makePersonalConfig());
    expect(modeAMeta.resource).toBe("http://127.0.0.1:8787/mcp");
    expect(modeAMeta.authorization_servers).toEqual([]);
    expect(modeAMeta.jwks_uri).toBeUndefined();
    expect(modeAMeta.bearer_methods_supported).toEqual(["header"]);
  });

  it("supports RS256 and EdDSA OAuth JWTs, rejects alg:none, and enforces scope & SoD helpers", async () => {
    const now = BASE_TIME_MS;
    const nowSec = Math.floor(now / 1000);

    const rsaPair = await generateKeyPair("RS256");
    const edPair = await generateKeyPair("EdDSA");
    const rsaJwk = { ...(await exportJWK(rsaPair.publicKey)), kid: "rsa-1", alg: "RS256", use: "sig" };
    const edJwk = { ...(await exportJWK(edPair.publicKey)), kid: "ed-1", alg: "EdDSA", use: "sig" };

    const auth = createAuth({
      config: makeRequiredConfig(),
      clock: { now: () => now },
      jwksResolver: createLocalJWKSet({ keys: [rsaJwk, edJwk] }),
    });

    const rsaToken = await new SignJWT({ tenant_id: "t-rsa", plan: "pro", scope: "skills:read mcp:invoke" })
      .setProtectedHeader({ alg: "RS256", kid: "rsa-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("u-rsa")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 60)
      .sign(rsaPair.privateKey);

    const rsaPrincipal = await auth.authenticate(
      new Request("https://mcp.agentsea.space/mcp", {
        headers: { Authorization: `Bearer ${rsaToken}` },
      })
    );
    expect(rsaPrincipal.tenantId).toBe("t-rsa");
    expect(rsaPrincipal.plan).toBe("pro");

    const edToken = await new SignJWT({ tenant_id: "t-ed", scope: "mcp:manage" })
      .setProtectedHeader({ alg: "EdDSA", kid: "ed-1" })
      .setIssuer("https://auth.agentsea.space")
      .setAudience("https://mcp.agentsea.space/mcp")
      .setSubject("u-ed")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 60)
      .sign(edPair.privateKey);

    const edPrincipal = await auth.authenticate(
      new Request("https://mcp.agentsea.space/api/v1/skills", {
        headers: { Authorization: `Bearer ${edToken}` },
      })
    );
    expect(edPrincipal.tenantId).toBe("t-ed");
    expect(edPrincipal.scopes).toEqual(["mcp:manage"]);

    // alg:none unsecured JWT MUST fail closed
    const algNoneToken = [
      Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url"),
      Buffer.from(
        JSON.stringify({
          iss: "https://auth.agentsea.space",
          aud: "https://mcp.agentsea.space/mcp",
          sub: "attacker",
          exp: nowSec + 300,
        })
      ).toString("base64url"),
      "",
    ].join(".");
    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("https://mcp.agentsea.space/mcp", {
            headers: { Authorization: `Bearer ${algNoneToken}` },
          })
        ),
      "invalid_token",
      401
    );

    // Scope enforcement (E-mcp-gateway-003) and SoD enforcement (E-mcp-gateway-002)
    const scopeErr = await expectGatewayError(
      () => requireScope(rsaPrincipal, SCOPES.MCP_MANAGE),
      "insufficient_scope",
      403
    );
    expect(scopeErr.specId).toBe("E-mcp-gateway-003");

    const conflicting: Principal = {
      ...edPrincipal,
      scopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
    };
    expect(hasSeparationOfDutiesConflict(conflicting)).toBe(true);
    expect(hasSeparationOfDutiesConflict(edPrincipal)).toBe(false);
    const sodErr = await expectGatewayError(
      () => assertSeparationOfDuties(conflicting),
      "separation_of_duties",
      403
    );
    expect(sodErr.specId).toBe("E-mcp-gateway-002");
  });

  it("authenticates console cookies via authenticate() and defense-in-depth rejects forged mcp:invoke session", async () => {
    const now = BASE_TIME_MS;
    const secret = "another-console-secret-key-at-least-32-chars";
    const auth = createAuth({
      config: makePersonalConfig({ CONSOLE_SESSION_SECRET: secret }),
      clock: { now: () => now },
    });

    const session = auth.createConsoleSession({
      tenantId: "personal",
      subject: "owner",
      plan: "free",
      scopes: [...CONSOLE_ADMIN_SCOPES],
      roles: ["owner"],
      authMethod: "personal",
    });

    // Direct auth.authenticate() accepts console cookie on GET and requires CSRF on POST
    const viaGet = await auth.authenticate(
      new Request("http://127.0.0.1:8787/api/v1/skills", {
        method: "GET",
        headers: { Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${session.token}` },
      })
    );
    expect(viaGet.tenantId).toBe("personal");
    expect(viaGet.scopes).not.toContain(SCOPES.MCP_INVOKE);

    await expectGatewayError(
      () =>
        auth.authenticate(
          new Request("http://127.0.0.1:8787/api/v1/connections", {
            method: "POST",
            headers: { Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${session.token}` },
          })
        ),
      "invalid_token",
      401
    );

    const viaPost = await auth.authenticate(
      new Request("http://127.0.0.1:8787/api/v1/connections", {
        method: "POST",
        headers: {
          Cookie: `${CONSOLE_SESSION_COOKIE_NAME}=${session.token}`,
          [CONSOLE_CSRF_HEADER_NAME]: session.csrfToken,
        },
      })
    );
    expect(viaPost.subject).toBe("owner");

    // Defense-in-depth: even if an attacker or legacy code encrypted a session with mcp:invoke, openConsoleSession rejects it with 403 E-mcp-gateway-002
    const derivedKey = createHash("sha256")
      .update("ags-console-session-key:v1:")
      .update(secret, "utf8")
      .digest();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", derivedKey, iv);
    cipher.setAAD(Buffer.from("ags_console_session:v1", "utf8"));
    const forgedPayload = JSON.stringify({
      v: 1,
      tenantId: "personal",
      subject: "owner",
      plan: "free",
      scopes: [SCOPES.MCP_MANAGE, SCOPES.MCP_INVOKE],
      roles: ["owner"],
      authMethod: "personal",
      csrfToken: "0123456789abcdef0123456789abcdef",
      issuedAt: now,
      expiresAt: now + 60_000,
    });
    const ct = Buffer.concat([cipher.update(forgedPayload, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    const forgedToken = `v1.${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;

    const forgedErr = await expectGatewayError(
      () => openConsoleSession(forgedToken, secret, { nowMs: now }),
      "separation_of_duties",
      403
    );
    expect(forgedErr.specId).toBe("E-mcp-gateway-002");

    // Clear cookie helper produces HttpOnly; SameSite=Strict; Path=/console; Max-Age=0
    const clearHeader = buildClearConsoleSessionCookie(true);
    expect(clearHeader).toContain("Max-Age=0");
    expect(clearHeader).toContain("HttpOnly");
    expect(clearHeader).toContain("SameSite=Strict");
    expect(clearHeader).toContain("Path=/console");
    expect(clearHeader).toContain("Secure");
  });
});
