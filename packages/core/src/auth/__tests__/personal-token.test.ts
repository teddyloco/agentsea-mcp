import { describe, expect, it } from 'vitest';
import { createTestIssuer, ISSUER, RESOURCE } from '../../../test/helpers.js';
import { parseConfig } from '../../config.js';
import { protectedResourceMetadata } from '../../http-app.js';
import { createPersonalTokenVerifier, PERSONAL_ADMIN_SCOPES, PERSONAL_INVOKE_SCOPES } from '../personal-token.js';
import { bearerTokenOf, createTokenVerifier, principalOf } from '../verifier.js';

const invoke = 'i'.repeat(32);
const admin = 'a'.repeat(32);
const parse = (env: Record<string, string>) => parseConfig({ MCP_RESOURCE_URL: RESOURCE, ...env }, { version: 'test' });

describe('personal bearer authentication', () => {
  it('pins both roles to the owner, separates duties and keeps both out of delegated exchange', async () => {
    const config = parse({
      PERSONAL_INVOKE_TOKEN: invoke,
      PERSONAL_ADMIN_TOKEN: admin,
      GATEWAY_OWNER_SUBJECT: 'owner',
    });
    expect(config.oauthEnabled).toBe(false);
    expect(JSON.stringify(config)).not.toContain(invoke);
    expect(JSON.stringify(config)).not.toContain(admin);
    expect(config.issuer).toBe(new URL(RESOURCE).origin);
    expect(protectedResourceMetadata(config).authorization_servers).toEqual([]);
    const verifier = createTokenVerifier(config);
    for (const [token, clientId, scopes] of [
      [invoke, 'personal-invoke', PERSONAL_INVOKE_SCOPES],
      [admin, 'personal-admin', PERSONAL_ADMIN_SCOPES],
    ] as const) {
      const info = await verifier.verifyAccessToken(token);
      expect(info).toMatchObject({
        clientId,
        scopes,
        extra: { subject: 'owner', principalKind: 'user', personal: true },
      });
      expect(info.resource?.href).toBe(RESOURCE);
      expect(info.expiresAt).toBeGreaterThan(Date.now() / 1000);
      expect(info.expiresAt).toBeLessThanOrEqual(Date.now() / 1000 + 3600);
      expect(bearerTokenOf(principalOf(info))).toBeUndefined();
    }
    expect(PERSONAL_INVOKE_SCOPES).not.toContain('mcp:manage');
    expect(PERSONAL_ADMIN_SCOPES).not.toContain('mcp:invoke');
    await expect(verifier.verifyAccessToken('unknown')).rejects.toThrow(/invalid/i);
  });

  it('supports alias and admin-only startup, with generic mismatches of any length', async () => {
    const verify = createPersonalTokenVerifier(parse({ PERSONAL_ACCESS_TOKEN: invoke }));
    expect((await verify(invoke))?.extra).toMatchObject({ subject: 'agentsea:personal' });
    for (const token of ['', 'x', `${invoke}x`, `x${invoke.slice(1)}`, `${invoke.slice(1)}x`]) {
      expect(await verify(token)).toBeUndefined();
    }
    expect(parse({ PERSONAL_ADMIN_TOKEN: admin }).oauthEnabled).toBe(false);
    expect(parse({ PERSONAL_ACCESS_TOKEN: invoke, PERSONAL_INVOKE_TOKEN: invoke }).personalInvokeToken).toBe(invoke);
    expect(parse({ PERSONAL_INVOKE_TOKEN: 'é'.repeat(16) }).oauthEnabled).toBe(false);
  });

  it('refuses unsafe combinations at startup', () => {
    for (const token of ['', 'x'.repeat(31), 'é'.repeat(15), `akema_${admin}`, `${admin} `, `${invoke}\n`]) {
      expect(() => parse({ PERSONAL_ADMIN_TOKEN: token })).toThrow();
    }
    expect(() => parse({ PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_ACCESS_TOKEN: admin })).toThrow();
    expect(() => parse({ PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_ADMIN_TOKEN: invoke })).toThrow();
    expect(() =>
      parse({ MCP_RESOURCE_URL: 'http://localhost/mcp', AUTH_MODE: 'disabled', PERSONAL_ADMIN_TOKEN: admin }),
    ).toThrow();
    expect(() => parse({})).toThrow(/OAUTH_ISSUER/);
  });

  it('falls through to real JWT verification only when OAuth is enabled', async () => {
    const issuer = await createTestIssuer();
    const jwt = await issuer.sign();
    const config = parse({ PERSONAL_ACCESS_TOKEN: invoke, OAUTH_ISSUER: ISSUER });
    const verifier = createTokenVerifier(config, issuer.keySet);
    expect((await verifier.verifyAccessToken(invoke)).clientId).toBe('personal-invoke');
    expect(bearerTokenOf(principalOf(await verifier.verifyAccessToken(jwt)))).toBe(jwt);
    const personal = createTokenVerifier(parse({ PERSONAL_ACCESS_TOKEN: invoke }), issuer.keySet);
    await expect(personal.verifyAccessToken(jwt)).rejects.toThrow(/invalid/i);
  });
});
