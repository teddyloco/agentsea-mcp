import { describe, expect, it } from 'vitest';
import { createTestIssuer, ISSUER, RESOURCE } from '../../../test/helpers.js';
import { parseConfig } from '../../config.js';
import { protectedResourceMetadata } from '../../http-app.js';
import { createPersonalTokenVerifier, PERSONAL_ADMIN_SCOPES, PERSONAL_INVOKE_SCOPES } from '../personal-token.js';
import { bearerTokenOf, createTokenVerifier, principalOf } from '../verifier.js';

const invoke = 'ri9Vq3XkP7mLz2WdTn8YcB5hJf6AuEsG';
const admin = 'aK4tN8wQ2zXc7VbR5mYe9LpJhD3gSfUo';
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
    expect(parse({ PERSONAL_INVOKE_TOKEN: 'é9Ö8ñ7ü6ß5ç4å3ø2æ1þ0ðÿŝ' }).oauthEnabled).toBe(false);
    expect(
      parse({ PERSONAL_ADMIN_TOKEN: Array.from({ length: 4 }, () => crypto.randomUUID()).join('') }).oauthEnabled,
    ).toBe(false);
  });

  it('refuses guessable tokens: repeated, periodic, few distinct characters or low entropy', () => {
    const guessable = [
      'a'.repeat(32),
      'é'.repeat(16),
      'abcd'.repeat(8),
      '0123456789abcdef'.repeat(2),
      `${'0123456789abcdef'.repeat(2)}${'0123456789abcdef'.repeat(2)}`,
      'ab'.repeat(40),
      `${'x'.repeat(28)}a1b2c3d4e5f6`,
      '1234567812345678'.repeat(4),
    ];
    for (const token of guessable) {
      expect(() => parse({ PERSONAL_INVOKE_TOKEN: token }), token).toThrow(/random/);
      expect(() => parse({ PERSONAL_ADMIN_TOKEN: token }), token).toThrow(/random/);
    }
  });

  it('applies the per-character entropy threshold only below 48 characters', () => {
    // 8 distinct characters, about 2.66 bits each: refused at 47 characters, accepted at 51.
    const passphrase = 'tennessee.assesses.senses.at.nine.sea.tents.and.ten';
    expect(() => parse({ PERSONAL_INVOKE_TOKEN: passphrase.slice(0, 47) })).toThrow(/random/);
    expect(parse({ PERSONAL_INVOKE_TOKEN: passphrase }).personalInvokeToken).toBe(passphrase);
    // `openssl rand -hex 16` output: 32 hex characters, under the threshold length, still accepted.
    const hex16 = '3f9c1a7e5b2d8046c1e7a93b5f0d2c84';
    expect(parse({ PERSONAL_ADMIN_TOKEN: hex16 }).personalAdminToken).toBe(hex16);
  });

  it('refuses personal-only instances that ask for features needing AgentSea sign-in', () => {
    for (const flag of ['CONSOLE_ENABLED', 'KIT_SKILLS_ENABLED', 'EMA_ENABLED']) {
      expect(() => parse({ PERSONAL_ADMIN_TOKEN: admin, [flag]: 'true' }), flag).toThrow(
        new RegExp(`${flag}=true needs OAUTH_ISSUER`),
      );
    }
  });

  it('refuses unsafe combinations at startup', () => {
    for (const token of ['', 'x'.repeat(31), 'é9Ö8ñ7ü6ß5ç4å3ø2æ1', `akema_${admin}`, `${admin} `, `${invoke}\n`]) {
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
