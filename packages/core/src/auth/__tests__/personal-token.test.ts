import { describe, expect, it } from 'vitest';
import { connectClient, createTestIssuer, ISSUER, RESOURCE } from '../../../test/helpers.js';
import { parseConfig } from '../../config.js';
import { createGatewayApp, protectedResourceMetadata } from '../../http-app.js';
import { createStaticSkillProvider } from '../../skills/skill-provider.js';
import { openNodeSqlite } from '../../store/node-sqlite.js';
import { ensureSchema } from '../../store/sql.js';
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

describe('several personal invoke tokens (PERSONAL_INVOKE_TOKENS)', () => {
  const extraA = 'Zp3Lw8Qe5Rt1Yu7Io2Pa9Sd4Fg6Hj0Kx';
  const extraB = 'Mn7Bv2Cx9Za4Sd6Fg1Hj8Kl3Qw5Er0Ty';
  // 17 distinct valid tokens: rotations of a token of 32 distinct characters.
  const rotations = Array.from({ length: 17 }, (_, i) => `${extraA.slice(i)}${extraA.slice(0, i)}`);

  async function appWith(env: Record<string, string>) {
    const db = openNodeSqlite();
    await ensureSchema(db);
    const config = parse({ MODULES: 'agentsea', AGENTSEA_LEASE_HMAC_KEY: 'k'.repeat(32), ...env });
    const app = createGatewayApp({ config, skills: await createStaticSkillProvider({}), db });
    const fetchApp = async (input: string | URL | Request, init?: RequestInit) => app.fetch(new Request(input, init));
    // A management route: needs mcp:manage, answers 401 to an unknown token and 403 to an invoke token.
    const revoke = (token: string) =>
      fetchApp(new URL('/api/v1/agentsea/leases/revoke', RESOURCE), {
        method: 'POST',
        body: '{}',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      });
    return { db, fetchApp, revoke };
  }

  it('grants every extra token exactly the invoke scopes as the same owner and keeps them out of config', async () => {
    const config = parse({
      PERSONAL_INVOKE_TOKEN: invoke,
      PERSONAL_INVOKE_TOKENS: ` ${extraA} ,${extraB} `,
      PERSONAL_ADMIN_TOKEN: admin,
      GATEWAY_OWNER_SUBJECT: 'owner',
    });
    expect(config.oauthEnabled).toBe(false);
    expect(config.personalInvokeTokens).toEqual([extraA, extraB]);
    expect(Object.keys(config)).not.toContain('personalInvokeTokens');
    for (const token of [extraA, extraB]) expect(JSON.stringify(config)).not.toContain(token);
    const verifier = createTokenVerifier(config);
    for (const token of [invoke, extraA, extraB]) {
      const info = await verifier.verifyAccessToken(token);
      expect(info).toMatchObject({
        clientId: 'personal-invoke',
        scopes: PERSONAL_INVOKE_SCOPES,
        extra: { subject: 'owner', principalKind: 'user', personal: true },
      });
      expect(bearerTokenOf(principalOf(info))).toBeUndefined();
    }
    expect((await verifier.verifyAccessToken(admin)).clientId).toBe('personal-admin');

    // Extra tokens alone turn on PAT-only mode and advertise the personal bearer.
    const only = await appWith({ PERSONAL_INVOKE_TOKENS: extraA });
    try {
      const caps = await (await only.fetchApp(new URL('/api/v1/capabilities', RESOURCE))).json();
      expect(caps).toMatchObject({ auth: { authorizationServers: [], personalBearer: true } });
      const client = await connectClient(only.fetchApp, extraA);
      try {
        expect(Array.isArray((await client.listTools()).tools)).toBe(true);
      } finally {
        await client.close();
      }
    } finally {
      only.db.close();
    }
    const verifyOnly = createPersonalTokenVerifier(parse({ PERSONAL_INVOKE_TOKENS: extraA }));
    expect((await verifyOnly(extraA))?.scopes).toEqual([...PERSONAL_INVOKE_SCOPES]);
    for (const token of [extraB, `${extraA}x`, extraA.slice(1), '']) expect(await verifyOnly(token)).toBeUndefined();
  });

  it('never lets an extra token reach a management route', async () => {
    const { db, revoke } = await appWith({
      PERSONAL_INVOKE_TOKENS: `${extraA},${extraB}`,
      PERSONAL_ADMIN_TOKEN: admin,
    });
    try {
      for (const token of [extraA, extraB]) {
        const refused = await revoke(token);
        expect(refused.status).toBe(403);
        expect(refused.headers.get('www-authenticate')).toContain('insufficient_scope');
      }
      // The admin token passes the scope check and fails only on the empty body.
      expect((await revoke(admin)).status).toBe(400);
    } finally {
      db.close();
    }
  });

  it('keeps the empty extra list and all personal fields private with only PERSONAL_INVOKE_TOKEN set', () => {
    const config = parse({ PERSONAL_INVOKE_TOKEN: invoke });
    expect(config.personalInvokeTokens).toEqual([]);
    expect(Object.keys(config).filter((key) => key.startsWith('personal'))).toEqual([]);
    expect(JSON.stringify(config)).not.toContain(invoke);
  });

  it('accepts an empty list, trims spaces and tabs and allows one trailing comma', () => {
    const empty = parse({ PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_INVOKE_TOKENS: '' });
    expect(empty.personalInvokeTokens).toEqual([]);
    const config = parse({ PERSONAL_INVOKE_TOKENS: `\t${extraA} , \t${extraB}\t,` });
    expect(config.personalInvokeTokens).toEqual([extraA, extraB]);
  });

  it('refuses bad lists at startup, naming the variable but never a value', () => {
    const fullList = rotations.slice(0, 16).join(', ');
    expect(parse({ PERSONAL_INVOKE_TOKENS: fullList }).personalInvokeTokens).toHaveLength(16);
    const cases: [string, Record<string, string>, RegExp][] = [
      ['empty middle', { PERSONAL_INVOKE_TOKENS: `${extraA},,${extraB}` }, /entry 2: empty$/],
      ['leading comma', { PERSONAL_INVOKE_TOKENS: `,${extraA}` }, /entry 1: empty$/],
      ['only commas and spaces', { PERSONAL_INVOKE_TOKENS: ' , ,' }, /entry 1: empty$/],
      ['two trailing commas', { PERSONAL_INVOKE_TOKENS: `${extraA},,` }, /entry 2: empty$/],
      ['short after gap', { PERSONAL_INVOKE_TOKENS: `${extraA},,short` }, /entry 3: .*at least 32 bytes/],
      ['newline', { PERSONAL_INVOKE_TOKENS: `${extraA},${extraB}\n` }, /entry 2: .*no whitespace/],
      ['non-breaking space', { PERSONAL_INVOKE_TOKENS: `${extraA},\u00a0${extraB}` }, /entry 2: .*no whitespace/],
      ['duplicate', { PERSONAL_INVOKE_TOKENS: `${extraA},${extraB}, ${extraA}` }, /entry 3: repeats an earlier entry/],
      [
        'equal to invoke',
        { PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_INVOKE_TOKENS: `${extraA},${invoke}` },
        /entry 2: repeats PERSONAL_INVOKE_TOKEN/,
      ],
      ['equal to alias', { PERSONAL_ACCESS_TOKEN: invoke, PERSONAL_INVOKE_TOKENS: invoke }, /entry 1: repeats/],
      [
        'equal to admin',
        { PERSONAL_ADMIN_TOKEN: admin, PERSONAL_INVOKE_TOKENS: `${extraA},${admin}` },
        /entry 2: must differ from PERSONAL_ADMIN_TOKEN/,
      ],
      ['short', { PERSONAL_INVOKE_TOKENS: `${extraA},${extraB.slice(0, 31)}` }, /entry 2: .*at least 32 bytes/],
      ['whitespace', { PERSONAL_INVOKE_TOKENS: `${extraA} ${extraB}` }, /entry 1: .*no whitespace/],
      ['akema prefix', { PERSONAL_INVOKE_TOKENS: `akema_${extraA}` }, /entry 1: .*akema_/],
      ['guessable', { PERSONAL_INVOKE_TOKENS: `${extraA},${'ab'.repeat(20)}` }, /entry 2: .*random/],
      [
        '16 tokens and two trailing commas',
        { PERSONAL_INVOKE_TOKENS: `${fullList},,` },
        /^PERSONAL_INVOKE_TOKENS entry 17: empty$/,
      ],
      [
        '17 valid tokens',
        { PERSONAL_INVOKE_TOKENS: rotations.join(',') },
        /^PERSONAL_INVOKE_TOKENS lists at most 16 tokens$/,
      ],
    ];
    const values = [invoke, admin, extraA, extraB, extraB.slice(0, 31), 'short', 'ab'.repeat(20), ...rotations];
    for (const [name, env, message] of cases) {
      let error: unknown;
      try {
        parse(env);
      } catch (caught) {
        error = caught;
      }
      expect(error, name).toBeInstanceOf(Error);
      const text = (error as Error).message;
      expect(text, name).toMatch(/^PERSONAL_INVOKE_TOKENS /);
      expect(text, name).toMatch(message);
      for (const value of values) expect(text, name).not.toContain(value);
    }
  });

  it('refuses a removed extra token with 401 while the remaining tokens keep working', async () => {
    const before = await appWith({ PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_INVOKE_TOKENS: `${extraA},${extraB}` });
    const after = await appWith({ PERSONAL_INVOKE_TOKEN: invoke, PERSONAL_INVOKE_TOKENS: extraB });
    try {
      // 403 insufficient_scope means authenticated as invoke; 401 means unknown.
      for (const token of [invoke, extraA, extraB]) expect((await before.revoke(token)).status).toBe(403);
      expect((await after.revoke(extraA)).status).toBe(401);
      for (const token of [invoke, extraB]) expect((await after.revoke(token)).status).toBe(403);
      await expect(connectClient(after.fetchApp, extraA)).rejects.toThrow();
      const client = await connectClient(after.fetchApp, extraB);
      try {
        expect(Array.isArray((await client.listTools()).tools)).toBe(true);
      } finally {
        await client.close();
      }
    } finally {
      before.db.close();
      after.db.close();
    }
  });
});
