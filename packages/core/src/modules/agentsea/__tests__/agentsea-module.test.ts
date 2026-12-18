import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectClient, createTestApp, RESOURCE } from '../../../../test/helpers.js';
import { parseConfig } from '../../../config.js';
import { createGatewayApp } from '../../../http-app.js';
import { createStaticSkillProvider } from '../../../skills/skill-provider.js';
import { openNodeSqlite } from '../../../store/node-sqlite.js';
import { ensureSchema } from '../../../store/sql.js';
import { buildClientConfigs } from '../client-config.js';
import { issueSkillLease, LEASE_TTL_SECONDS, leaseKeyBytes, revokeSkillLease, verifySkillLease } from '../leases.js';
import { readShieldQuotaStatus } from '../shield.js';

const shield = 'http://127.0.0.1:8080';
const key = 'k'.repeat(32);
const binding = { sub: 'user-1', aud: RESOURCE, kitId: 'personal', skillSlug: 'agentsea-mcp-getting-started', key };
const env = { AGENTSEA_MODULE_ENABLED: 'true', AGENTSEA_LEASE_HMAC_KEY: key, AGS_SHIELD_URL: shield };

describe('Shield projection', () => {
  it('reads only the fixed status path and projects counts without identities or credentials', async () => {
    const status = await readShieldQuotaStatus(shield, async (url, init) => {
      expect(url).toBe(`${shield}/api/v1/status`);
      expect(init).toMatchObject({ method: 'GET', redirect: 'error', signal: expect.any(AbortSignal) });
      return Response.json({
        status: 'HEALTHY',
        version: '1.2.3',
        routingStrategy: 'round-robin',
        uptimeSeconds: 45,
        accountStateCounts: { total: 3, enabled: 2, ready: 1, cooling: 1, disabled: 1, secret: 'private' },
        accountReservations: [
          { active: true, reservedAccounts: ['private'], allowKeyIds: ['private'], denyKeyIds: ['private'] },
        ],
        metrics: { inflight: 2, waiting: 3, secret: 'private' },
        connections: ['private'],
      });
    });
    expect(status).toMatchObject({
      available: true,
      accounts: { total: 3, ready: 1, cooling: 1 },
      reservations: { total: 1, activeCount: 1, reservedAccountCount: 1 },
      metrics: { inflight: 2, waiting: 3 },
    });
    expect(JSON.stringify(status)).not.toContain('private');
  });

  it('bounds bodies, redacts errors and blocks private targets outside loopback', async () => {
    const fail = vi.fn(async () => {
      throw new DOMException('private', 'TimeoutError');
    });
    expect(await readShieldQuotaStatus('https://192.168.1.1', fail)).toMatchObject({ available: false });
    expect(fail).not.toHaveBeenCalled();
    const result = await readShieldQuotaStatus(shield, fail);
    expect(result).toMatchObject({ available: false, status: 'UNAVAILABLE' });
    expect(JSON.stringify(result)).not.toContain('private');
    const oversized = async () => Response.json({ status: 'OK', value: 'x'.repeat(131072) });
    expect(await readShieldQuotaStatus(shield, oversized)).toMatchObject({ available: false });
  });
});

describe('AgentSea leases and discovery', () => {
  let db: ReturnType<typeof openNodeSqlite>;
  beforeEach(async () => {
    db = openNodeSqlite();
    await ensureSchema(db);
  });
  afterEach(() => {
    vi.useRealTimers();
    db.close();
  });

  it('serves PAT-only discovery and requires management rights on the Shield route', async () => {
    const invoke = 'i'.repeat(32);
    const admin = 'a'.repeat(32);
    const config = parseConfig(
      {
        MCP_RESOURCE_URL: RESOURCE,
        PERSONAL_ADMIN_TOKEN: admin,
        PERSONAL_ACCESS_TOKEN: invoke,
        MODULES: 'agentsea',
      },
      { version: 'test' },
    );
    const app = createGatewayApp({ config, skills: await createStaticSkillProvider({}), db });
    const request = (path: string, token?: string) =>
      app.fetch(
        new Request(new URL(path, RESOURCE), {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        }),
      );
    const caps = await (await request('/api/v1/capabilities')).json();
    expect(caps).toMatchObject({ auth: { authorizationServers: [], personalBearer: true } });
    const path = '/api/v1/agentsea/shield';
    expect((await request(path)).status).toBe(401);
    expect((await request(path, invoke)).status).toBe(403);
    expect(await (await request(path, admin)).json()).toMatchObject({ available: false });
  });

  it('checks decoded key length and supports hex, base64 and UTF-8', () => {
    expect(leaseKeyBytes('6b'.repeat(32))).toEqual(leaseKeyBytes(key));
    expect(leaseKeyBytes(btoa(key))).toEqual(leaseKeyBytes(key));
    for (const bad of ['short', `hex:${'00'.repeat(31)}`, `base64:${btoa('x'.repeat(31))}`]) {
      expect(() => leaseKeyBytes(bad)).toThrow();
    }
  });

  it('validates the signature, subject, audience, bindings, expiration and persistent revocation', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const context = { ...binding, db };
    const { token, expiresAt } = await issueSkillLease(context);
    expect(expiresAt).toBe(Math.floor(Date.now() / 1000) + LEASE_TTL_SECONDS);
    expect(await verifySkillLease(context, token)).toMatchObject({ sub: binding.sub, exp: expiresAt });
    for (const change of [
      { sub: 'other' },
      { aud: `${RESOURCE}/` },
      { kitId: 'x' },
      { skillSlug: 'x' },
      { key: 'z'.repeat(32) },
    ]) {
      expect(await verifySkillLease({ ...context, ...change }, token)).toBeNull();
    }
    for (const bad of ['.', `${token}.`, `x${token.slice(1)}`, `${token.slice(0, -1)}!`]) {
      expect(await verifySkillLease(context, bad)).toBeNull();
    }
    expect(await revokeSkillLease({ ...context, sub: 'other' }, token)).toBe(false);
    expect(await revokeSkillLease(context, token)).toBe(true);
    expect(await verifySkillLease(context, token)).toBeNull();
    const fresh = await issueSkillLease(context);
    vi.setSystemTime(fresh.expiresAt * 1000);
    expect(await verifySkillLease(context, fresh.token)).toBeNull();
  });

  it('fails closed when the revocation table is unavailable', async () => {
    const context = { ...binding, db };
    const { token } = await issueSkillLease(context);
    await db.prepare('DROP TABLE agentsea_lease_revocations').run();
    await expect(verifySkillLease(context, token)).rejects.toThrow();
  });

  it('publishes only public discovery data and serves all five client snippets through MCP', async () => {
    const { fetchApp, issuer } = await createTestApp(
      { ...env, PERSONAL_INVOKE_TOKEN: 'i'.repeat(32), GATEWAY_OWNER_SUBJECT: 'user-1' },
      { db },
    );
    const response = await fetchApp('https://gw.test/llms.txt');
    expect(response.headers.get('content-type')).toMatch(/^text\/plain; charset=utf-8/i);
    expect(response.headers.get('cache-control')).toBe('public, max-age=300');
    const text = await response.text();
    for (const value of ['# AgentSea MCP Gateway', RESOURCE, 'shield_quota_status', 'personal bearer', 'OAuth']) {
      expect(text).toContain(value);
    }
    for (const secret of [shield, key, 'user-1', 'i'.repeat(32)]) expect(text).not.toContain(secret);
    const client = await connectClient(fetchApp, await issuer.sign());
    try {
      for (const [name, snippet] of Object.entries(buildClientConfigs(RESOURCE))) {
        const result = await client.callTool({ name: 'agentsea_client_setup', arguments: { client: name } });
        expect(result.content).toEqual([
          { type: 'text', text: typeof snippet === 'string' ? snippet : JSON.stringify(snippet) },
        ]);
      }
    } finally {
      await client.close();
    }
  });

  it('binds real MCP issuance to the caller and refuses mixed-duty or cross-owner revocation', async () => {
    const { issuer, fetchApp } = await createTestApp({ MODULES: 'agentsea', AGENTSEA_LEASE_HMAC_KEY: key }, { db });
    const client = await connectClient(fetchApp, await issuer.sign());
    try {
      const issue = (skillSlug: string) =>
        client.callTool({ name: 'agentsea_skill_lease_issue', arguments: { skillSlug, kitId: 'personal' } });
      expect((await issue('missing')).isError).toBe(true);
      const issued = await issue(binding.skillSlug);
      if (!Array.isArray(issued.content)) throw new Error('Missing tool output');
      const first = issued.content[0];
      if (first?.type !== 'text') throw new Error('Missing lease');
      const { token } = JSON.parse(first.text);
      const verify = () => client.callTool({ name: 'agentsea_skill_lease_verify', arguments: { token } });
      expect(JSON.stringify((await verify()).content)).toContain(binding.skillSlug);
      const revoke = async (scope: string, sub = binding.sub) =>
        fetchApp('https://gw.test/api/v1/agentsea/leases/revoke', {
          method: 'POST',
          body: JSON.stringify({ token }),
          headers: {
            Authorization: `Bearer ${await issuer.sign({ scope, sub })}`,
            'Content-Type': 'application/json',
          },
        });
      expect((await revoke('skills:read')).status).toBe(403);
      expect((await revoke('mcp:manage mcp:invoke')).status).toBe(403);
      expect((await revoke('mcp:manage', 'other')).status).toBe(400);
      expect((await revoke('mcp:manage')).status).toBe(204);
      expect((await verify()).content).toEqual([{ type: 'text', text: '{"valid":false}' }]);
    } finally {
      await client.close();
    }
  });
});
