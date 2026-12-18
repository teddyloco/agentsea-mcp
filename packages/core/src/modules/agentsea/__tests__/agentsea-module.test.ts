import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectClient, createTestApp, RESOURCE } from '../../../../test/helpers.js';
import type { Principal } from '../../../auth/verifier.js';
import { parseConfig } from '../../../config.js';
import { createGatewayApp } from '../../../http-app.js';
import type { SkillProvider } from '../../../skills/skill-provider.js';
import { createStaticSkillProvider } from '../../../skills/skill-provider.js';
import { openNodeSqlite } from '../../../store/node-sqlite.js';
import { ensureSchema } from '../../../store/sql.js';
import type { ModuleServices } from '../../module.js';
import { buildClientConfigs } from '../client-config.js';
import { issueSkillLease, LEASE_TTL_SECONDS, leaseKeyBytes, revokeSkillLease, verifySkillLease } from '../leases.js';
import { readShieldQuotaStatus } from '../shield.js';
import { registerAgentseaTools } from '../tools.js';

const shield = 'http://127.0.0.1:8080';
const key = 'k'.repeat(32);
const PAT_INVOKE = 'ri9Vq3XkP7mLz2WdTn8YcB5hJf6AuEsG';
const PAT_ADMIN = 'aK4tN8wQ2zXc7VbR5mYe9LpJhD3gSfUo';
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

  async function patApp(env: Record<string, string>) {
    const config = parseConfig(
      {
        MCP_RESOURCE_URL: RESOURCE,
        PERSONAL_ADMIN_TOKEN: PAT_ADMIN,
        PERSONAL_ACCESS_TOKEN: PAT_INVOKE,
        MODULES: 'agentsea',
        ...env,
      },
      { version: 'test' },
    );
    const app = createGatewayApp({ config, skills: await createStaticSkillProvider({}), db });
    return (path: string, token?: string) =>
      app.fetch(new Request(new URL(path, RESOURCE), { headers: token ? { Authorization: `Bearer ${token}` } : {} }));
  }
  const shieldPath = '/api/v1/agentsea/shield';
  const operatorEnv = {
    MODULES: 'gateway,agentsea',
    OBSERVABILITY_ENABLED: 'true',
    OBSERVABILITY_OPERATOR_SUBJECTS: 'agentsea:personal',
  };

  it('serves PAT-only discovery and answers the Shield route only to the named instance operator', async () => {
    const request = await patApp({});
    const caps = await (await request('/api/v1/capabilities')).json();
    expect(caps).toMatchObject({ auth: { authorizationServers: [], personalBearer: true } });
    expect((await request(shieldPath)).status).toBe(401);
    // No operator is named, so the view is off even for the admin PAT.
    expect((await request(shieldPath, PAT_ADMIN)).status).toBe(404);

    const operator = await patApp(operatorEnv);
    expect((await operator(shieldPath)).status).toBe(401);
    const invoked = await operator(shieldPath, PAT_INVOKE);
    expect(invoked.status).toBe(403);
    expect(invoked.headers.get('www-authenticate')).toContain('insufficient_scope');
    expect(await (await operator(shieldPath, PAT_ADMIN)).json()).toMatchObject({ available: false });
  });

  it('refuses and audits an admin PAT whose subject is not a named operator', async () => {
    const request = await patApp({ ...operatorEnv, OBSERVABILITY_OPERATOR_SUBJECTS: 'someone-else' });
    const refused = await request(shieldPath, PAT_ADMIN);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ error: 'principal_not_allowed' });
    expect(refused.headers.get('www-authenticate')).toContain('Bearer');
    const rows = await db
      .prepare("SELECT outcome FROM audit_events WHERE action = 'agentsea.shield.read'")
      .all<{ outcome: string }>();
    expect(rows.results).toEqual([{ outcome: 'denied' }]);
  });

  it('lists the Shield tool only for a named operator holding observability:operator', async () => {
    const env = { ...operatorEnv, PERSONAL_INVOKE_TOKEN: PAT_INVOKE, PERSONAL_ADMIN_TOKEN: PAT_ADMIN };
    const tools = async (token: string, overrides: Record<string, string> = {}) => {
      const { fetchApp } = await createTestApp({ ...env, ...overrides }, { db });
      const client = await connectClient(fetchApp, token);
      try {
        return (await client.listTools()).tools.map((tool) => tool.name);
      } finally {
        await client.close();
      }
    };
    expect(await tools(PAT_ADMIN)).toContain('shield_quota_status');
    expect(await tools(PAT_INVOKE)).not.toContain('shield_quota_status');
    expect(await tools(PAT_ADMIN, { OBSERVABILITY_OPERATOR_SUBJECTS: 'someone-else' })).toContain(
      'shield_quota_status',
    );
    const { fetchApp } = await createTestApp({ ...env, OBSERVABILITY_OPERATOR_SUBJECTS: 'someone-else' }, { db });
    const client = await connectClient(fetchApp, PAT_ADMIN);
    try {
      const refused = await client.callTool({ name: 'shield_quota_status', arguments: {} });
      expect(refused.isError).toBe(true);
      expect(JSON.stringify(refused.content)).toContain('principal_not_allowed');
    } finally {
      await client.close();
    }
  });

  it('refuses Shield to a named operator whose token holds mcp:manage but not observability:operator', async () => {
    const { fetchApp, issuer } = await createTestApp(
      { ...env, ...operatorEnv, OBSERVABILITY_OPERATOR_SUBJECTS: 'user-1' },
      { db },
    );
    const manageOnly = await issuer.sign({ sub: 'user-1', scope: 'mcp:manage' });
    const operator = await issuer.sign({ sub: 'user-1', scope: 'mcp:manage observability:operator' });
    const route = (token: string) =>
      fetchApp(new URL(shieldPath, RESOURCE), { headers: { Authorization: `Bearer ${token}` } });
    const tools = async (token: string) => {
      const client = await connectClient(fetchApp, token);
      try {
        return (await client.listTools()).tools.map((tool) => tool.name);
      } finally {
        await client.close();
      }
    };

    const refused = await route(manageOnly);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ error: 'insufficient_scope' });
    expect(refused.headers.get('www-authenticate')).toContain('scope="observability:operator"');
    expect(await tools(manageOnly)).not.toContain('shield_quota_status');
    // The same subject with the operator scope is served, so the refusal above is the scope alone.
    expect((await route(operator)).status).toBe(200);
    expect(await tools(operator)).toContain('shield_quota_status');
  });

  it('decodes a lease key only with an explicit prefix and checks its decoded length', () => {
    const bytes = leaseKeyBytes(key);
    expect(bytes).toEqual(new TextEncoder().encode(key));
    expect(leaseKeyBytes(`hex:${'6b'.repeat(32)}`)).toEqual(bytes);
    expect(leaseKeyBytes(`base64:${btoa(key)}`)).toEqual(bytes);
    expect(leaseKeyBytes(`utf8:${key}`)).toEqual(bytes);
    // Never sniffed: text that merely looks like hex or base64 keeps its UTF-8 bytes.
    expect(leaseKeyBytes('6b'.repeat(32))).toHaveLength(64);
    expect(leaseKeyBytes(btoa(key))).toEqual(new TextEncoder().encode(btoa(key)));
    for (const bad of ['short', `hex:${'00'.repeat(31)}`, `base64:${btoa('x'.repeat(31))}`, 'hex:zz', 'base64:!!']) {
      expect(() => leaseKeyBytes(bad)).toThrow();
    }
  });

  describe('lease entitlement', () => {
    const user: Principal = { kind: 'user', subject: 'user-1', clientId: 'c', scopes: ['skills:read'], expiresAt: 0 };
    const skills = (...uris: string[]): SkillProvider => ({
      list: async () => uris.map((uri) => ({ uri }) as never),
      get: async (uri) => (uris.includes(uri) ? ({ uri } as never) : undefined),
      read: async () => undefined,
    });
    const issue = async (services: Partial<ModuleServices>, skillSlug: string, kitId: string) => {
      const tools = new Map<string, (input: unknown) => Promise<{ isError?: boolean }>>();
      registerAgentseaTools(
        { registerTool: (name: string, _meta: unknown, handler: never) => tools.set(name, handler) } as never,
        { config: { agentseaLeaseHmacKey: key, resourceUrl: RESOURCE }, db, ...services } as ModuleServices,
        user,
      );
      return tools.get('agentsea_skill_lease_issue')?.({ skillSlug, kitId });
    };
    const kitSkills = {
      sync: async () => [{ kit: 'engineer', skills: [{ identity: '@agentkit/paid' }] }],
    } as unknown as ModuleServices['kitSkills'];

    it('refuses a kit lease while kit skills are off, however the kit id is spelled', async () => {
      const services = { skills: skills('skill://paid/SKILL.md', 'skill://agentsea/paid/SKILL.md') };
      for (const kitId of ['engineer', 'fake', 'Personal', 'personal ']) {
        expect((await issue(services, 'paid', kitId))?.isError, kitId).toBe(true);
      }
      expect((await issue(services, 'paid', 'personal'))?.isError).toBeUndefined();
    });

    it('refuses a kit id the caller does not own or a skill the kit does not list', async () => {
      const services = { skills: skills(), kitSkills };
      expect((await issue(services, 'paid', 'engineer'))?.isError).toBeUndefined();
      expect((await issue(services, 'paid', 'fake'))?.isError).toBe(true);
      expect((await issue(services, 'other', 'engineer'))?.isError).toBe(true);
    });

    it('matches the personal skill URI exactly, never by suffix', async () => {
      const services = { skills: skills('skill://vendor/stolen/SKILL.md', 'skill://mine/SKILL.md') };
      expect((await issue(services, 'stolen', 'personal'))?.isError).toBe(true);
      expect((await issue(services, 'mine', 'personal'))?.isError).toBeUndefined();
    });

    it('also leases the exact skill://agentsea/<slug> URI as personal, and no other publisher', async () => {
      const services = {
        skills: skills('skill://agentsea/synced/SKILL.md', 'skill://agentsea/deep/nested/SKILL.md'),
      };
      expect((await issue(services, 'synced', 'personal'))?.isError).toBeUndefined();
      expect((await issue(services, 'nested', 'personal'))?.isError).toBe(true);
      expect((await issue(services, 'deep', 'personal'))?.isError).toBe(true);
      const other = { skills: skills('skill://agentkit/synced/SKILL.md') };
      expect((await issue(other, 'synced', 'personal'))?.isError).toBe(true);
    });
  });

  it('sweeps the revocations of expired leases whenever a lease is revoked', async () => {
    const seconds = Math.floor(Date.now() / 1000);
    for (const [jti, expiresAt] of [
      ['expired', seconds - 1],
      ['live', seconds + 600],
    ] as const) {
      await db
        .prepare('INSERT INTO agentsea_lease_revocations (owner, jti, expires_at) VALUES (?, ?, ?)')
        .bind('user-1', jti, expiresAt)
        .run();
    }
    const context = { ...binding, db };
    const { token } = await issueSkillLease(context);
    const revoked = await revokeSkillLease(context, token);
    const left = await db.prepare('SELECT jti FROM agentsea_lease_revocations ORDER BY jti').all<{ jti: string }>();
    expect(left.results.map((row) => row.jti).sort()).toEqual([revoked?.jti, 'live'].sort());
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
    expect(await revokeSkillLease({ ...context, sub: 'other' }, token)).toBeNull();
    expect(await revokeSkillLease(context, token)).toMatchObject({ skillSlug: binding.skillSlug });
    expect(await verifySkillLease(context, token)).toBeNull();
    // Revoking again is not an error.
    expect(await revokeSkillLease(context, token)).toMatchObject({ skillSlug: binding.skillSlug });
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
      {
        ...env,
        ...operatorEnv,
        OBSERVABILITY_OPERATOR_SUBJECTS: 'user-1',
        PERSONAL_INVOKE_TOKEN: PAT_INVOKE,
        GATEWAY_OWNER_SUBJECT: 'user-1',
      },
      { db },
    );
    const response = await fetchApp('https://gw.test/llms.txt');
    expect(response.headers.get('content-type')).toMatch(/^text\/plain; charset=utf-8/i);
    expect(response.headers.get('cache-control')).toBe('public, max-age=300');
    const text = await response.text();
    for (const value of ['# AgentSea MCP Gateway', RESOURCE, 'shield_quota_status', 'personal bearer', 'OAuth']) {
      expect(text).toContain(value);
    }
    for (const secret of [shield, key, 'user-1', PAT_INVOKE]) expect(text).not.toContain(secret);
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
      const audited = async (outcome: string) =>
        (
          await db
            .prepare("SELECT detail FROM audit_events WHERE action = 'agentsea.lease.revoke' AND outcome = ?")
            .bind(outcome)
            .all<{ detail: string | null }>()
        ).results.map((row) => row.detail);
      const noScope = await revoke('skills:read');
      expect(noScope.status).toBe(403);
      expect(noScope.headers.get('www-authenticate')).toContain('insufficient_scope');
      const mixed = await revoke('mcp:manage mcp:invoke');
      expect(mixed.status).toBe(403);
      expect(await mixed.json()).toMatchObject({ error: 'separation_of_duties' });
      expect(mixed.headers.get('www-authenticate')).toContain('Bearer');
      expect(await audited('denied')).toEqual([JSON.stringify({ reason: 'separation_of_duties' })]);
      expect((await verify()).content).not.toEqual([{ type: 'text', text: '{"valid":false}' }]);
      expect((await revoke('mcp:manage', 'other')).status).toBe(400);
      expect(await audited('success')).toEqual([]);
      expect((await revoke('mcp:manage')).status).toBe(204);
      expect(await audited('success')).toEqual([JSON.stringify({ skillSlug: binding.skillSlug, kitId: 'personal' })]);
      expect((await verify()).content).toEqual([{ type: 'text', text: '{"valid":false}' }]);
      // Idempotent: revoking a revoked lease answers 204 again.
      expect((await revoke('mcp:manage')).status).toBe(204);
    } finally {
      await client.close();
    }
  });
});
