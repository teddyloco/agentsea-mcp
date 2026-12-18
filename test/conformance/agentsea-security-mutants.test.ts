import { randomUUID } from 'node:crypto';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createCatalog } from '../../packages/core/src/catalog/catalog-store.js';
import { parseConfig } from '../../packages/core/src/config.js';
import { createGatewayApp } from '../../packages/core/src/http-app.js';
import { agentseaModule } from '../../packages/core/src/modules/agentsea/index.js';
import {
  issueSkillLease,
  revokeSkillLease,
  verifySkillLease,
} from '../../packages/core/src/modules/agentsea/leases.js';
import { createApprovalService } from '../../packages/core/src/policy/approvals.js';
import { createStaticSkillProvider } from '../../packages/core/src/skills/skill-provider.js';
import { openNodeSqlite } from '../../packages/core/src/store/node-sqlite.js';
import { ensureSchema, type SqlDatabase } from '../../packages/core/src/store/sql.js';
import { createConnectionStore } from '../../packages/core/src/upstream/connection-store.js';
import { createCredentialVault, parseKeyring } from '../../packages/core/src/upstream/credential-vault.js';

const SRC = new URL('../../packages/core/src/', import.meta.url);

function uniquePredicate(file: string, predicate: string) {
  const source = readFileSync(new URL(file, SRC), 'utf8');
  expect(source.split(predicate).length - 1, file).toBe(1);
  return predicate;
}

/**
 * Load a copy of a source file whose one predicate is replaced, so the real code (with its real
 * imports) runs with the guard removed. The copy sits next to the original so relative imports
 * resolve, and is deleted as soon as it is loaded; `*.mutant-*.ts` is git-ignored and excluded from
 * biome and the core tsconfig, so a copy left by a killed run never lands in a commit or a check.
 */
async function loadMutant<T>(file: string, predicate: string, replacement: string): Promise<T> {
  uniquePredicate(file, predicate);
  const source = readFileSync(new URL(file, SRC), 'utf8');
  const copy = fileURLToPath(new URL(file.replace(/\.ts$/, `.mutant-${randomUUID()}.ts`), SRC));
  writeFileSync(
    copy,
    source.replace(predicate, () => replacement),
  );
  try {
    return (await import(/* @vite-ignore */ copy)) as T;
  } finally {
    rmSync(copy, { force: true });
  }
}

describe('AgentSea security mutations', () => {
  let db: ReturnType<typeof openNodeSqlite>;
  beforeEach(async () => {
    db = openNodeSqlite();
    await ensureSchema(db);
  });
  afterEach(() => db.close());

  // Only the statement under test is changed. The real store still binds and executes it in SQLite.
  function mutateSql(original: string, replacement: string): SqlDatabase {
    return {
      prepare: (sql) => db.prepare(sql.replace(original, replacement)),
      batch: (statements) => db.batch(statements),
    };
  }

  it('kills removal of the connection owner condition', async () => {
    const sql = uniquePredicate(
      'upstream/connection-store.ts',
      'SELECT * FROM upstream_connections WHERE owner = ? AND id = ?',
    );
    const vault = createCredentialVault(await parseKeyring({ test: btoa('k'.repeat(32)) }));
    const store = createConnectionStore(db, vault);
    const connection = await store.add('alice', {
      name: 'sample',
      url: 'https://example.org/mcp',
      credential: { type: 'none' },
    });
    expect(await store.get('alice', connection.id)).toMatchObject({ owner: 'alice' });
    const isolated = (row: unknown) => expect(row).toBeNull();
    isolated(await store.get('bob', connection.id));
    const mutant = createConnectionStore(mutateSql(sql, sql.replace('owner = ?', '? IS NOT NULL')), vault);
    const leaked = await mutant.get('bob', connection.id);
    expect(leaked?.owner).toBe('alice');
    expect(() => isolated(leaked)).toThrow();
  });

  it('kills removal of the single-use approval condition', async () => {
    const sql = uniquePredicate(
      'policy/approvals.ts',
      "WHERE id = ? AND owner = ? AND status = 'approved' AND expires_at > ?",
    );
    const approvals = createApprovalService(db);
    const tuple = {
      requesterClientId: 'agent',
      connectionId: 'c1',
      toolName: 'read',
      fingerprint: 'fp',
      argsDigest: 'digest',
    };
    const id = await approvals.requestApproval({ owner: 'alice', ...tuple });
    const manager = {
      kind: 'user' as const,
      subject: 'alice',
      clientId: 'admin',
      scopes: ['mcp:manage'],
      expiresAt: 0,
    };
    expect((await approvals.decideApproval(id, manager, 'approved')).ok).toBe(true);
    expect((await approvals.consumeApproval(id, 'alice', tuple)).ok).toBe(true);
    const refused = (result: unknown) => expect(result).toMatchObject({ ok: false, reason: 'not_approved' });
    refused(await approvals.consumeApproval(id, 'alice', tuple));
    const mutant = createApprovalService(mutateSql(sql, sql.replace(" AND status = 'approved'", '')));
    const replay = await mutant.consumeApproval(id, 'alice', tuple);
    expect(replay.ok).toBe(true);
    expect(() => refused(replay)).toThrow();
  });

  it('kills a fingerprint comparison that accepts unreviewed drift', async () => {
    const file = 'catalog/catalog-store.ts';
    const vault = createCredentialVault(await parseKeyring({ test: btoa('k'.repeat(32)) }));
    const { id } = await createConnectionStore(db, vault).add('alice', {
      name: 'sample',
      url: 'https://example.org/mcp',
      credential: { type: 'none' },
    });
    const tool = { name: 'read', inputSchema: { type: 'object' } };
    const catalog = createCatalog(db);
    await catalog.refresh('alice', id, [tool]);
    const reviewed = await catalog.get('alice', id, tool.name);
    await catalog.refresh('alice', id, [{ ...tool, description: 'changed' }]);
    if (!reviewed) throw new Error('Missing catalog entry');
    const stale = { approve: true, expectedFingerprint: reviewed.fingerprint };
    const quarantined = (result: unknown) =>
      expect(result).toMatchObject({ ok: false, reason: 'fingerprint_mismatch' });
    quarantined(await catalog.update('alice', id, tool.name, stale));
    expect((await catalog.get('alice', id, tool.name))?.state).toBe('quarantined');

    // The mutant is the real catalog with the drift guard removed; it approves the stale review.
    const mutant = await loadMutant<typeof import('../../packages/core/src/catalog/catalog-store.js')>(
      file,
      'patch.expectedFingerprint !== current.fingerprint',
      'false',
    );
    const approved = await mutant.createCatalog(db).update('alice', id, tool.name, stale);
    expect(approved).toMatchObject({ ok: true, tool: { state: 'active' } });
    expect(() => quarantined(approved)).toThrow();
  });

  describe('skill leases', () => {
    const key = 'k'.repeat(32);
    const aud = 'https://gw.test/mcp';
    const lease = { key, aud, skillSlug: 'sample', kitId: 'personal' };
    const leasesFile = 'modules/agentsea/leases.ts';
    type Leases = typeof import('../../packages/core/src/modules/agentsea/leases.js');

    it('kills removal of the lease subject comparison', async () => {
      const { token } = await issueSkillLease({ ...lease, db, sub: 'alice' });
      expect(await verifySkillLease({ key, aud, sub: 'alice', db }, token)).not.toBeNull();
      const isolated = (payload: unknown) => expect(payload).toBeNull();
      isolated(await verifySkillLease({ key, aud, sub: 'bob', db }, token));
      const mutant = await loadMutant<Leases>(leasesFile, 'payload.sub !== sub', 'false');
      const stolen = await mutant.verifySkillLease({ key, aud, sub: 'bob', db }, token);
      expect(stolen).toMatchObject({ sub: 'alice' });
      expect(() => isolated(stolen)).toThrow();
    });

    it('kills removal of the revocation lookup', async () => {
      const context = { key, aud, sub: 'alice', db };
      const { token } = await issueSkillLease({ ...lease, db, sub: 'alice' });
      expect(await revokeSkillLease(context, token)).not.toBeNull();
      const revoked = (payload: unknown) => expect(payload).toBeNull();
      revoked(await verifySkillLease(context, token));
      const mutant = await loadMutant<Leases>(
        leasesFile,
        'return revoked === null ? payload : null;',
        'return payload;',
      );
      const replay = await mutant.verifySkillLease(context, token);
      expect(replay).toMatchObject({ sub: 'alice' });
      expect(() => revoked(replay)).toThrow();
    });

    it('kills removal of the mcp:invoke separation of duties check on revocation', async () => {
      const routes = 'modules/agentsea/routes.ts';
      const { token } = await issueSkillLease({ ...lease, db, sub: 'alice' });
      const realRoutes = agentseaModule.registerRoutes as NonNullable<typeof agentseaModule.registerRoutes>;
      const revoke = async (registerRoutes: NonNullable<typeof agentseaModule.registerRoutes>) => {
        const config = parseConfig(
          {
            MCP_RESOURCE_URL: aud,
            OAUTH_ISSUER: 'https://issuer.test',
            DEPLOY_ENV: 'test',
            MODULES: 'agentsea',
            AGENTSEA_LEASE_HMAC_KEY: key,
          },
          { version: 'test' },
        );
        const app = createGatewayApp({
          config,
          db,
          skills: await createStaticSkillProvider({}),
          modules: [{ ...agentseaModule, registerRoutes }],
          // A token that can both manage and invoke: the combination separation of duties forbids.
          verifyAccessToken: async (bearer) => ({
            token: bearer,
            clientId: 'agent',
            scopes: ['mcp:manage', 'mcp:invoke'],
            expiresAt: Math.floor(Date.now() / 1000) + 600,
            resource: new URL(aud),
            extra: { subject: 'alice', principalKind: 'user' },
          }),
        });
        return app.fetch(
          new Request('https://gw.test/api/v1/agentsea/leases/revoke', {
            method: 'POST',
            body: JSON.stringify({ token }),
            headers: { Authorization: 'Bearer any', 'Content-Type': 'application/json' },
          }),
        );
      };
      const refused = (response: Response) => expect(response.status).toBe(403);
      refused(await revoke(realRoutes));
      expect(await verifySkillLease({ key, aud, sub: 'alice', db }, token)).not.toBeNull();
      const mutant = await loadMutant<typeof import('../../packages/core/src/modules/agentsea/routes.js')>(
        routes,
        "principal.scopes.includes('mcp:invoke')",
        'false',
      );
      const accepted = await revoke(mutant.registerAgentseaRoutes);
      expect(accepted.status).toBe(204);
      expect(await verifySkillLease({ key, aud, sub: 'alice', db }, token)).toBeNull();
      expect(() => refused(accepted)).toThrow();
    });
  });
});
