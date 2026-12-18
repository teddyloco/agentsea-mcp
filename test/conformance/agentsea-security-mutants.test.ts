import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createCatalog } from '../../packages/core/src/catalog/catalog-store.js';
import { createApprovalService } from '../../packages/core/src/policy/approvals.js';
import { openNodeSqlite } from '../../packages/core/src/store/node-sqlite.js';
import { ensureSchema, type SqlDatabase } from '../../packages/core/src/store/sql.js';
import { createConnectionStore } from '../../packages/core/src/upstream/connection-store.js';
import { createCredentialVault, parseKeyring } from '../../packages/core/src/upstream/credential-vault.js';

function uniquePredicate(file: string, predicate: string) {
  const source = readFileSync(new URL(`../../packages/core/src/${file}`, import.meta.url), 'utf8');
  expect(source.split(predicate).length - 1, file).toBe(1);
  return predicate;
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
    const predicate = uniquePredicate('catalog/catalog-store.ts', 'patch.expectedFingerprint !== current.fingerprint');
    const vault = createCredentialVault(await parseKeyring({ test: btoa('k'.repeat(32)) }));
    const { id } = await createConnectionStore(db, vault).add('alice', {
      name: 'sample',
      url: 'https://example.org/mcp',
      credential: { type: 'none' },
    });
    const catalog = createCatalog(db);
    const tool = { name: 'read', inputSchema: { type: 'object' } };
    await catalog.refresh('alice', id, [tool]);
    const reviewed = await catalog.get('alice', id, tool.name);
    await catalog.refresh('alice', id, [{ ...tool, description: 'changed' }]);
    const current = await catalog.get('alice', id, tool.name);
    if (!reviewed || !current) throw new Error('Missing catalog entry');
    expect(current.state).toBe('quarantined');
    const patch = { approve: true, expectedFingerprint: reviewed.fingerprint };
    const quarantined = (result: unknown) =>
      expect(result).toMatchObject({ ok: false, reason: 'fingerprint_mismatch' });
    quarantined(await catalog.update('alice', id, tool.name, patch));
    expect((await catalog.get('alice', id, tool.name))?.state).toBe('quarantined');

    // Simulate the inverted guard, then run the same approval write using the current row fingerprint.
    const values = { patch, current };
    expect(runInNewContext(predicate, values)).toBe(true);
    const rejects = runInNewContext(predicate.replace('!==', '==='), values);
    expect(rejects).toBe(false);
    const mutant = await catalog.update('alice', id, tool.name, {
      ...patch,
      expectedFingerprint: rejects ? reviewed.fingerprint : current.fingerprint,
    });
    expect(mutant).toMatchObject({ ok: true, tool: { state: 'active' } });
    expect(() => quarantined(mutant)).toThrow();
  });
});
