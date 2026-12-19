import { describe, expect, it } from 'vitest';
import { collectorPolicyOf, parseConfig } from '../../src/config.js';
import { webhookPolicy } from '../../src/events/webhook-delivery.js';
import { resolveRuntime } from '../../src/http-app.js';
import { destinationPolicyFor } from '../../src/modules/gateway/context.js';
import { DEFAULT_MODULES } from '../../src/modules/registry.js';
import { assertPublicUrl } from '../../src/net/index.js';
import { openNodeSqlite } from '../../src/store/node-sqlite.js';
import { ISSUER, RESOURCE } from '../helpers.js';
import { KEYRING } from './gateway-harness.js';

const base = { MCP_RESOURCE_URL: RESOURCE, OAUTH_ISSUER: ISSUER };
const parse = (extra: Record<string, string>) => parseConfig({ ...base, ...extra }, { version: 't' });

describe('gateway configuration', () => {
  it('keeps the keyring out of serialized config and defaults the upstream flags to false', () => {
    const config = parse({ DATA_ENCRYPTION_KEYS: KEYRING });
    expect(config.dataEncryptionKeys).toBe(KEYRING);
    expect(JSON.stringify(config)).not.toContain(KEYRING);
    expect(Object.keys(config)).not.toContain('dataEncryptionKeys');
    expect(config.upstreamAllowPrivateNetworks).toBe(false);
    expect(config.upstreamRequireToolApproval).toBe(false);
  });

  it('validates the keyring shape and key id without echoing the value', () => {
    expect(() => parse({ DATA_ENCRYPTION_KEYS: 'not-json-secret' })).toThrow(/valid JSON/);
    expect(() => parse({ DATA_ENCRYPTION_KEYS: 'not-json-secret' })).not.toThrow(/not-json-secret/);
    expect(() => parse({ DATA_ENCRYPTION_KEYS: '{}' })).toThrow(/non-empty/);
    expect(() => parse({ DATA_ENCRYPTION_KEYS: KEYRING, DATA_ENCRYPTION_KEY_ID: 'k9' })).toThrow(/not in/);
    expect(() => parse({ DATA_ENCRYPTION_KEYS: '{"a":"x","b":"y"}' })).toThrow(/required/);
    expect(() => parse({ DATA_ENCRYPTION_KEY_ID: 'k1' })).toThrow(/missing/);
    expect(parse({ DATA_ENCRYPTION_KEYS: KEYRING, DATA_ENCRYPTION_KEY_ID: 'k1' }).dataEncryptionKeyId).toBe('k1');
  });

  it('allows private upstream networks only on a loopback instance', () => {
    expect(() => parse({ UPSTREAM_ALLOW_PRIVATE_NETWORKS: 'true' })).toThrow(/loopback/);
    expect(() => parse({ UPSTREAM_ALLOW_PRIVATE_NETWORKS: 'yes' })).toThrow(/true or false/);
    const local = parseConfig(
      { MCP_RESOURCE_URL: 'http://127.0.0.1:8787/mcp', OAUTH_ISSUER: ISSUER, UPSTREAM_ALLOW_PRIVATE_NETWORKS: 'true' },
      { version: 't' },
    );
    expect(local.upstreamAllowPrivateNetworks).toBe(true);
  });

  it('accepts exact loopback and RFC 1918 host:port entries on a public instance', () => {
    expect(parse({}).upstreamPrivateAllowlist).toEqual([]);
    const config = parse({
      UPSTREAM_PRIVATE_ALLOWLIST:
        ' 127.0.0.1:18791, [0:0:0:0:0:0:0:1]:18791,10.1.2.3:443,172.16.0.9:8080,192.168.1.2:1,127.0.0.1:18791',
    });
    expect(config.upstreamPrivateAllowlist).toEqual([
      '127.0.0.1:18791',
      '[::1]:18791',
      '10.1.2.3:443',
      '172.16.0.9:8080',
      '192.168.1.2:1',
    ]);
    // Independent of the private-network opt-in, which still needs a loopback instance.
    expect(config.upstreamAllowPrivateNetworks).toBe(false);
    expect(() => parse({ UPSTREAM_PRIVATE_ALLOWLIST: '127.0.0.1:1', UPSTREAM_ALLOW_PRIVATE_NETWORKS: 'true' })).toThrow(
      /loopback/,
    );
  });

  it.each([
    ['localhost:18791', /IP address, not a hostname/],
    ['memory.internal:18791', /IP address, not a hostname/],
    ['*:18791', /IP address, not a hostname/],
    ['10.0.0.0/8:443', /IP address, not a hostname/],
    ['127.0.0.1', /with a port/],
    ['[::1]', /with a port/],
    ['::1:18791', /with a port/],
    ['127.0.0.1:', /with a port/],
    ['127.0.0.1:0', /1 to 65535/],
    ['127.0.0.1:65536', /1 to 65535/],
    ['127.0.0.1:080', /1 to 65535/],
    ['127.1:18791', /IP address/],
    ['169.254.169.254:80', /RFC 1918/],
    ['169.254.0.1:80', /RFC 1918/],
    ['[fe80::1]:80', /RFC 1918/],
    ['0.0.0.0:80', /RFC 1918/],
    ['[::]:80', /RFC 1918/],
    ['[::ffff:127.0.0.1]:80', /RFC 1918/],
    ['100.64.0.1:80', /RFC 1918/],
    ['[fd00::1]:80', /RFC 1918/],
    ['93.184.216.34:443', /RFC 1918/],
  ])('refuses the entry %s, naming its position', (entry, message) => {
    const run = () => parse({ UPSTREAM_PRIVATE_ALLOWLIST: `127.0.0.1:18791,${entry}` });
    expect(run).toThrow(message);
    expect(run).toThrow(/UPSTREAM_PRIVATE_ALLOWLIST entry 2 /);
  });

  it('opens allowlisted destinations to upstreams only, never the collector or webhooks', () => {
    const config = parse({ UPSTREAM_PRIVATE_ALLOWLIST: '127.0.0.1:18791' });
    const target = 'http://127.0.0.1:18791/mcp';
    const upstream = destinationPolicyFor(config, async () => []);
    expect(assertPublicUrl(target, upstream).port).toBe('18791');
    expect(() => assertPublicUrl(target, collectorPolicyOf(config))).toThrow(/not allowed/);
    expect(() => assertPublicUrl(target, webhookPolicy(upstream))).toThrow(/not allowed/);
  });
});

describe('gateway module availability', () => {
  const state = (extra: Record<string, string>, db = true) =>
    resolveRuntime({
      config: parse({ MODULES: 'gateway', ...extra }),
      skills: undefined as never,
      ...(db ? { db: openNodeSqlite() } : {}),
    }).modules.find((m) => m.module.id === 'gateway');

  it('is in the default registry and runs only with a database and a keyring', () => {
    expect(DEFAULT_MODULES.map((m) => m.id)).toContain('gateway');
    expect(state({ DATA_ENCRYPTION_KEYS: KEYRING })).toMatchObject({ enabled: true });
    expect(state({ DATA_ENCRYPTION_KEYS: KEYRING }, false)?.status).toMatch(/needs a database/);
    expect(state({})?.status).toMatch(/needs DATA_ENCRYPTION_KEYS/);
  });
});
