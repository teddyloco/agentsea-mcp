import { describe, expect, it, vi } from 'vitest';
import {
  assertPublicDestination,
  assertPublicUrl,
  createSafeFetch,
  DEFAULT_DENIED_HOST_SUFFIXES,
  type DestinationPolicy,
  isAllowlistedAddress,
  isPermittedAddress,
  publicOnly,
  REDACTED,
  redactUrl,
  type SafeFetchErrorCode,
} from '../../src/net/index.js';

function codeOf(fn: () => unknown): SafeFetchErrorCode | undefined {
  try {
    fn();
  } catch (error) {
    return (error as { code?: SafeFetchErrorCode }).code;
  }
  return undefined;
}

async function asyncCodeOf(promise: Promise<unknown>): Promise<SafeFetchErrorCode | undefined> {
  try {
    await promise;
  } catch (error) {
    return (error as { code?: SafeFetchErrorCode }).code;
  }
  return undefined;
}

const DEV: DestinationPolicy = { allowPrivateNetworks: true };

describe('assertPublicUrl schemes and credentials', () => {
  it('accepts public https URLs with query strings and returns the parsed URL', () => {
    const url = assertPublicUrl('https://api.example.com/mcp?x=1');
    expect(url.href).toBe('https://api.example.com/mcp?x=1');
    expect(assertPublicUrl(new URL('https://example.org')).hostname).toBe('example.org');
  });

  it('rejects non-https schemes', () => {
    expect(codeOf(() => assertPublicUrl('http://example.com/'))).toBe('insecure_scheme');
    expect(codeOf(() => assertPublicUrl('ftp://example.com/'))).toBe('insecure_scheme');
    expect(codeOf(() => assertPublicUrl('file:///etc/passwd'))).toBe('insecure_scheme');
    expect(codeOf(() => assertPublicUrl('data:text/plain,hi'))).toBe('insecure_scheme');
  });

  it('allows http only for loopback and only with allowPrivateNetworks', () => {
    expect(assertPublicUrl('http://localhost:8787/mcp', DEV).port).toBe('8787');
    expect(assertPublicUrl('http://127.0.0.1/', DEV).hostname).toBe('127.0.0.1');
    expect(assertPublicUrl('http://[::1]/', DEV).hostname).toBe('[::1]');
    expect(codeOf(() => assertPublicUrl('http://localhost/'))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://10.0.0.5/', DEV))).toBe('insecure_scheme');
    expect(codeOf(() => assertPublicUrl('http://example.com/', DEV))).toBe('insecure_scheme');
  });

  it('rejects embedded credentials without echoing them', () => {
    for (const url of ['https://user:hunter2@example.com/', 'https://user@example.com/', 'https://:pw@example.com/']) {
      try {
        assertPublicUrl(url);
        expect.unreachable();
      } catch (error) {
        expect((error as { code: string }).code).toBe('blocked_destination');
        expect(String((error as Error).message)).not.toMatch(/hunter2|user|pw/);
      }
    }
  });

  it('rejects unparseable and relative URLs', () => {
    expect(codeOf(() => assertPublicUrl('not a url'))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('/relative'))).toBe('blocked_destination');
  });
});

describe('assertPublicUrl IP literals', () => {
  it.each([
    'https://127.0.0.1/',
    'https://10.0.0.1/',
    'https://172.20.1.1/',
    'https://192.168.0.1/',
    'https://100.100.100.200/',
    'https://169.254.169.254/latest/meta-data/',
    'https://0.0.0.0/',
    'https://224.0.0.1/',
    'https://240.0.0.1/',
    'https://[::1]/',
    'https://[::]/',
    'https://[fd00::1]/',
    'https://[fe80::1]/',
    'https://[::ffff:127.0.0.1]/',
    'https://[::ffff:169.254.169.254]/',
    'https://[64:ff9b::10.0.0.1]/',
    'https://[2002:c0a8:101::1]/',
  ])('blocks %s', (url) => {
    expect(codeOf(() => assertPublicUrl(url))).toBe('blocked_destination');
  });

  it.each([
    ['https://2130706433/', '127.0.0.1'],
    ['https://0x7f000001/', '127.0.0.1'],
    ['https://0177.0.0.1/', '127.0.0.1'],
    ['https://0x7f.1/', '127.0.0.1'],
    ['https://127.1/', '127.0.0.1'],
    ['https://0xa9.0xfe.0xa9.0xfe/', '169.254.169.254'],
    ['https://2852039166/', '169.254.169.254'],
    ['https://012.0.0.1/', '10.0.0.1'],
    ['https://0/', '0.0.0.0'],
    ['https://[::ffff:127.0.0.1]/', '[::ffff:7f00:1]'],
  ])('WHATWG URL normalizes %s to %s, which is blocked', (raw, normalized) => {
    expect(new URL(raw).hostname).toBe(normalized);
    expect(codeOf(() => assertPublicUrl(raw))).toBe('blocked_destination');
  });

  it('allows public IP literals', () => {
    expect(assertPublicUrl('https://8.8.8.8/').hostname).toBe('8.8.8.8');
    expect(assertPublicUrl('https://[2606:4700:4700::1111]/').hostname).toBe('[2606:4700:4700::1111]');
  });

  it('allowPrivateNetworks opens private ranges but never link-local, metadata or reserved', () => {
    expect(assertPublicUrl('https://10.0.0.1/', DEV).hostname).toBe('10.0.0.1');
    expect(assertPublicUrl('https://[fd00::1]/', DEV).hostname).toBe('[fd00::1]');
    for (const url of ['https://169.254.169.254/', 'https://[fe80::1]/', 'https://0.0.0.0/', 'https://224.0.0.1/']) {
      expect(codeOf(() => assertPublicUrl(url, DEV))).toBe('blocked_destination');
    }
  });
});

describe('assertPublicUrl hostnames', () => {
  it.each([
    'https://localhost/',
    'https://LOCALHOST./',
    'https://api.localhost/',
    'https://printer.local/',
    'https://metadata.google.internal/',
    'https://router.home.arpa/',
    'https://intranet/',
    'https://mcp.agentsea.space/mcp',
    'https://staging.mcp.agentsea.space/mcp',
    'https://MCP.agentsea.space./mcp',
    'https://tenant.mcp.agentsea.space/',
  ])('blocks %s by default', (url) => {
    expect(codeOf(() => assertPublicUrl(url))).toBe('blocked_destination');
  });

  it('allows other agentsea.space hosts and public names', () => {
    expect(assertPublicUrl('https://agentsea.space/').hostname).toBe('agentsea.space');
    expect(assertPublicUrl('https://notmcp.agentsea.space/').hostname).toBe('notmcp.agentsea.space');
    expect(assertPublicUrl('https://evilmcp.agentsea.space.example.com/').hostname).toBe(
      'evilmcp.agentsea.space.example.com',
    );
  });

  it('keeps denied suffixes blocked with allowPrivateNetworks but opens local names', () => {
    expect(codeOf(() => assertPublicUrl('https://mcp.agentsea.space/', DEV))).toBe('blocked_destination');
    expect(assertPublicUrl('https://intranet/', DEV).hostname).toBe('intranet');
    expect(assertPublicUrl('https://svc.internal/', DEV).hostname).toBe('svc.internal');
  });

  it('accepts a configurable deny list that replaces the default', () => {
    const policy: DestinationPolicy = { deniedHostSuffixes: ['.Gateway.Example.', ...DEFAULT_DENIED_HOST_SUFFIXES] };
    expect(codeOf(() => assertPublicUrl('https://gateway.example/', policy))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('https://a.gateway.example/', policy))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('https://mcp.agentsea.space/', policy))).toBe('blocked_destination');
    expect(assertPublicUrl('https://mcp.agentsea.space/', { deniedHostSuffixes: [] }).hostname).toBe(
      'mcp.agentsea.space',
    );
  });
});

describe('assertPublicDestination DNS check', () => {
  it('skips DNS without a resolver, for IP literals and for private-class names', async () => {
    const resolver = vi.fn(async () => ['10.0.0.1']);
    await expect(assertPublicDestination('https://example.com/')).resolves.toBeInstanceOf(URL);
    await assertPublicDestination('https://8.8.8.8/', { resolver });
    await assertPublicDestination('https://intranet/', { ...DEV, resolver });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('passes when every resolved address is public', async () => {
    const resolver = vi.fn(async () => ['93.184.215.14', '2606:2800:21f:cb07:6820:80da:af6b:8b2c']);
    await expect(assertPublicDestination('https://example.com./x', { resolver })).resolves.toBeInstanceOf(URL);
    expect(resolver).toHaveBeenCalledWith('example.com');
  });

  it('blocks when any resolved address is private (DNS rebinding to internal)', async () => {
    for (const address of ['127.0.0.1', '169.254.169.254', '10.0.0.8', '::1', '::ffff:10.0.0.1', 'fd00::2']) {
      const resolver = async () => ['93.184.215.14', address];
      expect(await asyncCodeOf(assertPublicDestination('https://rebind.example/', { resolver }))).toBe(
        'blocked_destination',
      );
    }
  });

  it('allows private resolved addresses only with allowPrivateNetworks', async () => {
    const resolver = async () => ['10.0.0.8'];
    await expect(assertPublicDestination('https://svc.example/', { ...DEV, resolver })).resolves.toBeInstanceOf(URL);
  });

  it('fails closed on resolver errors, empty answers and malformed addresses', async () => {
    const failing = async (): Promise<string[]> => {
      throw new Error('boom');
    };
    expect(await asyncCodeOf(assertPublicDestination('https://a.example/', { resolver: failing }))).toBe('dns_failed');
    expect(await asyncCodeOf(assertPublicDestination('https://a.example/', { resolver: async () => [] }))).toBe(
      'dns_failed',
    );
    expect(
      await asyncCodeOf(assertPublicDestination('https://a.example/', { resolver: async () => ['not-an-ip'] })),
    ).toBe('dns_failed');
  });
});

describe('redactUrl', () => {
  it('redacts sensitive query values, userinfo and fragments', () => {
    const out = redactUrl(
      'https://u:p@example.com/cb?code=abc&state=xyz&access_token=t&api_key=k&X-Amz-Signature=s&page=2#access_token=f',
    );
    expect(out).toBe(
      `https://example.com/cb?code=${REDACTED}&state=${REDACTED}&access_token=${REDACTED}&api_key=${REDACTED}&X-Amz-Signature=${REDACTED}&page=2`,
    );
  });

  it('covers password, secret and auth names and leaves harmless params', () => {
    const out = redactUrl('https://example.com/?password=1&client_secret=2&Authorization=3&q=hello');
    expect(out).not.toMatch(/=1|=2|=3/);
    expect(out).toContain('q=hello');
  });

  it('never echoes invalid input', () => {
    expect(redactUrl('token=secret-value')).toBe('[invalid url]');
  });
});

describe('isPermittedAddress', () => {
  it.each(['93.184.216.34', '2606:4700::1111', '[2606:4700::1111]'])('allows the public address %s', (address) => {
    expect(isPermittedAddress(address, {})).toBe(true);
  });

  it.each(['127.0.0.1', '10.0.0.5', '192.168.1.1', '::1', 'fd00::1'])(
    'refuses %s unless private networks are allowed',
    (address) => {
      expect(isPermittedAddress(address, {})).toBe(false);
      expect(isPermittedAddress(address, { allowPrivateNetworks: true })).toBe(true);
    },
  );

  it.each(['169.254.169.254', 'fe80::1', '0.0.0.0', '224.0.0.1', 'not-an-ip', '::ffff:169.254.169.254'])(
    'always refuses %s',
    (address) => {
      expect(isPermittedAddress(address, {})).toBe(false);
      expect(isPermittedAddress(address, { allowPrivateNetworks: true })).toBe(false);
    },
  );
});

describe('privateAllowlist', () => {
  const ALLOW: DestinationPolicy = {
    privateAllowlist: ['127.0.0.1:18791', '[::1]:18792', '10.0.0.5:443'],
    resolver: async () => ['127.0.0.1'],
  };

  it('allows exactly an allowlisted IP literal and port, http only on loopback', async () => {
    expect(assertPublicUrl('http://127.0.0.1:18791/mcp', ALLOW).href).toBe('http://127.0.0.1:18791/mcp');
    expect((await assertPublicDestination('http://[::1]:18792/mcp', ALLOW)).hostname).toBe('[::1]');
    expect((await assertPublicDestination('http://[0:0::1]:18792/mcp', ALLOW)).hostname).toBe('[::1]');
    expect(assertPublicUrl('https://10.0.0.5/mcp', ALLOW).hostname).toBe('10.0.0.5');
    expect(codeOf(() => assertPublicUrl('http://10.0.0.5:443/mcp', ALLOW))).toBe('insecure_scheme');
  });

  it('refuses the same host on another port and other private hosts', () => {
    expect(codeOf(() => assertPublicUrl('http://127.0.0.1:18790/mcp', ALLOW))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://127.0.0.1/mcp', ALLOW))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://127.0.0.2:18791/mcp', ALLOW))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://[::1]:18791/mcp', ALLOW))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('https://10.0.0.5:8443/mcp', ALLOW))).toBe('blocked_destination');
    // A mapped form of the allowlisted address is another literal: never matched.
    expect(codeOf(() => assertPublicUrl('http://[::ffff:127.0.0.1]:18791/mcp', ALLOW))).toBe('blocked_destination');
  });

  it('never opens a hostname, even one resolving to the allowlisted address', async () => {
    expect(codeOf(() => assertPublicUrl('http://localhost:18791/mcp', ALLOW))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://memory:18791/mcp', ALLOW))).toBe('blocked_destination');
    expect(await asyncCodeOf(assertPublicDestination('https://memory.example:18791/mcp', ALLOW))).toBe(
      'blocked_destination',
    );
  });

  it('never opens link-local, metadata, unspecified or public addresses, even when listed', () => {
    const listed: DestinationPolicy = {
      privateAllowlist: ['169.254.169.254:80', '0.0.0.0:80', '[fe80::1]:80', '93.184.216.34:443'],
    };
    expect(codeOf(() => assertPublicUrl('http://169.254.169.254/latest/meta-data/', listed))).toBe(
      'blocked_destination',
    );
    expect(codeOf(() => assertPublicUrl('http://0.0.0.0/', listed))).toBe('blocked_destination');
    expect(codeOf(() => assertPublicUrl('http://[fe80::1]/', listed))).toBe('blocked_destination');
    expect(isAllowlistedAddress('169.254.169.254', 80, listed)).toBe(false);
    expect(isAllowlistedAddress('93.184.216.34', 443, listed)).toBe(false);
  });

  it('refuses a redirect from the allowlisted destination to another private port', async () => {
    const upstream = vi.fn(async (input: string | URL | Request) =>
      String(input) === 'http://127.0.0.1:18791/mcp'
        ? new Response(null, { status: 302, headers: { location: 'http://127.0.0.1:6379/' } })
        : new Response('reached'),
    );
    const safeFetch = createSafeFetch({ ...ALLOW, fetch: upstream as typeof fetch });
    expect(await asyncCodeOf(safeFetch('http://127.0.0.1:18791/mcp'))).toBe('blocked_destination');
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('is dropped by publicOnly, with the private-network opt-in', () => {
    const open = publicOnly({ ...ALLOW, allowPrivateNetworks: true });
    expect(open.resolver).toBe(ALLOW.resolver);
    expect(codeOf(() => assertPublicUrl('http://127.0.0.1:18791/mcp', open))).toBe('blocked_destination');
  });
});
