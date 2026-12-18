import { readBoundedText } from '../../net/bounded-body.js';
import { assertPublicUrl } from '../../net/destination-policy.js';

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function accountsOf(data: Record<string, unknown>) {
  const counts = record(data.accountStateCounts);
  // Older Shield versions only publish active and cooling counts per provider.
  let ready = count(counts?.ready);
  let cooling = count(counts?.cooling);
  if (!counts && Array.isArray(data.providers)) {
    for (const provider of data.providers) {
      ready += count(record(provider)?.activeCredentials);
      cooling += count(record(provider)?.coolingCredentials);
    }
  }
  return {
    total: counts ? count(counts.total) : ready + cooling,
    enabled: counts ? count(counts.enabled) : ready + cooling,
    ready,
    exhausted: count(counts?.exhausted),
    cooling,
    reauthRequired: count(counts?.reauthRequired),
    disabled: count(counts?.disabled),
    local: count(counts?.local),
  };
}

function reservationsOf(value: unknown) {
  const summary = record(value);
  const rules = Array.isArray(value) ? value : summary?.rules;
  if (Array.isArray(rules)) {
    const accounts = new Set<string>();
    let activeCount = 0;
    let floorEngaged = false;
    for (const item of rules) {
      const rule = record(item);
      if (!rule || rule.active === false || rule.enabled === false) continue;
      activeCount++;
      if (rule.floorEngaged === true) floorEngaged = true;
      if (Array.isArray(rule.reservedAccounts)) {
        for (const account of rule.reservedAccounts) if (typeof account === 'string') accounts.add(account);
      }
    }
    return {
      total: count(summary?.total ?? rules.length),
      activeCount: count(summary?.activeCount ?? activeCount),
      reservedAccountCount: count(summary?.reservedAccountCount ?? accounts.size),
      floorEngaged: summary?.floorEngaged === true || floorEngaged,
    };
  }
  if (!summary) return null;
  return {
    total: count(summary.total),
    activeCount: count(summary.activeCount),
    reservedAccountCount: count(
      summary.reservedAccountCount ?? (Array.isArray(summary.reservedAccounts) ? summary.reservedAccounts.length : 0),
    ),
    floorEngaged: summary.floorEngaged === true,
  };
}

const unavailable = { available: false, status: 'UNAVAILABLE', error: 'Shield status unavailable' } as const;

/** The URL comes exclusively from operator configuration, never from tool or HTTP arguments. */
export async function readShieldQuotaStatus(shieldUrl?: string, fetchImpl: typeof fetch = fetch) {
  if (!shieldUrl) return unavailable;
  try {
    const url = new URL(shieldUrl);
    if (url.search || url.hash) return unavailable;
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    assertPublicUrl(url, { allowPrivateNetworks: loopback });
    url.pathname = `${url.pathname.replace(/\/+$/, '')}/api/v1/status`;
    const response = await fetchImpl(url.href, { method: 'GET', redirect: 'error', signal: AbortSignal.timeout(3000) });
    if (!response.ok) {
      await response.body?.cancel();
      return unavailable;
    }
    const data = record(JSON.parse(await readBoundedText(response, 128 * 1024)));
    if (!data || typeof data.status !== 'string') return unavailable;
    const metrics = record(data.metrics);
    const strategy = data.routingStrategy;
    return {
      available: true,
      status: ['HEALTHY', 'DEGRADED', 'OK', 'DOWN', 'UNHEALTHY'].includes(data.status.toUpperCase())
        ? data.status
        : 'UNKNOWN',
      version:
        typeof data.version === 'string' && /^v?\d{1,5}(?:\.\d{1,5}){1,3}$/.test(data.version) ? data.version : null,
      routingStrategy:
        typeof strategy === 'string' && ['round-robin', 'weighted-round-robin', 'fill-first'].includes(strategy)
          ? strategy
          : null,
      uptimeSeconds: count(data.uptimeSeconds),
      accounts: accountsOf(data),
      reservations: reservationsOf(data.accountReservations),
      metrics: metrics ? { inflight: count(metrics.inflight), waiting: count(metrics.waiting) } : null,
    };
  } catch {
    return unavailable;
  }
}
