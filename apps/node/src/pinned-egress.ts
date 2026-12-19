import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import { isIP, type LookupFunction } from 'node:net';
import { type DestinationPolicy, isAllowlistedAddress, isPermittedAddress, SafeFetchError } from '@agentsea-mcp/core';
import { Agent, buildConnector, fetch as undiciFetch } from 'undici';

/** Error code a refused connect-time check carries, so the fetch wrapper can recognise it. */
const EGRESS_BLOCKED = 'EGRESS_BLOCKED';

type EgressPolicy = Pick<DestinationPolicy, 'allowPrivateNetworks' | 'privateAllowlist'>;

/**
 * A `lookup` for sockets that resolves the host and refuses the connection when any resolved
 * address is outside `policy` (loopback, private, link-local, cloud metadata, reserved). The socket
 * connects only to the addresses checked here, so a hostname cannot pass the gateway's DNS check
 * with a public answer and then connect to a private one.
 */
export function createGuardedLookup(policy: EgressPolicy, base: BaseLookup = dnsLookup): LookupFunction {
  return (hostname, options, callback) => {
    base(hostname, { ...options, all: true }, (error, addresses) => {
      if (error) {
        callback(error, '', 0);
        return;
      }
      if (addresses.length === 0) {
        callback(egressError(`${hostname} has no addresses`), '', 0);
        return;
      }
      if (addresses.some((entry) => !isPermittedAddress(entry.address, policy))) {
        callback(egressError(`${hostname} resolves to an address the egress policy refuses`), '', 0);
        return;
      }
      if (options.all) callback(null, addresses);
      else {
        const [first] = addresses as [LookupAddress];
        callback(null, first.address, first.family);
      }
    });
  };
}

type LookupAllCallback = (error: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void;

/** The resolver behind the guarded lookup: `dns.lookup` with `all: true` by default. */
export type BaseLookup = (hostname: string, options: { all: true }, callback: LookupAllCallback) => void;

function egressError(message: string): NodeJS.ErrnoException {
  const error: NodeJS.ErrnoException = new Error(message);
  error.code = EGRESS_BLOCKED;
  return error;
}

/** URL inputs only: undici's `Request` class differs from the global one, so a `Request` is refused. */
type PinnedFetchInput = string | URL;

export interface PinnedFetch {
  /**
   * A `fetch` whose every connection goes through {@link createGuardedLookup}. Node skips the lookup
   * for an IP-address host, so the connector checks those itself, on the host and port of each socket
   * it opens: the same policy, or an exact `privateAllowlist` match. Takes a URL string or `URL`; a
   * `Request` is refused with a TypeError rather than converted.
   */
  fetch: typeof fetch;
  /** Closes pooled connections. */
  close(): Promise<void>;
}

/**
 * The underlying fetch the Node adapter hands to the gateway's SSRF guard. The guard still checks
 * every URL and DNS answer first; this adds the connect-time check that pins the connection to an
 * allowed address, which Workers cannot do. A refused connection surfaces as a
 * `blocked_destination` {@link SafeFetchError}.
 */
export function createPinnedFetch(policy: EgressPolicy, options: { lookup?: BaseLookup } = {}): PinnedFetch {
  const connect = buildConnector({ lookup: createGuardedLookup(policy, options.lookup) });
  const agent = new Agent({
    // undici hands the connector the URL host without IPv6 brackets and the port as the URL has it
    // (empty for the scheme default); hostnames go on to the guarded lookup.
    connect: (connection, callback) => {
      const { hostname, protocol } = connection;
      const port = connection.port ? Number(connection.port) : protocol === 'https:' ? 443 : 80;
      if (isIP(hostname) && !isPermittedAddress(hostname, policy) && !isAllowlistedAddress(hostname, port, policy)) {
        callback(egressError(`${hostname} port ${port} is an address the egress policy refuses`), null);
        return;
      }
      connect(connection, callback);
    },
  });
  const pinned = async (input: Parameters<typeof fetch>[0], init?: RequestInit): Promise<Response> => {
    if (typeof input !== 'string' && !(input instanceof URL)) {
      throw new TypeError('The pinned fetch accepts a URL string or URL, not a Request');
    }
    try {
      // undici's fetch and the global one share the WHATWG contract; the casts bridge their
      // separately declared types.
      return (await undiciFetch(input, {
        ...(init as Parameters<typeof undiciFetch>[1]),
        dispatcher: agent,
      })) as unknown as Response;
    } catch (error) {
      if (isEgressBlocked(error)) {
        throw new SafeFetchError('blocked_destination', `${target(input)} is an address the egress policy refuses`, {
          cause: error,
        });
      }
      throw error;
    }
  };
  return { fetch: pinned as typeof fetch, close: () => agent.close() };
}

/** `scheme://host[:port]` of the request, never its path, query or credentials. */
function target(input: PinnedFetchInput): string {
  try {
    const url = new URL(input);
    return `${url.protocol}//${url.host}`;
  } catch {
    return 'upstream';
  }
}

function isEgressBlocked(error: unknown): boolean {
  for (let current = error, depth = 0; current instanceof Error && depth < 5; depth++) {
    if ((current as NodeJS.ErrnoException).code === EGRESS_BLOCKED) return true;
    current = current.cause;
  }
  return false;
}
