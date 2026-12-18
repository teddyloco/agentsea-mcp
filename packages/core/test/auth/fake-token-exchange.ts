import { ISSUER } from '../helpers.js';

/**
 * Minimal fake OAuth authorization server (RFC 8414 metadata + RFC 8693 token endpoint)
 * for unit testing the gateway token exchanger without external module dependencies.
 */
export const CLIENT_ID = 'agentsea-mcp-gateway';
export const CLIENT_SECRET = 'test-gateway-secret-0123456789abcdef';
export const AUDIENCE = `${ISSUER}/api/v1/account`;
export const TOKEN_ENDPOINT = `${ISSUER}/oauth/token`;

export interface ExchangeRecord {
  form: Record<string, string>;
}

export interface FakeTokenExchangeOptions {
  exchangeError?: { error: string; status?: number } | undefined;
  exchangeResponse?: Record<string, unknown> | undefined;
  metadata?: Record<string, unknown> | undefined;
  expiresIn?: number;
}

export function createFakeTokenExchange(options: FakeTokenExchangeOptions = {}) {
  const state = {
    options: { ...options },
    counts: { metadata: 0, token: 0, api: 0, storage: 0 },
    exchanges: [] as ExchangeRecord[],
  };
  let seq = 0;

  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
      state.counts.metadata += 1;
      const body = {
        issuer: ISSUER,
        token_endpoint: TOKEN_ENDPOINT,
        grant_types_supported: ['authorization_code', 'urn:ietf:params:oauth:grant-type:token-exchange'],
        token_endpoint_auth_methods_supported: ['client_secret_post'],
        ...(state.options.metadata ?? {}),
      };
      return Response.json(body, { status: 200 });
    }
    if (url === TOKEN_ENDPOINT) {
      state.counts.token += 1;
      const rawBody = typeof init?.body === 'string' ? init.body : '';
      const params = new URLSearchParams(rawBody);
      const form: Record<string, string> = {};
      for (const [k, v] of params.entries()) form[k] = v;
      state.exchanges.push({ form });

      if (state.options.exchangeError) {
        return Response.json(
          { error: state.options.exchangeError.error },
          { status: state.options.exchangeError.status ?? 400 },
        );
      }
      seq += 1;
      const baseResponse: Record<string, unknown> = {
        access_token: `delegated-token-${seq}`,
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        token_type: 'Bearer',
        expires_in: state.options.expiresIn ?? 60,
        scope: form.scope ?? '',
      };
      const merged = { ...baseResponse, ...(state.options.exchangeResponse ?? {}) };
      for (const [k, v] of Object.entries(merged)) {
        if (v === undefined) delete merged[k];
      }
      return Response.json(merged, { status: 200 });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  return { fetch: fetchImpl, state };
}
