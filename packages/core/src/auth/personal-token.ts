import type { AuthInfo } from '@modelcontextprotocol/server';
import type { GatewayConfig } from '../config.js';

export const PERSONAL_INVOKE_SCOPES = ['skills:read', 'mcp:discover', 'mcp:invoke', 'observability:read'] as const;
export const PERSONAL_ADMIN_SCOPES = ['mcp:manage', 'observability:read', 'observability:operator'] as const;

type PersonalConfig = Pick<
  GatewayConfig,
  'resourceUrl' | 'ownerSubject' | 'personalInvokeToken' | 'personalInvokeTokens' | 'personalAdminToken'
>;

/** Maximum number of non-empty entries in `PERSONAL_INVOKE_TOKENS`. */
export const MAX_PERSONAL_INVOKE_TOKENS = 16;

const ENCODER = new TextEncoder();

async function sha256(token: string): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest('SHA-256', ENCODER.encode(token));
  return new Uint8Array(buf);
}

/** Constant-time equality over fixed-length digests (Web Standards, Node 22+ & Cloudflare Workers). */
function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/** Tokens this long carry enough total entropy that a low per-character entropy is no longer refused. */
const ENTROPY_CHECK_BELOW_CHARS = 48;

/**
 * Whether `token` looks guessable: fewer than 8 distinct characters, one short unit repeated
 * (`aaaa…`, `abcabc…`), or, under {@link ENTROPY_CHECK_BELOW_CHARS} characters, under 3 bits of
 * Shannon entropy per character. Tokens from `openssl rand -hex 32` pass.
 */
function lowEntropy(token: string): boolean {
  const chars = [...token];
  const counts = new Map<string, number>();
  for (const char of chars) counts.set(char, (counts.get(char) ?? 0) + 1);
  if (counts.size < 8) return true;
  let bits = 0;
  for (const count of counts.values()) bits -= (count / chars.length) * Math.log2(count / chars.length);
  return (chars.length < ENTROPY_CHECK_BELOW_CHARS && bits < 3) || /^(.{1,32}?)\1+$/su.test(token);
}

/** Refuses a short, whitespace-bearing, `akema_` or guessable token; `prefix` names its source, never its value. */
function assertUsableToken(token: string, prefix = '') {
  if (ENCODER.encode(token).length < 32 || /\s/u.test(token) || token.startsWith('akema_')) {
    throw new Error(`${prefix}Personal tokens require at least 32 bytes, no whitespace and no akema_ prefix`);
  }
  if (lowEntropy(token)) {
    throw new Error(`${prefix}Personal tokens must be random: generate one with \`openssl rand -hex 32\``);
  }
}

/**
 * Startup checks for the personal tokens. `extraInvoke` are the `PERSONAL_INVOKE_TOKENS` entries:
 * each passes the same rules as the invoke token, and none may repeat another entry, the invoke
 * token or the admin token. Errors name the variable and entry position, never a value.
 */
export function validatePersonalTokens(invoke?: string, admin?: string, extraInvoke: readonly string[] = []) {
  for (const token of [invoke, admin]) {
    if (token !== undefined) assertUsableToken(token);
  }
  if (invoke !== undefined && admin !== undefined && constantTimeEqual(ENCODER.encode(invoke), ENCODER.encode(admin))) {
    throw new Error('Personal invoke and admin tokens must differ');
  }
  if (extraInvoke.filter((token) => token !== '').length > MAX_PERSONAL_INVOKE_TOKENS) {
    throw new Error(`PERSONAL_INVOKE_TOKENS lists at most ${MAX_PERSONAL_INVOKE_TOKENS} tokens`);
  }
  const seen = new Set<string>();
  let firstEmptyError: string | undefined;
  extraInvoke.forEach((token, index) => {
    const prefix = `PERSONAL_INVOKE_TOKENS entry ${index + 1}: `;
    // Report malformed tokens at their original positions before reporting the first gap.
    if (token === '') {
      firstEmptyError ??= `${prefix}empty`;
      return;
    }
    assertUsableToken(token, prefix);
    if (token === admin) throw new Error(`${prefix}must differ from PERSONAL_ADMIN_TOKEN`);
    if (token === invoke) throw new Error(`${prefix}repeats PERSONAL_INVOKE_TOKEN (or PERSONAL_ACCESS_TOKEN)`);
    if (seen.has(token)) throw new Error(`${prefix}repeats an earlier entry`);
    seen.add(token);
  });
  if (firstEmptyError) throw new Error(firstEmptyError);
}

export function createPersonalTokenVerifier(config: PersonalConfig) {
  const { personalInvokeToken, personalInvokeTokens = [], personalAdminToken, resourceUrl, ownerSubject } = config;
  validatePersonalTokens(personalInvokeToken, personalAdminToken, personalInvokeTokens);
  const invokeTokens = personalInvokeToken ? [personalInvokeToken, ...personalInvokeTokens] : personalInvokeTokens;
  const invokePromise = invokeTokens.length > 0 ? Promise.all(invokeTokens.map(sha256)) : undefined;
  const adminPromise = personalAdminToken ? sha256(personalAdminToken) : undefined;
  return async (token: string): Promise<AuthInfo | undefined> => {
    if (!invokePromise && !adminPromise) return undefined;
    const [candidate, invokes = [], admin] = await Promise.all([sha256(token), invokePromise, adminPromise]);
    // Compare against every invoke digest and OR the results: no early exit on the first match.
    let isInvoke = false;
    for (const invoke of invokes) isInvoke = constantTimeEqual(candidate, invoke) || isInvoke;
    const isAdmin = admin !== undefined && constantTimeEqual(candidate, admin);
    if (!isInvoke && !isAdmin) return undefined;
    return {
      token,
      clientId: isInvoke ? 'personal-invoke' : 'personal-admin',
      scopes: [...(isInvoke ? PERSONAL_INVOKE_SCOPES : PERSONAL_ADMIN_SCOPES)],
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      resource: new URL(resourceUrl),
      extra: { subject: ownerSubject ?? 'agentsea:personal', principalKind: 'user', personal: true },
    };
  };
}
