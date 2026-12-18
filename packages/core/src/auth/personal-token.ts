import type { AuthInfo } from '@modelcontextprotocol/server';
import type { GatewayConfig } from '../config.js';

export const PERSONAL_INVOKE_SCOPES = ['skills:read', 'mcp:discover', 'mcp:invoke', 'observability:read'] as const;
export const PERSONAL_ADMIN_SCOPES = ['mcp:manage', 'observability:read', 'observability:operator'] as const;

type PersonalConfig = Pick<
  GatewayConfig,
  'resourceUrl' | 'ownerSubject' | 'personalInvokeToken' | 'personalAdminToken'
>;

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

export function validatePersonalTokens(invoke?: string, admin?: string) {
  for (const token of [invoke, admin]) {
    if (token === undefined) continue;
    if (ENCODER.encode(token).length < 32 || /\s/u.test(token) || token.startsWith('akema_')) {
      throw new Error('Personal tokens require at least 32 bytes, no whitespace and no akema_ prefix');
    }
    if (lowEntropy(token)) {
      throw new Error('Personal tokens must be random: generate one with `openssl rand -hex 32`');
    }
  }
  if (invoke !== undefined && admin !== undefined && constantTimeEqual(ENCODER.encode(invoke), ENCODER.encode(admin))) {
    throw new Error('Personal invoke and admin tokens must differ');
  }
}

export function createPersonalTokenVerifier(config: PersonalConfig) {
  const { personalInvokeToken, personalAdminToken, resourceUrl, ownerSubject } = config;
  validatePersonalTokens(personalInvokeToken, personalAdminToken);
  const invokePromise = personalInvokeToken ? sha256(personalInvokeToken) : undefined;
  const adminPromise = personalAdminToken ? sha256(personalAdminToken) : undefined;
  return async (token: string): Promise<AuthInfo | undefined> => {
    if (!invokePromise && !adminPromise) return undefined;
    const [candidate, invoke, admin] = await Promise.all([sha256(token), invokePromise, adminPromise]);
    const isInvoke = invoke !== undefined && constantTimeEqual(candidate, invoke);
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
