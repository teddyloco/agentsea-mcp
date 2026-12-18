import type { SqlDatabase } from '../../store/sql.js';

export const LEASE_TTL_SECONDS = 900;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

interface LeaseContext {
  key: string;
  sub: string;
  aud: string;
  db: SqlDatabase;
}

interface Binding {
  skillSlug: string;
  kitId: string;
}

interface Payload extends Binding {
  v: 1;
  jti: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
}

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}

function decode(value: string) {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0));
}

/** Prefixes disambiguate ordinary passphrases from encoded keys. */
export function leaseKeyBytes(value: string) {
  let bytes: Uint8Array<ArrayBuffer>;
  if (value.startsWith('hex:') || /^(?:[a-f\d]{2}){32,}$/i.test(value)) {
    const hex = value.replace(/^hex:/, '');
    if (!/^(?:[a-f\d]{2})+$/i.test(hex)) throw new Error('Invalid hex lease key');
    bytes = Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
  } else if (value.startsWith('base64:') || /^(?:[\w+/-]{43,}|[\w+/-]+={1,2})$/.test(value)) {
    bytes = decode(value.replace(/^base64:/, ''));
  } else {
    bytes = encoder.encode(value.replace(/^utf8:/, ''));
  }
  if (bytes.length < 32) throw new Error('AGENTSEA_LEASE_HMAC_KEY requires at least 32 decoded bytes');
  return bytes;
}

function hmacKey(key: string) {
  return crypto.subtle.importKey('raw', leaseKeyBytes(key), { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ]);
}

export async function issueSkillLease({ key, sub, aud, skillSlug, kitId }: LeaseContext & Binding) {
  if (!sub || !aud || !skillSlug || !kitId) throw new Error('Missing lease binding');
  const iat = Math.floor(Date.now() / 1000);
  const payload: Payload = {
    v: 1,
    jti: crypto.randomUUID(),
    sub,
    aud,
    skillSlug,
    kitId,
    iat,
    exp: iat + LEASE_TTL_SECONDS,
  };
  const json = JSON.stringify(payload);
  if (json.length > 6144) throw new Error('Lease payload too large');
  const data = encode(encoder.encode(json));
  if (data.length > 8148) throw new Error('Lease payload too large');
  const signature = await crypto.subtle.sign('HMAC', await hmacKey(key), encoder.encode(data));
  return { token: `${data}.${encode(new Uint8Array(signature))}`, expiresAt: payload.exp };
}

/** Invalid, expired and revoked credentials all yield null. Storage errors propagate to the caller. */
export async function verifySkillLease(
  { key, sub, aud, db, kitId, skillSlug }: LeaseContext & Partial<Binding>,
  token: string,
): Promise<Payload | null> {
  if (token.length > 8192 || !/^[\w-]+\.[\w-]{43}$/.test(token)) return null;
  const [data, signature] = token.split('.');
  if (!data || !signature) return null;
  const mac = decode(signature);
  if (encode(mac) !== signature) return null;
  if (!(await crypto.subtle.verify('HMAC', await hmacKey(key), mac, encoder.encode(data)))) return null;
  let payload: Payload;
  try {
    const bytes = decode(data);
    if (encode(bytes) !== data) return null;
    payload = JSON.parse(decoder.decode(bytes));
  } catch {
    return null;
  }
  if (payload?.v !== 1 || typeof payload.jti !== 'string' || !payload.jti) return null;
  if (!aud || payload.aud !== aud || !sub || payload.sub !== sub) return null;
  if (
    typeof payload.kitId !== 'string' ||
    !payload.kitId ||
    typeof payload.skillSlug !== 'string' ||
    !payload.skillSlug
  ) {
    return null;
  }
  if (kitId !== undefined && kitId !== payload.kitId) return null;
  if (skillSlug !== undefined && skillSlug !== payload.skillSlug) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(payload.iat) || payload.iat > now || payload.exp !== payload.iat + LEASE_TTL_SECONDS) {
    return null;
  }
  if (payload.exp <= now) return null;
  const revoked = await db
    .prepare('SELECT 1 FROM agentsea_lease_revocations WHERE owner = ? AND jti = ?')
    .bind(sub, payload.jti)
    .first();
  return revoked === null ? payload : null;
}

export async function revokeSkillLease(context: LeaseContext, token: string): Promise<boolean> {
  const payload = await verifySkillLease(context, token);
  if (!payload) return false;
  await context.db
    .prepare('INSERT OR IGNORE INTO agentsea_lease_revocations (owner, jti, expires_at) VALUES (?, ?, ?)')
    .bind(context.sub, payload.jti, payload.exp)
    .run();
  return true;
}
