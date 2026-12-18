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

/**
 * Only an explicit prefix selects an encoding: `hex:` and `base64:` decode, `utf8:` and no prefix
 * use the text's UTF-8 bytes. A value is never sniffed, so a passphrase that merely looks like hex
 * or base64 keeps its full UTF-8 length.
 */
export function leaseKeyBytes(value: string) {
  let bytes: Uint8Array<ArrayBuffer>;
  if (value.startsWith('hex:')) {
    const hex = value.slice('hex:'.length);
    if (!/^(?:[a-f\d]{2})+$/i.test(hex)) throw new Error('Invalid hex lease key');
    bytes = Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
  } else if (value.startsWith('base64:')) {
    const text = value.slice('base64:'.length);
    if (!/^[\w+/-]+={0,2}$/.test(text)) throw new Error('Invalid base64 lease key');
    try {
      bytes = decode(text);
    } catch {
      throw new Error('Invalid base64 lease key');
    }
  } else {
    bytes = encoder.encode(value.startsWith('utf8:') ? value.slice('utf8:'.length) : value);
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

/** The signature, subject, audience, bindings and lifetime of a lease; whether it was revoked is not checked. */
async function readLease(
  { key, sub, aud, kitId, skillSlug }: Omit<LeaseContext, 'db'> & Partial<Binding>,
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
  return payload;
}

/** Invalid, expired and revoked credentials all yield null. Storage errors propagate to the caller. */
export async function verifySkillLease(
  context: LeaseContext & Partial<Binding>,
  token: string,
): Promise<Payload | null> {
  const payload = await readLease(context, token);
  if (!payload) return null;
  const revoked = await context.db
    .prepare('SELECT 1 FROM agentsea_lease_revocations WHERE owner = ? AND jti = ?')
    .bind(context.sub, payload.jti)
    .first();
  return revoked === null ? payload : null;
}

/**
 * Revoke a live lease of the caller and sweep the revocations of expired leases. Idempotent: a lease
 * the caller already revoked is revoked again without a change. Null when the lease is not the caller's, or is invalid or expired.
 */
export async function revokeSkillLease(context: LeaseContext, token: string): Promise<Payload | null> {
  const payload = await readLease(context, token);
  if (!payload) return null;
  // A revocation only matters until its lease expires, so every revocation also sweeps the expired
  // ones: the table stays at most one lease lifetime deep, with or without a scheduled purge.
  await context.db.batch([
    context.db
      .prepare('DELETE FROM agentsea_lease_revocations WHERE expires_at < ?')
      .bind(Math.floor(Date.now() / 1000)),
    context.db
      .prepare('INSERT OR IGNORE INTO agentsea_lease_revocations (owner, jti, expires_at) VALUES (?, ?, ?)')
      .bind(context.sub, payload.jti, payload.exp),
  ]);
  return payload;
}
