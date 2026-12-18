/**
 * Package identity rules (`@<publisher>/<slug>`) of the skill lifecycle contract 2.1 as the SkillX
 * source contract applies them: identities are compared byte for byte, `@agentkit` is reserved for
 * kit provenance, and `ak-`/`ak:` aliases are reserved for `@agentkit`. Both publishers below are
 * SkillX registry names, signed into its releases, so they keep the registry's spelling.
 */
import { verifyFail } from './errors.js';
import { segmentViolation } from './skill-tree.js';

/** The kit-provenance publisher SkillX reserves: `@agentkit/<slug>` kit releases. */
export const RESERVED_PUBLISHER = 'agentkit';
/** The publisher of the public foundation skills on SkillX: `@bestagentkits/<slug>`, named `ak:<slug>`. */
export const FOUNDATION_PUBLISHER = 'bestagentkits';
export type ReleaseProvider = 'skillx' | 'kit';

const IDENTITY_PATTERN = /^@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/;
const MAX_IDENTITY_SEGMENT_BYTES = 64;

export function splitIdentity(identity: string): { publisher: string; slug: string } {
  const slash = identity.indexOf('/');
  return { publisher: identity.slice(1, slash), slug: identity.slice(slash + 1) };
}

/** `identity.invalid` unless `identity` is a canonical `@publisher/slug` whose segments are safe path segments. */
export function validateIdentity(identity: string, field = 'identity'): void {
  if (!IDENTITY_PATTERN.test(identity)) {
    throw verifyFail('identity.invalid', field, `${JSON.stringify(identity)} is not @publisher/slug`);
  }
  const { publisher, slug } = splitIdentity(identity);
  for (const segment of [publisher, slug]) {
    if (segment.length > MAX_IDENTITY_SEGMENT_BYTES) {
      throw verifyFail('identity.invalid', field, `segment ${segment} exceeds ${MAX_IDENTITY_SEGMENT_BYTES} bytes`);
    }
    const reason = segmentViolation(segment);
    if (reason) throw verifyFail('identity.invalid', field, `segment ${segment} ${reason}`);
  }
}

/**
 * The identity must be valid, and the reserved publisher pairs only with the kit provider: another
 * provider claiming `@agentkit` is `identity.reserved_publisher`, a kit outside it `identity.invalid`.
 */
export function checkPublisher(identity: string, provider: ReleaseProvider, field = 'identity'): void {
  validateIdentity(identity, field);
  const { publisher } = splitIdentity(identity);
  if (publisher === RESERVED_PUBLISHER && provider !== 'kit') {
    throw verifyFail(
      'identity.reserved_publisher',
      field,
      `${identity} uses the reserved @${RESERVED_PUBLISHER} publisher`,
    );
  }
  if (publisher !== RESERVED_PUBLISHER && provider === 'kit') {
    throw verifyFail(
      'identity.invalid',
      field,
      `kit content must use the @${RESERVED_PUBLISHER} publisher, not ${identity}`,
    );
  }
}

/** `identity.reserved_alias` when a non-`@agentkit` slug (the projected skill name) starts with `ak-` or `ak:`. */
export function checkReservedAlias(identity: string, field = 'identity'): void {
  const { publisher, slug } = splitIdentity(identity);
  if (publisher === RESERVED_PUBLISHER) return;
  const head = slug.slice(0, 3).replace(/[a-z]/g, (c) => c.toUpperCase());
  if (head === 'AK-' || head === 'AK:') {
    throw verifyFail(
      'identity.reserved_alias',
      field,
      `alias ${slug} is reserved for @${RESERVED_PUBLISHER} identities`,
    );
  }
}
