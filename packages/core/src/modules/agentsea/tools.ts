import * as z from 'zod/v4';
import { hasScope } from '../../auth/scopes.js';
import type { Principal } from '../../auth/verifier.js';
import { RESERVED_PUBLISHER } from '../../skillx/identity.js';
import { jsonResult, toolError } from '../../tools/tool-results.js';
import { viewEntitled, viewServed } from '../gateway/observability-view-tools.js';
import type { GatewayModule, ModuleServices } from '../module.js';
import { buildClientConfigs } from './client-config.js';
import { issueSkillLease, verifySkillLease } from './leases.js';
import { readShieldQuotaStatus } from './shield.js';

const slug = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/);
const kit = z.string().min(1).max(256);
const clients = z.enum(['claude', 'codex', 'cursor', 'agy', 'omp']);

const unavailable = () => toolError('lease_unavailable', 'Skill leases unavailable');

/**
 * Whether the caller may hold a lease for `skillSlug` under `kitId`. A kit lease needs the caller's
 * synced kit skills (`KIT_SKILLS_ENABLED`) and the kit to list the skill; `personal` needs one of the
 * exact skill URIs `skill://<slug>/SKILL.md` or `skill://agentsea/<slug>/SKILL.md` in the caller's
 * own provider. A kit id is never taken on trust.
 */
async function entitled(services: ModuleServices, principal: Principal, skillSlug: string, kitId: string) {
  if (kitId !== 'personal') {
    if (!services.kitSkills) return false;
    const kits = await services.kitSkills.sync(principal);
    return kits.some(
      (item) =>
        item.kit === kitId && item.skills.some((skill) => skill.identity === `@${RESERVED_PUBLISHER}/${skillSlug}`),
    );
  }
  const provider = services.skills ?? services.skillLibrary?.provider;
  if (!provider) return false;
  const listed = new Set((await provider.list(principal)).map((entry) => entry.uri));
  for (const uri of [`skill://${skillSlug}/SKILL.md`, `skill://agentsea/${skillSlug}/SKILL.md`]) {
    if (listed.has(uri) && (await provider.get(uri, principal))) return true;
  }
  return false;
}

export const registerAgentseaTools: NonNullable<GatewayModule['registerTools']> = (server, services, principal) => {
  const { config, db } = services;
  // Shield status describes the whole instance, not the caller: only an operator named in
  // OBSERVABILITY_OPERATOR_SUBJECTS reads it, like the operator diagnostics view.
  if (hasScope(principal, 'observability:operator') && viewServed(config, 'operator')) {
    server.registerTool(
      'shield_quota_status',
      { description: 'Read redacted instance-wide Shield account and queue counts.', inputSchema: z.strictObject({}) },
      async () => {
        if (!viewEntitled(config, principal, 'operator')) {
          await services.audit.record(principal, {
            action: 'agentsea.shield.read',
            outcome: 'denied',
            detail: { reason: 'principal_not_allowed' },
          });
          return toolError('principal_not_allowed', 'Only an instance operator reads Shield status');
        }
        return jsonResult(await readShieldQuotaStatus(config.agsShieldUrl));
      },
    );
  }
  if (!hasScope(principal, 'skills:read')) return;
  const key = config.agentseaLeaseHmacKey;
  const context = key && db ? { key, db, sub: principal.subject, aud: config.resourceUrl } : undefined;
  server.registerTool(
    'agentsea_skill_lease_issue',
    {
      description: 'Issue a 15-minute lease for a skill available to you.',
      inputSchema: z.strictObject({ skillSlug: slug, kitId: kit }),
    },
    async ({ skillSlug, kitId }) => {
      if (!context) return unavailable();
      try {
        if (!(await entitled(services, principal, skillSlug, kitId))) {
          return toolError('skill_unavailable', 'Skill unavailable');
        }
        return jsonResult(await issueSkillLease({ ...context, skillSlug, kitId }));
      } catch {
        return unavailable();
      }
    },
  );
  server.registerTool(
    'agentsea_skill_lease_verify',
    {
      description: 'Verify a lease for your identity and optionally a specific skill or kit.',
      inputSchema: z.strictObject({ token: z.string().max(8192), skillSlug: slug.optional(), kitId: kit.optional() }),
    },
    async ({ token, skillSlug, kitId }) => {
      if (!context) return unavailable();
      try {
        const lease = await verifySkillLease({ ...context, skillSlug, kitId }, token);
        return jsonResult(
          lease
            ? { valid: true, skillSlug: lease.skillSlug, kitId: lease.kitId, expiresAt: lease.exp }
            : { valid: false },
        );
      } catch {
        return unavailable();
      }
    },
  );
  server.registerTool(
    'agentsea_client_setup',
    {
      description: 'Get connection settings for an MCP client.',
      inputSchema: z.strictObject({ client: clients.optional() }),
    },
    async ({ client }) => {
      const configs = buildClientConfigs(config.resourceUrl);
      const snippet = client ? configs[client] : configs;
      if (typeof snippet === 'string') return { content: [{ type: 'text' as const, text: snippet }] };
      return jsonResult(snippet);
    },
  );
};
