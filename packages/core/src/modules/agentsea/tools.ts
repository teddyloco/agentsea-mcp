import * as z from 'zod/v4';
import { hasScope } from '../../auth/scopes.js';
import type { Principal } from '../../auth/verifier.js';
import { jsonResult, toolError } from '../../tools/tool-results.js';
import type { GatewayModule, ModuleServices } from '../module.js';
import { buildClientConfigs } from './client-config.js';
import { issueSkillLease, verifySkillLease } from './leases.js';
import { readShieldQuotaStatus } from './shield.js';

const slug = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/);
const kit = z.string().min(1).max(256);
const clients = z.enum(['claude', 'codex', 'cursor', 'agy', 'omp']);

const unavailable = () => toolError('lease_unavailable', 'Skill leases unavailable');

async function entitled(services: ModuleServices, principal: Principal, skillSlug: string, kitId: string) {
  if (services.kitSkills && kitId !== 'personal') {
    const kits = await services.kitSkills.sync(principal);
    return kits.some(
      (item) => item.kit === kitId && item.skills.some((skill) => skill.identity === `@agentsea/${skillSlug}`),
    );
  }
  const provider = services.skills ?? services.skillLibrary?.provider;
  if (!provider) return false;
  const entries = await provider.list(principal);
  const entry = entries.find(
    ({ uri }) => uri === `skill://${skillSlug}/SKILL.md` || uri.endsWith(`/${skillSlug}/SKILL.md`),
  );
  return entry !== undefined && Boolean(await provider.get(entry.uri, principal));
}

export const registerAgentseaTools: NonNullable<GatewayModule['registerTools']> = (server, services, principal) => {
  const { config, db } = services;
  if (hasScope(principal, 'observability:read')) {
    server.registerTool(
      'shield_quota_status',
      { description: 'Read redacted Shield account and queue counts.', inputSchema: z.strictObject({}) },
      async () => jsonResult(await readShieldQuotaStatus(config.agsShieldUrl)),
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
