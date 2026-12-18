import type { Context } from 'hono';
import * as z from 'zod/v4';
import { rateLimitKey } from '../../auth/principal.js';
import { REFUSAL_AUDIT_WINDOW_MS } from '../gateway/limits.js';
import { viewEntitled, viewServed } from '../gateway/observability-view-tools.js';
import { auditRateLimited, createRateLimiter, rateLimitMessage } from '../gateway/rate-limit.js';
import { apiError, readBody } from '../gateway/rest-helpers.js';
import type { GatewayModule } from '../module.js';
import { revokeSkillLease } from './leases.js';
import { readShieldQuotaStatus } from './shield.js';

export const RevokeLeaseBody = z.strictObject({ token: z.string().min(1).max(8192) });

export const registerAgentseaRoutes: NonNullable<GatewayModule['registerRoutes']> = (app, services) => {
  const { config, db } = services;
  const limiter = db && createRateLimiter(db, { now: Date.now });
  const insufficientScope = (c: Context, scope: string) => {
    c.header('WWW-Authenticate', `Bearer error="insufficient_scope", scope="${scope}"`);
    return apiError(c, 403, 'insufficient_scope', `Requires ${scope}`);
  };

  // Shield status is instance-wide, so it is an operator view: the operator scope and a subject named
  // in OBSERVABILITY_OPERATOR_SUBJECTS, never a person's own `mcp:manage` or `observability:read`.
  app.get('/api/v1/agentsea/shield', async (c) => {
    const principal = await services.authenticate(c.req.raw);
    if (principal instanceof Response) return principal;
    c.header('Cache-Control', 'no-store');
    if (!principal.scopes.includes('observability:operator')) return insufficientScope(c, 'observability:operator');
    if (!viewServed(config, 'operator')) {
      return apiError(c, 404, 'view_disabled', 'Shield status needs OBSERVABILITY_OPERATOR_SUBJECTS on this instance');
    }
    if (!viewEntitled(config, principal, 'operator')) {
      await services.audit.record(principal, {
        action: 'agentsea.shield.read',
        outcome: 'denied',
        detail: { reason: 'principal_not_allowed' },
      });
      c.header('WWW-Authenticate', 'Bearer error="insufficient_scope", error_description="principal_not_allowed"');
      return apiError(c, 403, 'principal_not_allowed', 'Only an instance operator reads Shield status');
    }
    return c.json(await readShieldQuotaStatus(config.agsShieldUrl));
  });

  app.post('/api/v1/agentsea/leases/revoke', async (c) => {
    const principal = await services.authenticate(c.req.raw);
    if (principal instanceof Response) return principal;
    if (!principal.scopes.includes('mcp:manage')) return insufficientScope(c, 'mcp:manage');
    if (principal.scopes.includes('mcp:invoke')) {
      // Audited once per client and minute, so a token that keeps retrying cannot flood the trail.
      const key = `refusal:agentsea.lease.revoke:separation_of_duties:${principal.clientId}`;
      if (limiter && (await limiter.firstInWindow(principal.subject, key, REFUSAL_AUDIT_WINDOW_MS))) {
        await services.audit.record(principal, {
          action: 'agentsea.lease.revoke',
          outcome: 'denied',
          detail: { reason: 'separation_of_duties' },
        });
      }
      c.header('WWW-Authenticate', 'Bearer error="insufficient_scope", error_description="separation_of_duties"');
      return apiError(c, 403, 'separation_of_duties', 'Use a management token without mcp:invoke');
    }
    const body = await readBody(c, RevokeLeaseBody);
    if (body instanceof Response) return body;
    const key = config.agentseaLeaseHmacKey;
    if (!key || !db || !limiter) return apiError(c, 503, 'gateway_unavailable', 'Skill leases are unavailable');
    try {
      const limit = await limiter.checkAndConsume(rateLimitKey(principal), 'api_mutation');
      if (!limit.ok) {
        await auditRateLimited(services.audit, principal, 'agentsea.lease.revoke', limit);
        c.header('Retry-After', String(limit.retryAfter));
        return apiError(c, 429, limit.error, rateLimitMessage(limit));
      }
      const revoked = await revokeSkillLease({ db, key, sub: principal.subject, aud: config.resourceUrl }, body.token);
      if (!revoked) return apiError(c, 400, 'invalid_request', 'Invalid skill lease');
      await services.audit.record(principal, {
        action: 'agentsea.lease.revoke',
        outcome: 'success',
        detail: { skillSlug: revoked.skillSlug, kitId: revoked.kitId },
      });
      return c.body(null, 204);
    } catch {
      return apiError(c, 503, 'storage_unavailable', 'Lease storage is unavailable');
    }
  });
};
