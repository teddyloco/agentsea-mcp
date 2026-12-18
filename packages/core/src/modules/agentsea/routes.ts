import * as z from 'zod/v4';
import { rateLimitKey } from '../../auth/principal.js';
import { auditRateLimited, createRateLimiter, rateLimitMessage } from '../gateway/rate-limit.js';
import { apiError, readBody } from '../gateway/rest-helpers.js';
import type { GatewayModule } from '../module.js';
import { revokeSkillLease } from './leases.js';
import { readShieldQuotaStatus } from './shield.js';

export const RevokeLeaseBody = z.strictObject({ token: z.string().min(1).max(8192) });

export const registerAgentseaRoutes: NonNullable<GatewayModule['registerRoutes']> = (app, services) => {
  const { config, db } = services;
  const limiter = db && createRateLimiter(db, { now: Date.now });
  app.get('/api/v1/agentsea/shield', async (c) => {
    const principal = await services.authenticate(c.req.raw);
    if (principal instanceof Response) return principal;
    if (!principal.scopes.includes('mcp:manage')) return apiError(c, 403, 'insufficient_scope', 'Requires mcp:manage');
    c.header('Cache-Control', 'no-store');
    return c.json(await readShieldQuotaStatus(config.agsShieldUrl));
  });

  app.post('/api/v1/agentsea/leases/revoke', async (c) => {
    const principal = await services.authenticate(c.req.raw);
    if (principal instanceof Response) return principal;
    if (!principal.scopes.includes('mcp:manage')) return apiError(c, 403, 'insufficient_scope', 'Requires mcp:manage');
    if (principal.scopes.includes('mcp:invoke')) {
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
      return c.body(null, 204);
    } catch {
      return apiError(c, 503, 'storage_unavailable', 'Lease storage is unavailable');
    }
  });
};
