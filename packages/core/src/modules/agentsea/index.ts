import { viewServed } from '../gateway/observability-view-tools.js';
import type { GatewayModule } from '../module.js';
import { registerAgentseaRoutes } from './routes.js';
import { registerAgentseaTools } from './tools.js';

const SCOPES = ['skills:read', 'observability:operator', 'mcp:manage'] as const;

export const agentseaModule: GatewayModule = {
  id: 'agentsea',
  description: 'Shield quota, signed skill leases and client setup',
  scopes: SCOPES,
  // The operator scope is enforced (and advertised) only while the instance names operators.
  scopesFor: (config) => SCOPES.filter((scope) => scope !== 'observability:operator' || viewServed(config, 'operator')),
  available: () => ({ ok: true }),
  registerTools: registerAgentseaTools,
  registerRoutes: registerAgentseaRoutes,
};
