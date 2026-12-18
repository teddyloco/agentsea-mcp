import type { GatewayModule } from '../module.js';
import { registerAgentseaRoutes } from './routes.js';
import { registerAgentseaTools } from './tools.js';

export const agentseaModule: GatewayModule = {
  id: 'agentsea',
  description: 'Shield quota, signed skill leases and client setup',
  scopes: ['skills:read', 'observability:read', 'mcp:manage'],
  available: () => ({ ok: true }),
  registerTools: registerAgentseaTools,
  registerRoutes: registerAgentseaRoutes,
};
