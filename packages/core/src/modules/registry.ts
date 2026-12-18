import { accountModule } from './account/index.js';
import { agentseaModule } from './agentsea/index.js';
import { contributorModule } from './contributor/index.js';
import { gatewayModule } from './gateway/index.js';
import type { GatewayModule } from './module.js';

/** Every module this build ships. A module runs only when listed in `MODULES` and available. */
export const DEFAULT_MODULES: readonly GatewayModule[] = [
  // Mount specific routes before the gateway's catch-all management middleware.
  agentseaModule,
  gatewayModule,
  accountModule,
  contributorModule,
];
