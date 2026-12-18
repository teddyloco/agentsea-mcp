import type { Capabilities } from '../../capabilities.js';
import type { GatewayConfig } from '../../config.js';
import { assertPublicUrl } from '../../net/destination-policy.js';
import { buildClientConfigs } from './client-config.js';

function publicEndpoint(resource: string) {
  try {
    return assertPublicUrl(resource, { deniedHostSuffixes: [] }).href;
  } catch {
    return '<MCP_URL>';
  }
}

export function renderLlmsTxt(config: GatewayConfig, capabilities: Capabilities): string {
  const endpoint = publicEndpoint(config.resourceUrl);
  const methods = [];
  if (config.authMode !== 'required') methods.push('anonymous');
  if (config.authMode !== 'disabled' && config.oauthEnabled !== false) methods.push('OAuth 2.1');
  if (capabilities.auth.personalBearer) methods.push('personal bearer token');
  if (config.ema) methods.push('Enterprise-Managed Authorization');
  const lines = [
    '# AgentSea MCP Gateway',
    '',
    `Endpoint: ${endpoint} (Streamable HTTP)`,
    `Authentication: ${methods.join(', ')}`,
    `Active modules: ${capabilities.modules
      .filter((m) => m.enabled)
      .map((m) => m.id)
      .join(', ')}`,
    '',
    '## Tools',
    ...capabilities.tools.map(({ name, scopes }) => `- ${name}${scopes.length ? ` — ${scopes.join(', ')}` : ''}`),
    '',
    '## Client setup',
    ...(capabilities.auth.personalBearer
      ? ['Configure the Authorization bearer header in your client using its secret store.']
      : []),
  ];
  for (const [name, snippet] of Object.entries(buildClientConfigs(endpoint))) {
    lines.push(
      '',
      `### ${name}`,
      '',
      `~~~${typeof snippet === 'string' ? 'toml' : 'json'}`,
      typeof snippet === 'string' ? snippet : JSON.stringify(snippet, null, 2),
      '~~~',
    );
  }
  lines.push(
    '',
    '## Security',
    'Keep management and invocation credentials separate.',
    'Approvals are single-use. Changed tool definitions require fresh approval.',
    '',
  );
  return lines.join('\n');
}
