export function buildClientConfigs(mcpUrl: string) {
  const http = { type: 'http', url: mcpUrl };
  return {
    claude: { mcpServers: { agentsea: http } },
    codex: `[mcp_servers.agentsea]\nurl = ${JSON.stringify(mcpUrl)}`,
    cursor: { mcpServers: { agentsea: { url: mcpUrl } } },
    agy: { mcpServers: { agentsea: { serverUrl: mcpUrl } } },
    omp: { mcpServers: { agentsea: http } },
  };
}
