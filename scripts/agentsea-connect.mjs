#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

function buildClientConfigs(mcpUrl) {
  const http = { type: 'http', url: mcpUrl };
  return {
    claude: { mcpServers: { agentsea: http } },
    codex: `[mcp_servers.agentsea]\nurl = ${JSON.stringify(mcpUrl)}`,
    cursor: { mcpServers: { agentsea: { url: mcpUrl } } },
    agy: { mcpServers: { agentsea: { serverUrl: mcpUrl } } },
    omp: { mcpServers: { agentsea: http } },
  };
}

const usage = 'node scripts/agentsea-connect.mjs [mcpUrl] [--client claude|codex|cursor|agy|omp|all] [--inspect]';

async function probe(endpoint, path) {
  try {
    const response = await fetch(new URL(path, endpoint), { redirect: 'error', signal: AbortSignal.timeout(3000) });
    await response.body?.cancel();
    return `${path} ${response.status}`;
  } catch {
    return `${path} unavailable`;
  }
}

function codexNames(text) {
  const names = [];
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*\[\s*mcp_servers\s*\.\s*(?:"([^"]+)"|'([^']+)'|([\w-]+))\s*(?:\.[\w.-]+)?\s*\]\s*(?:#.*)?$/.exec(
      line,
    );
    if (match) names.push(match[1] ?? match[2] ?? match[3]);
  }
  return names;
}

function jsonNames(text) {
  const data = JSON.parse(text);
  const names = Object.keys(data.mcpServers ?? data.servers ?? {});
  for (const project of Object.values(data.projects ?? {})) names.push(...Object.keys(project?.mcpServers ?? {}));
  return names;
}

async function inspect() {
  const files = {
    claude: '.claude.json',
    codex: '.codex/config.toml',
    agy: '.gemini/antigravity-cli/mcp_config.json',
    omp: '.omp/agent/mcp.json',
  };
  const seen = new Map();
  for (const [client, file] of Object.entries(files)) {
    try {
      const text = await readFile(join(homedir(), file), 'utf8');
      const names = client === 'codex' ? codexNames(text) : jsonNames(text);
      for (const name of new Set(names)) {
        if (!seen.has(name)) seen.set(name, []);
        seen.get(name).push(client);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') console.error(`${client} configuration could not be read`);
    }
  }
  const duplicates = [...seen].filter(([, clients]) => clients.length > 1);
  console.log(`Duplicate server names across clients: ${duplicates.length}`);
  for (const [name, clients] of duplicates) {
    // Never print configuration values, parser errors, URLs or credential-shaped keys.
    const safe = /^[a-zA-Z][\w.-]{0,30}$/.test(name) && !/^(sk[-_]|gh[pousr]_|akema_|bearer|eyJ)/i.test(name);
    console.log(`${safe ? name : '[redacted]'} — ${clients.join(', ')}`);
  }
}

async function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: { client: { type: 'string', default: 'all' }, inspect: { type: 'boolean' } },
  });
  const endpoint = new URL(positionals[0] ?? 'https://mcp.agentsea.space/mcp');
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(endpoint.hostname);
  if (
    positionals.length > 1 ||
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash ||
    (endpoint.protocol !== 'https:' && !(local && endpoint.protocol === 'http:'))
  )
    throw new Error();
  const configs = buildClientConfigs(endpoint.href);
  if (values.client !== 'all' && !Object.hasOwn(configs, values.client)) throw new Error();
  const probes = ['/healthz', '/llms.txt', '/api/v1/capabilities'].map((path) => probe(endpoint, path));
  console.error((await Promise.all(probes)).join(' · '));
  for (const [name, config] of Object.entries(configs)) {
    if (values.client !== 'all' && values.client !== name) continue;
    if (values.client === 'all') console.log(`\n${name}`);
    console.log(typeof config === 'string' ? config : JSON.stringify(config, null, 2));
  }
  if (values.inspect) await inspect();
}

main().catch(() => {
  console.error(usage);
  process.exitCode = 1;
});
