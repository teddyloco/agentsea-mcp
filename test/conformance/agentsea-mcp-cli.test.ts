import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { perfBudget } from '../../packages/core/test/perf-budget.js';

/**
 * scripts/agentsea-mcp.mjs end to end: the CLI runs as a child process with a temporary HOME
 * against a local fake Streamable HTTP MCP server (401 without the token, JSON or SSE answers,
 * paginated tools/list) and a stub of the connection import API.
 */

const SCRIPT = fileURLToPath(new URL('../../scripts/agentsea-mcp.mjs', import.meta.url));
const TIMEOUT = perfBudget(60_000);

interface Fake {
  url: string;
  token: string;
  manageToken: string;
  sse: boolean;
  imports: { path: string; body: { config: { mcpServers: Record<string, { headers?: Record<string, string> }> } } }[];
  close(): Promise<void>;
}

const TOOLS = [
  { name: 'server_info', description: 'Gateway info', inputSchema: { type: 'object' } },
  {
    name: 'mcp_search_tools',
    description: 'Search',
    inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
  },
];

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

async function startFake(options: { token?: string; sse?: boolean } = {}): Promise<Fake> {
  const fake = {
    url: '',
    token: options.token ?? randomBytes(24).toString('hex'),
    manageToken: randomBytes(24).toString('hex'),
    sse: options.sse ?? false,
    imports: [] as Fake['imports'],
  };
  const reply = (res: ServerResponse, message: unknown, session?: string) => {
    const headers: Record<string, string> = session ? { 'mcp-session-id': session } : {};
    if (fake.sse) {
      res.writeHead(200, { ...headers, 'content-type': 'text/event-stream' });
      res.end(`event: message\ndata: ${JSON.stringify(message)}\n\n`);
    } else {
      res.writeHead(200, { ...headers, 'content-type': 'application/json' });
      res.end(JSON.stringify(message));
    }
  };
  const server: Server = createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname;
    const body = await readBody(req);
    if (path === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', version: 'test' }));
      return;
    }
    if (path.startsWith('/api/v1/connections/import/')) {
      if (req.headers.authorization !== `Bearer ${fake.manageToken}`) {
        res.writeHead(401).end();
        return;
      }
      const parsed = JSON.parse(body);
      fake.imports.push({ path, body: parsed });
      const apply = path.endsWith('/apply');
      const keys = Object.keys(parsed.config.mcpServers).filter((key) => !parsed.only || parsed.only.includes(key));
      const items = keys.map((key) => ({
        source: key,
        name: key,
        action: 'create',
        warnings: [],
        ...(apply ? { id: `conn-${key}` } : {}),
      }));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ items, summary: { create: items.length, skip: 0, refuse: 0 } }));
      return;
    }
    if (path !== '/mcp') {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(req.method === 'DELETE' ? 200 : 405).end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${fake.token}`) {
      res.writeHead(401, {
        'www-authenticate': `Bearer resource_metadata="${fake.url.replace('/mcp', '/.well-known/oauth-protected-resource/mcp')}"`,
      });
      res.end();
      return;
    }
    const message = JSON.parse(body);
    if (message.method === 'initialize') {
      reply(
        res,
        {
          jsonrpc: '2.0',
          id: message.id,
          result: {
            protocolVersion: '2025-11-25',
            capabilities: { tools: {} },
            serverInfo: { name: 'fake', version: '1' },
          },
        },
        'session-1',
      );
      return;
    }
    if (req.headers['mcp-session-id'] !== 'session-1') {
      res.writeHead(400).end();
      return;
    }
    if (message.id === undefined) {
      res.writeHead(202).end();
      return;
    }
    if (message.method === 'tools/list') {
      const second = message.params?.cursor === 'page-2';
      const result = second ? { tools: TOOLS.slice(1) } : { tools: TOOLS.slice(0, 1), nextCursor: 'page-2' };
      reply(res, { jsonrpc: '2.0', id: message.id, result });
      return;
    }
    if (message.method === 'tools/call') {
      reply(res, { jsonrpc: '2.0', id: message.id, result: { content: [{ type: 'text', text: 'pong' }] } });
      return;
    }
    reply(res, { jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'not found' } });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
  return { ...fake, close: () => new Promise<void>((resolve) => server.close(() => resolve())) } as Fake & typeof fake;
}

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
}

const homes: string[] = [];

/** A temporary HOME with a PATH that holds node and the base system only (no real agent CLIs). */
function makeHome(): string {
  const home = mkdtempSync(join(tmpdir(), 'agentsea-cli-'));
  homes.push(home);
  mkdirSync(join(home, 'bin'));
  symlinkSync(process.execPath, join(home, 'bin', 'node'));
  return home;
}

function envFor(home: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return { HOME: home, PATH: `${join(home, 'bin')}:/usr/bin:/bin`, SHELL: '/bin/sh', LANG: 'C', ...extra };
}

function run(home: string, args: string[], input = '', extra: Record<string, string> = {}): Promise<Run> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      env: envFor(home, extra),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(input);
  });
}

const json = (result: Run) => JSON.parse(result.stdout);

function write(home: string, file: string, text: string): string {
  const path = join(home, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  return path;
}

/** Every file under a directory with its bytes, for "nothing else changed" comparisons. */
function snapshot(dir: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) out.set(path, readFileSync(path, 'utf8'));
    }
  };
  walk(dir);
  return out;
}

/** Assert the token appears nowhere under HOME except the token file. */
function expectNoSecret(home: string, token: string) {
  for (const [path, text] of snapshot(home)) {
    if (path === join(home, '.config', 'agentsea', 'token')) continue;
    expect(text.includes(token), path).toBe(false);
  }
}

/** True when `after` is `before` with text inserted at one place (every other byte kept). */
function isInsertion(before: string, after: string): boolean {
  let p = 0;
  while (p < before.length && before[p] === after[p]) p++;
  return after.endsWith(before.slice(p)) && after.length > before.length;
}

const CLAUDE = `{
  "numStartups": 3,
  "mcpServers": {
    "github": {
      "type": "http",
      "url": "https://api.githubcopilot.com/mcp/"
    }
  },
  "projects": {}
}
`;

const OMP = `{
  // personal servers
  "mcpServers": {
    /* docs mirror */
    "docs": { "type": "http", "url": "https://docs.example.com/mcp" },
    "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] }
  }
}
`;

const CODEX_HEAD = `# Codex settings, edited by hand
model = "gpt-5" # keep

[mcp_servers.docs]
url = "https://docs.example.com/mcp"
bearer_token_env_var = "DOCS_TOKEN"

`;
const CODEX_TAIL = `

# local tools below
[mcp_servers.local]
command = "npx"
args = [
  "-y",
  "local-mcp",
]
`;

function fixtures(home: string, url: string) {
  write(home, '.profile', '# login profile\n');
  return {
    claude: write(home, '.claude.json', CLAUDE),
    omp: write(home, '.omp/agent/mcp.json', OMP),
    codex: write(
      home,
      '.codex/config.toml',
      `${CODEX_HEAD}[mcp_servers.agentsea] # old entry\nurl = "${url}"\nstartup_timeout_sec = 20${CODEX_TAIL}`,
    ),
  };
}

let fake: Fake;
let sseFake: Fake;

beforeAll(async () => {
  fake = await startFake();
  sseFake = await startFake({ sse: true });
});

afterAll(async () => {
  await fake.close();
  await sseFake.close();
});

afterEach(() => {
  for (const home of homes.splice(0)) rmSync(home, { recursive: true, force: true });
});

describe('agentsea-mcp CLI', () => {
  it(
    'stores the token with private permissions and never takes it from argv',
    async () => {
      const home = makeHome();
      const set = await run(home, ['token', 'set', '--token-stdin', '--json'], `${fake.token}\n`);
      expect(set.code).toBe(0);
      expect(set.stdout).not.toContain(fake.token);
      const file = join(home, '.config', 'agentsea', 'token');
      expect(statSync(file).mode & 0o777).toBe(0o600);
      expect(statSync(dirname(file)).mode & 0o777).toBe(0o700);
      expect(readFileSync(file, 'utf8').trim()).toBe(fake.token);
      const fp = await run(home, ['token', 'fingerprint', '--json']);
      expect(json(fp).fingerprint).toBe(json(set).fingerprint);
      const argv = await run(home, ['token', 'set', `--token=${fake.token}`]);
      expect(argv.code).toBe(2);
      expect(argv.stderr).not.toContain(fake.token);
    },
    TIMEOUT,
  );

  it(
    'installs idempotently into claude, codex and omp, keeping every other byte, and verifies',
    async () => {
      const home = makeHome();
      const files = fixtures(home, fake.url);
      await run(home, ['token', 'set', '--token-stdin'], fake.token);
      const first = await run(home, ['install', '--agent', 'claude,codex,omp', '--url', fake.url, '--yes', '--json']);
      expect(first.code, first.stdout + first.stderr).toBe(0);
      const report = json(first);
      expect(report.agents.map((a: { action: string }) => a.action)).toEqual(['add', 'update', 'add']);
      for (const item of report.verify) {
        expect(item.ok, JSON.stringify(item)).toBe(true);
        expect(item.tools).toBe(2);
      }
      // JSON: pure insertions, comments and other servers untouched.
      expect(isInsertion(CLAUDE, readFileSync(files.claude, 'utf8'))).toBe(true);
      expect(isInsertion(OMP, readFileSync(files.omp, 'utf8'))).toBe(true);
      const claude = JSON.parse(readFileSync(files.claude, 'utf8'));
      expect(claude.mcpServers.agentsea).toEqual({
        type: 'http',
        url: fake.url,
        headersHelper: `${join(home, '.config/agentsea/bin/agentsea-mcp')} auth-helper --format claude`,
      });
      // TOML: only the [mcp_servers.agentsea] block changed.
      expect(readFileSync(files.codex, 'utf8')).toBe(
        `${CODEX_HEAD}[mcp_servers.agentsea]\nurl = "${fake.url}"\nbearer_token_env_var = "AGENTSEA_MCP_TOKEN"${CODEX_TAIL}`,
      );
      const zshenv = readFileSync(join(home, '.zshenv'), 'utf8');
      expect(zshenv).toContain('export AGENTSEA_MCP_TOKEN=');
      expect(readFileSync(join(home, '.profile'), 'utf8')).toContain('# >>> agentsea-mcp >>>');

      const before = snapshot(home);
      const second = await run(home, ['install', '--agent', 'claude,codex,omp', '--url', fake.url, '--yes', '--json']);
      expect(second.code, second.stdout).toBe(0);
      expect(json(second).agents.every((a: { action: string }) => a.action === 'unchanged')).toBe(true);
      expect(json(second).run).toBeUndefined();
      expect(snapshot(home)).toEqual(before);

      const list = json(await run(home, ['list', '--url', fake.url, '--json']));
      const states = Object.fromEntries(
        list.servers.map((s: { agent: string; name: string; state: string }) => [`${s.agent}:${s.name}`, s.state]),
      );
      expect(states).toMatchObject({
        'claude:agentsea': 'agentsea',
        'codex:agentsea': 'agentsea',
        'omp:agentsea': 'agentsea',
        'codex:docs': 'duplicate',
        'omp:docs': 'duplicate',
        'omp:fs': 'local-only',
      });
      expectNoSecret(home, fake.token);
      expect(first.stdout + second.stdout).not.toContain(fake.token);
    },
    TIMEOUT,
  );

  it(
    'refuses to overwrite an entry pointing elsewhere unless --replace, and dry-run writes nothing',
    async () => {
      const home = makeHome();
      const files = fixtures(home, 'https://other.example.com/mcp');
      await run(home, ['token', 'set', '--token-stdin'], fake.token);
      const before = snapshot(home);
      const conflict = await run(home, ['install', '--agent', 'codex', '--url', fake.url, '--yes', '--json']);
      expect(conflict.code).toBe(4);
      expect(snapshot(home)).toEqual(before);

      const dry = await run(home, [
        'install',
        '--agent',
        'claude,codex,omp',
        '--url',
        fake.url,
        '--replace',
        '--dry-run',
        '--json',
      ]);
      expect(dry.code).toBe(0);
      expect(snapshot(home)).toEqual(before);
      const diff = json(dry).diff.join('\n');
      expect(diff).toContain('+bearer_token_env_var = "AGENTSEA_MCP_TOKEN"');
      expect(diff).toContain('-url = "https://other.example.com/mcp"');
      expect(dry.stdout).not.toContain(fake.token);

      const replaced = await run(home, [
        'install',
        '--agent',
        'codex',
        '--url',
        fake.url,
        '--replace',
        '--yes',
        '--json',
      ]);
      expect(replaced.code, replaced.stdout).toBe(0);
      expect(readFileSync(files.codex, 'utf8')).toContain(`url = "${fake.url}"`);
    },
    TIMEOUT,
  );

  it(
    'rolls back to the original bytes when verification fails, and rollback restores a run',
    async () => {
      const home = makeHome();
      const files = fixtures(home, fake.url);
      await run(home, ['token', 'set', '--token-stdin'], randomBytes(24).toString('hex'));
      const before = { claude: readFileSync(files.claude, 'utf8'), codex: readFileSync(files.codex, 'utf8') };
      const failed = await run(home, ['install', '--agent', 'claude,codex', '--url', fake.url, '--yes', '--json']);
      expect(failed.code).toBe(3);
      const report = json(failed);
      expect(report.verify.map((v: { error: { class: string } }) => v.error.class)).toEqual(['auth_401', 'auth_401']);
      expect(readFileSync(files.claude, 'utf8')).toBe(before.claude);
      expect(readFileSync(files.codex, 'utf8')).toBe(before.codex);
      expect(existsSync(join(home, '.zshenv'))).toBe(false);

      await run(home, ['token', 'set', '--token-stdin'], fake.token);
      const ok = await run(home, ['install', '--agent', 'claude', '--url', fake.url, '--yes', '--json']);
      expect(ok.code).toBe(0);
      const runId = json(ok).run;
      const backups = json(await run(home, ['backups', 'list', '--json']));
      const backup = backups.runs.find((r: { id: string }) => r.id === runId);
      expect(backup.files[0].sha256).toMatch(/^[0-9a-f]{64}$/);
      const rolled = await run(home, ['rollback', '--run', runId, '--yes', '--json']);
      expect(rolled.code).toBe(0);
      expect(readFileSync(files.claude, 'utf8')).toBe(before.claude);
      expect((await run(home, ['rollback', '--run', 'nope', '--yes'])).code).toBe(5);
    },
    TIMEOUT,
  );

  it(
    'verifies over JSON and SSE with pagination, both transports, and the 401 negative check',
    async () => {
      const home = makeHome();
      await run(home, ['token', 'set', '--token-stdin'], sseFake.token);
      const direct = await run(home, ['verify', '--url', sseFake.url, '--repeat', '3', '--json']);
      expect(direct.code, direct.stdout).toBe(0);
      const [report] = json(direct).reports;
      expect(report).toMatchObject({ ok: true, tools: 2, negative: { ok: true, status: 401, challenge: true } });
      expect(report.toolSchemaBytes).toBeGreaterThan(0);
      expect(report.tools_list_ms.max).toBeGreaterThanOrEqual(report.tools_list_ms.p50);

      write(home, '.omp/agent/mcp.json', '{}\n');
      const install = await run(home, ['install', '--agent', 'omp,cursor', '--url', sseFake.url, '--yes', '--json']);
      expect(install.code, install.stdout).toBe(0);
      expect(json(install).warnings.map((w: { agent: string }) => w.agent)).toEqual(['cursor']);
      const both = await run(home, [
        'verify',
        '--agent',
        'omp,cursor',
        '--url',
        sseFake.url,
        '--transport',
        'both',
        '--json',
      ]);
      expect(both.code, both.stdout).toBe(0);
      for (const item of json(both).reports) {
        expect(item.results.http.tools).toBe(2);
        expect(item.results.stdio.tools).toBe(2);
      }
      expect(both.stdout).not.toContain(sseFake.token);
      const missing = makeHome();
      const none = await run(missing, ['verify', '--url', sseFake.url, '--json']);
      expect(none.code).toBe(5);
    },
    TIMEOUT,
  );

  it(
    'bridges stdio to Streamable HTTP and the shim answers auth-helper',
    async () => {
      const home = makeHome();
      await run(home, ['token', 'set', '--token-stdin'], sseFake.token);
      const messages = [
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
        },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'server_info', arguments: {} } },
      ];
      const bridged = await run(
        home,
        ['bridge', '--url', sseFake.url],
        messages.map((m) => JSON.stringify(m)).join('\n'),
      );
      expect(bridged.code).toBe(0);
      const answers = bridged.stdout
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      expect(answers.map((a: { id: number }) => a.id).sort()).toEqual([1, 2, 3]);
      expect(answers.find((a: { id: number }) => a.id === 3).result.content[0].text).toBe('pong');
      expect(bridged.stdout).not.toContain(sseFake.token);

      const other = makeHome();
      await run(other, ['token', 'set', '--token-stdin'], randomBytes(24).toString('hex'));
      const refused = await run(other, ['bridge', '--url', sseFake.url], `${JSON.stringify(messages[0])}\n`);
      expect(JSON.parse(refused.stdout).error.data.agentsea).toBe('auth_401');

      await run(home, ['install', '--agent', 'omp', '--url', sseFake.url, '--yes', '--no-verify']);
      const shim = join(home, '.config', 'agentsea', 'bin', 'agentsea-mcp');
      const helper = await new Promise<string>((resolve) => {
        const child = spawn(shim, ['auth-helper', '--format', 'claude'], { env: envFor(home) });
        let out = '';
        child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
          out += chunk;
        });
        child.on('close', () => resolve(out));
      });
      expect(JSON.parse(helper)).toEqual({ Authorization: `Bearer ${sseFake.token}` });
    },
    TIMEOUT,
  );

  it(
    'folds remote servers through import preview and apply in batches of 20, leaving stdio local',
    async () => {
      const home = makeHome();
      fixtures(home, fake.url);
      const many = Object.fromEntries(
        Array.from({ length: 24 }, (_, i) => [`svc${i}`, { url: `https://svc${i}.example.com/mcp` }]),
      );
      write(home, '.cursor/mcp.json', JSON.stringify({ mcpServers: many }, null, 2));
      const dry = await run(
        home,
        ['fold', '--url', fake.url, '--dry-run', '--manage-token-stdin', '--json'],
        fake.manageToken,
      );
      expect(dry.code, dry.stdout + dry.stderr).toBe(0);
      expect(fake.imports.every((call) => call.path.endsWith('/preview'))).toBe(true);
      fake.imports.length = 0;
      const docsToken = randomBytes(16).toString('hex');

      const folded = await run(
        home,
        ['fold', '--url', fake.url, '--resolve-env', '--yes', '--manage-token-stdin', '--json'],
        fake.manageToken,
        { DOCS_TOKEN: docsToken },
      );
      expect(folded.code, folded.stdout + folded.stderr).toBe(0);
      const result = json(folded);
      const docs = result.items.find((item: { name: string }) => item.name === 'docs');
      expect(docs).toMatchObject({ action: 'create', agents: ['codex', 'omp'], id: 'conn-docs' });
      expect(result.local).toEqual([
        { name: 'local', agents: ['codex'], action: 'local-only', reason: 'stdio' },
        { name: 'fs', agents: ['omp'], action: 'local-only', reason: 'stdio' },
      ]);
      const previews = fake.imports.filter((call) => call.path.endsWith('/preview'));
      const applies = fake.imports.filter((call) => call.path.endsWith('/apply'));
      expect(previews.map((call) => Object.keys(call.body.config.mcpServers).length)).toEqual([20, 6]);
      expect(applies).toHaveLength(2);
      const sentDocs = previews
        .flatMap((call) => Object.entries(call.body.config.mcpServers))
        .find(([n]) => n === 'docs');
      expect(sentDocs?.[1].headers).toEqual({ Authorization: `Bearer ${docsToken}` });
      expect(folded.stdout).not.toContain(docsToken);
      expect(folded.stdout).not.toContain(fake.manageToken);
      expectNoSecret(home, fake.manageToken);

      fake.imports.length = 0;
      const unresolved = json(
        await run(
          home,
          ['fold', '--url', fake.url, '--only', 'docs', '--yes', '--manage-token-stdin', '--json'],
          fake.manageToken,
        ),
      );
      expect(unresolved.items[0]).toMatchObject({ name: 'docs', action: 'skip', reason: 'unresolved_variable' });
      expect(fake.imports).toHaveLength(0);

      const list = json(await run(home, ['list', '--url', fake.url, '--json']));
      expect(
        list.servers.find((s: { agent: string; name: string }) => s.agent === 'cursor' && s.name === 'svc3').state,
      ).toBe('folded');
    },
    TIMEOUT,
  );

  it(
    'doctor passes on a clean install and finds a planted raw token without printing it',
    async () => {
      const home = makeHome();
      write(home, '.omp/agent/mcp.json', '{}\n');
      await run(home, ['token', 'set', '--token-stdin'], fake.token);
      const install = await run(home, ['install', '--agent', 'omp', '--url', fake.url, '--yes', '--json']);
      expect(install.code, install.stdout).toBe(0);
      const clean = await run(home, ['doctor', '--url', fake.url, '--json']);
      expect(clean.code, clean.stdout).toBe(0);

      write(
        home,
        '.cursor/mcp.json',
        JSON.stringify({ mcpServers: { gw: { url: fake.url, headers: { Authorization: `Bearer ${fake.token}` } } } }),
      );
      write(home, '.bashrc', `export AGENTSEA_MCP_TOKEN=${fake.token}\n`);
      const dirty = await run(home, ['doctor', '--url', fake.url, '--json']);
      expect(dirty.code).toBe(1);
      const raw = json(dirty).checks.find((c: { check: string }) => c.check === 'raw_token');
      expect(raw.ok).toBe(false);
      expect(raw.detail.map((d: { file: string }) => d.file).sort()).toEqual(['~/.bashrc', '~/.cursor/mcp.json']);
      expect(dirty.stdout).not.toContain(fake.token);
      const text = await run(home, ['doctor', '--url', fake.url]);
      expect(text.stdout).not.toContain(fake.token);
    },
    TIMEOUT,
  );

  it(
    'remote install sends the token over ssh stdin only',
    async () => {
      const home = makeHome();
      const remoteHome = makeHome();
      const log = join(home, 'ssh-argv.log');
      write(remoteHome, '.omp/agent/mcp.json', '{}\n');
      // Stand-ins for ssh and scp that run on this machine with the "remote" HOME.
      write(
        home,
        'bin/ssh',
        `#!/bin/sh\nprintf '%s\\n' "$@" >> '${log}'\nfor last; do :; done\nHOME='${remoteHome}' PATH='${join(remoteHome, 'bin')}:/usr/bin:/bin' exec /bin/sh -c "$last"\n`,
      );
      write(
        home,
        'bin/scp',
        `#!/bin/sh\nprintf '%s\\n' "$@" >> '${log}'\nfor last; do :; done\nfor a; do case "$a" in -*|BatchMode=yes) ;; *) src="$a"; break;; esac; done\ncp "$src" '${remoteHome}'/"\${last#*:}"\n`,
      );
      chmodSync(join(home, 'bin/ssh'), 0o755);
      chmodSync(join(home, 'bin/scp'), 0o755);
      await run(home, ['token', 'set', '--token-stdin'], fake.token);
      const remote = await run(home, [
        'remote',
        'install',
        '--ssh',
        'box',
        '--agent',
        'omp',
        '--url',
        fake.url,
        '--json',
      ]);
      expect(remote.code, remote.stdout + remote.stderr).toBe(0);
      expect(json(remote).remote.verify[0].ok).toBe(true);
      expect(readFileSync(log, 'utf8')).not.toContain(fake.token);
      expect(remote.stdout).not.toContain(fake.token);
      const token = join(remoteHome, '.config', 'agentsea', 'token');
      expect(statSync(token).mode & 0o777).toBe(0o600);
      expect(readFileSync(token, 'utf8').trim()).toBe(fake.token);
      expect(JSON.parse(readFileSync(join(remoteHome, '.omp/agent/mcp.json'), 'utf8')).mcpServers.agentsea.url).toBe(
        fake.url,
      );
    },
    TIMEOUT,
  );
});
