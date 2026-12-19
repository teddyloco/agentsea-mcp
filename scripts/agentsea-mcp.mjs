#!/usr/bin/env node
// agentsea-mcp: install, verify and manage the AgentSea MCP Gateway in local coding agents.
// Single file, Node 22 standard library only. The personal access token lives in one file
// (~/.config/agentsea/token, mode 600); agent configs only reference it through a helper command,
// an environment variable filled from that file, or the stdio bridge. See docs/cli.md.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join, relative } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';

const DEFAULT_URL = 'https://mcp.agentsea.space/mcp';
const PROTOCOL_VERSION = '2025-11-25';
const ENV_VAR = 'AGENTSEA_MCP_TOKEN';
const EXIT = { ok: 0, error: 1, usage: 2, verify: 3, conflict: 4, notFound: 5 };
const TOKEN_RE = /^[A-Za-z0-9._~+/=:-]{16,4096}$/;
const TOKEN_CANDIDATES = /[A-Za-z0-9._~+/=:-]{16,4096}/g;
const BATCH = 20;
const MARK_BEGIN = '# >>> agentsea-mcp >>> (managed by agentsea-mcp; holds no secret)';
const MARK_END = '# <<< agentsea-mcp <<<';

const HOME = homedir();
const CONFIG_DIR = join(HOME, '.config', 'agentsea');
const TOKEN_FILE = join(CONFIG_DIR, 'token');
const STATE_FILE = join(CONFIG_DIR, 'state.json');
const BACKUP_DIR = join(CONFIG_DIR, 'backups');
const BIN_DIR = join(CONFIG_DIR, 'bin');
const SHIM = join(BIN_DIR, 'agentsea-mcp');
const SCRIPT_COPY = join(BIN_DIR, 'agentsea-mcp.mjs');
const SELF = fileURLToPath(import.meta.url);

const USAGE = `Usage: agentsea-mcp <command> [options]

Commands
  token set|rotate|fingerprint|remove   PAT via --token-stdin, --token-file or a hidden prompt
  install [--agent a,b|detected|all] [--scope user] [--replace] [--no-verify] [--token-stdin]
  sync                                  restore the canonical entry on every detected agent
  verify [--agent a,b|--url U] [--transport http|stdio|both] [--repeat N] [--timeout 10s]
  list | status                         configured servers per agent and their state
  fold [--agent a,b] [--only x,y] [--resolve-env] --manage-token-stdin
  doctor                                read-only health and secret-hygiene checks
  rollback [--last|--run ID] | backups list
  remote install|verify|doctor --ssh HOST [--as USER] [--docker-exec CONTAINER]
  auth-helper --format claude|bearer|raw | bridge [--url U]   (used by agent configs)

Global: --json --dry-run --yes --url URL (default ${DEFAULT_URL}) --name NAME (default agentsea)
Agents: claude, codex, omp, cursor, agy. Exit codes: 0 ok, 1 error, 2 usage, 3 verify failed,
4 conflict, 5 not found. Tokens are never accepted as arguments.`;

class CliError extends Error {
  constructor(code, message, detail) {
    super(message);
    this.code = code;
    this.detail = detail;
  }
}

/** A verification failure with its class (auth_401, env_missing, tls, timeout, zero_tools, ...). */
class VerifyError extends Error {
  constructor(kind, message) {
    super(message);
    this.kind = kind;
  }
}

// ---------------------------------------------------------------------------------------------
// Output and redaction

const secrets = new Set();
const ui = { json: false };

function redactText(text) {
  let out = String(text);
  for (const secret of secrets) if (secret) out = out.replaceAll(secret, '[REDACTED]');
  return out.replace(/(bearer\s+)[A-Za-z0-9._~+/=:-]{8,}/gi, '$1[REDACTED]');
}

function say(line = '') {
  if (!ui.json) process.stdout.write(`${redactText(line)}\n`);
}

function warn(line) {
  process.stderr.write(`${redactText(line)}\n`);
}

const tilde = (file) => (file.startsWith(`${HOME}/`) ? `~/${relative(HOME, file)}` : file);
const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const fingerprint = (token) => `sha256:${sha256(token).slice(0, 16)}`;
const shSafe = (value) => /^[\w@%+=:,./-]+$/.test(value);
const shQuote = (value) => (shSafe(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);

/** Server names are printed only when they look like names, never like credentials. */
function safeName(name) {
  return /^[a-zA-Z][\w.-]{0,63}$/.test(name) && !/^(sk[-_]|gh[pousr]_|akema_|bearer|eyJ)/i.test(name)
    ? name
    : '[redacted]';
}

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return undefined;
  }
}

function normUrl(url) {
  try {
    const parsed = new URL(url);
    parsed.hash = '';
    if (parsed.pathname.length > 1 && parsed.pathname.endsWith('/')) parsed.pathname = parsed.pathname.slice(0, -1);
    return parsed.href;
  } catch {
    return url;
  }
}

/** The URL with credentials stripped, safe to print and to store. */
function displayUrl(url) {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return '[invalid url]';
  }
}

// ---------------------------------------------------------------------------------------------
// Files: atomic writes, permissions, state

function mkdirPrivate(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
}

function readText(file) {
  try {
    return readFileSync(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
}

/** Follow a symlinked config (dotfile managers) so the rename replaces the target, not the link. */
function writeTarget(file) {
  try {
    return realpathSync(file);
  } catch {
    return file;
  }
}

function atomicWrite(file, data, mode) {
  const target = writeTarget(file);
  mkdirSync(dirname(target), { recursive: true });
  let fileMode = mode;
  if (fileMode === undefined) {
    try {
      fileMode = statSync(target).mode & 0o777;
    } catch {
      fileMode = 0o600;
    }
  }
  const tmp = `${target}.agentsea-${process.pid}-${randomBytes(4).toString('hex')}.tmp`;
  const fd = openSync(tmp, 'wx', fileMode);
  try {
    try {
      writeSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    chmodSync(tmp, fileMode);
    renameSync(tmp, target);
  } catch (error) {
    try {
      unlinkSync(tmp);
    } catch {}
    throw error;
  }
}

function loadState() {
  try {
    const state = JSON.parse(readFileSync(STATE_FILE, 'utf8'));
    return { fingerprints: state.fingerprints ?? [], folded: state.folded ?? [] };
  } catch {
    return { fingerprints: [], folded: [] };
  }
}

function saveState(state) {
  mkdirPrivate(CONFIG_DIR);
  atomicWrite(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`, 0o600);
}

function which(bin) {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, bin);
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch {}
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------
// Token

function validateToken(token) {
  if (!TOKEN_RE.test(token)) {
    throw new CliError(EXIT.usage, 'The token must be 16-4096 characters of A-Z a-z 0-9 . _ ~ + / = : -');
  }
  return token;
}

function readToken({ required = true } = {}) {
  const text = readText(TOKEN_FILE)?.trim();
  if (!text) {
    if (required) throw new CliError(EXIT.notFound, 'No token stored; run: agentsea-mcp token set');
    return undefined;
  }
  secrets.add(text);
  return text;
}

function writeToken(token) {
  mkdirPrivate(CONFIG_DIR);
  atomicWrite(TOKEN_FILE, `${token}\n`, 0o600);
  const state = loadState();
  const fp = fingerprint(token);
  if (!state.fingerprints.includes(fp)) state.fingerprints.push(fp);
  saveState(state);
}

let stdinText;
async function readStdinAll() {
  if (stdinText === undefined) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    stdinText = Buffer.concat(chunks).toString('utf8');
  }
  return stdinText;
}

async function promptHidden(label) {
  const { stdin, stderr } = process;
  if (!stdin.isTTY) throw new CliError(EXIT.usage, 'No terminal for a prompt; pass the secret with --token-stdin');
  stderr.write(label);
  stdin.setRawMode(true);
  stdin.setEncoding('utf8');
  stdin.resume();
  return new Promise((resolve, reject) => {
    let value = '';
    const finish = (error) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      stderr.write('\n');
      if (error) reject(error);
      else resolve(value);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return finish();
        if (ch === '\u0003') return finish(new CliError(EXIT.error, 'Cancelled'));
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.on('data', onData);
  });
}

async function obtainToken(values) {
  let token;
  if (values['token-stdin']) token = (await readStdinAll()).trim();
  else if (values['token-file']) {
    const text = readText(values['token-file']);
    if (text === undefined) throw new CliError(EXIT.notFound, 'The --token-file does not exist');
    token = text.trim();
  } else token = (await promptHidden('AgentSea personal access token: ')).trim();
  validateToken(token);
  secrets.add(token);
  return token;
}

async function confirm(values, question) {
  if (values.yes) return;
  if (!process.stdin.isTTY) throw new CliError(EXIT.usage, `${question} Pass --yes to confirm non-interactively.`);
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const answer = await new Promise((resolve) => rl.question(`${question} [y/N] `, resolve));
  rl.close();
  if (!/^y(es)?$/i.test(answer.trim())) throw new CliError(EXIT.error, 'Cancelled');
}

// ---------------------------------------------------------------------------------------------
// JSONC: parse, and edit one member in place so every other byte stays as it was

function jsoncError() {
  return new CliError(EXIT.error, 'The JSON configuration could not be parsed; fix it or move it aside');
}

function skipWs(text, start) {
  let i = start;
  for (;;) {
    while (i < text.length && /\s/.test(text[i])) i++;
    if (text.startsWith('//', i)) {
      const nl = text.indexOf('\n', i);
      i = nl === -1 ? text.length : nl + 1;
    } else if (text.startsWith('/*', i)) {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) throw jsoncError();
      i = end + 2;
    } else return i;
  }
}

function scanString(text, start) {
  if (text[start] !== '"') throw jsoncError();
  let i = start + 1;
  while (i < text.length) {
    if (text[i] === '\\') i += 2;
    else if (text[i] === '"') return i + 1;
    else i++;
  }
  throw jsoncError();
}

function scanValue(text, start) {
  const c = text[start];
  if (c === '"') return scanString(text, start);
  if (c === '{' || c === '[') {
    const close = c === '{' ? '}' : ']';
    let i = skipWs(text, start + 1);
    while (text[i] !== close) {
      if (i >= text.length) throw jsoncError();
      if (c === '{') {
        i = skipWs(text, scanString(text, i));
        if (text[i] !== ':') throw jsoncError();
        i = skipWs(text, i + 1);
      }
      i = skipWs(text, scanValue(text, i));
      if (text[i] === ',') i = skipWs(text, i + 1);
      else if (text[i] !== close) throw jsoncError();
    }
    return i + 1;
  }
  const match = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(start, start + 64));
  if (!match) throw jsoncError();
  return start + match[0].length;
}

function objectMembers(text, open) {
  if (text[open] !== '{') throw jsoncError();
  const list = [];
  let i = skipWs(text, open + 1);
  while (text[i] !== '}') {
    const keyStart = i;
    const keyEnd = scanString(text, i);
    const key = JSON.parse(text.slice(keyStart, keyEnd));
    i = skipWs(text, keyEnd);
    if (text[i] !== ':') throw jsoncError();
    const valueStart = skipWs(text, i + 1);
    const valueEnd = scanValue(text, valueStart);
    list.push({ key, keyStart, valueStart, valueEnd });
    i = skipWs(text, valueEnd);
    if (text[i] === ',') i = skipWs(text, i + 1);
    else if (text[i] !== '}') throw jsoncError();
  }
  return { list, close: i };
}

/** Comments and trailing commas removed outside strings; a leading BOM is dropped. */
function stripJsonc(text) {
  let out = '';
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const end = scanString(text, i);
      out += text.slice(i, end);
      i = end;
    } else if (text.startsWith('//', i) || text.startsWith('/*', i)) {
      const end = skipWs(text, i);
      out += ' ';
      i = end;
    } else if (c === ',' && /[}\]]/.test(text[skipWs(text, i + 1)] ?? '')) {
      out += ' ';
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

function parseJsonc(text) {
  if (text === undefined || text.trim() === '') return {};
  try {
    return JSON.parse(stripJsonc(text));
  } catch {
    throw jsoncError();
  }
}

function lineIndent(text, pos) {
  const lineStart = text.lastIndexOf('\n', pos - 1) + 1;
  return /^[ \t]*/.exec(text.slice(lineStart, pos))[0];
}

function indentUnit(text) {
  const match = /\n([ \t]+)\S/.exec(text);
  return match ? match[1] : '  ';
}

function formatJson(value, indent, unit) {
  return JSON.stringify(value, null, unit).replaceAll('\n', `\n${indent}`);
}

/** Set `key` in the object opening at `open` to `value`, touching only that member's bytes. */
function setMember(text, open, key, value) {
  const unit = indentUnit(text);
  const { list, close } = objectMembers(text, open);
  const found = list.findLast((member) => member.key === key);
  const indent = list.length > 0 ? lineIndent(text, list[0].keyStart) : lineIndent(text, open) + unit;
  const member = `${JSON.stringify(key)}: ${formatJson(value, indent, unit)}`;
  if (found) {
    return text.slice(0, found.valueStart) + formatJson(value, indent, unit) + text.slice(found.valueEnd);
  }
  if (list.length === 0) {
    const before = text.slice(0, close).replace(/\s*$/, '');
    return `${before}\n${indent}${member}\n${lineIndent(text, close)}${text.slice(close)}`;
  }
  const last = list[list.length - 1];
  const after = skipWs(text, last.valueEnd);
  if (text[after] === ',') {
    return `${text.slice(0, after + 1)}\n${indent}${member},${text.slice(after + 1)}`;
  }
  // Keep a trailing line comment on the line it annotates.
  const lineEnd = text.indexOf('\n', last.valueEnd);
  const rest = lineEnd === -1 ? '' : text.slice(last.valueEnd, lineEnd);
  if (lineEnd !== -1 && lineEnd < close && /^\s*(\/\/.*)?$/.test(rest)) {
    return `${text.slice(0, last.valueEnd)},${rest}\n${indent}${member}${text.slice(lineEnd)}`;
  }
  return `${text.slice(0, last.valueEnd)},\n${indent}${member}${text.slice(last.valueEnd)}`;
}

/** Upsert `servers[name] = value` under the top-level `mcpServers` key of a JSONC document. */
function jsonUpsertServer(text, name, value) {
  if (text === undefined || text.trim() === '') {
    return `${JSON.stringify({ mcpServers: { [name]: value } }, null, 2)}\n`;
  }
  const open = skipWs(text, 0);
  const root = objectMembers(text, open);
  const servers = root.list.findLast((member) => member.key === 'mcpServers');
  let next;
  if (!servers) next = setMember(text, open, 'mcpServers', { [name]: value });
  else if (text[servers.valueStart] !== '{') {
    throw new CliError(EXIT.conflict, '"mcpServers" is not an object; fix the file first');
  } else next = setMember(text, servers.valueStart, name, value);
  // Integrity: the edit changed exactly one entry.
  const before = parseJsonc(text);
  const after = parseJsonc(next);
  const expected = { ...before, mcpServers: { ...(before.mcpServers ?? {}), [name]: value } };
  if (!isDeepStrictEqual(after, expected))
    throw new CliError(EXIT.error, 'Refusing an edit that changed more than one entry');
  return next;
}

// ---------------------------------------------------------------------------------------------
// TOML (Codex): find tables line by line and replace only the block of one server

function tomlCode(line) {
  // The line without strings and comments, to count brackets.
  return line.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""').replace(/#.*/, '');
}

function tomlPath(raw) {
  const parts = [];
  for (const match of raw.matchAll(/\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(?:\.|$)/g)) {
    if (match[0] === '') break;
    parts.push(match[1] !== undefined ? JSON.parse(`"${match[1]}"`) : (match[2] ?? match[3]));
  }
  return parts;
}

function tomlTables(lines) {
  const tables = [];
  let depth = 0;
  let multi = null;
  lines.forEach((line, index) => {
    if (multi) {
      if (line.includes(multi)) multi = null;
      return;
    }
    if (depth === 0) {
      const header = /^\s*\[\[?\s*([^[\]]+?)\s*\]\]?\s*(?:#.*)?\r?$/.exec(line);
      if (header) {
        if (tables.length) tables[tables.length - 1].end = index;
        tables.push({ path: tomlPath(header[1]), start: index, end: lines.length });
        return;
      }
    }
    for (const delim of ['"""', "'''"]) {
      if ((line.split(delim).length - 1) % 2 === 1) multi = delim;
    }
    const code = tomlCode(line);
    depth = Math.max(0, depth + (code.split('[').length - code.split(']').length));
  });
  return tables;
}

function tomlString(raw) {
  const value = raw.trim();
  if (value.startsWith('"')) {
    const match = /^"((?:[^"\\]|\\.)*)"/.exec(value);
    return match ? JSON.parse(`"${match[1]}"`) : undefined;
  }
  if (value.startsWith("'")) return /^'([^']*)'/.exec(value)?.[1];
  return undefined;
}

function tomlInlineTable(raw) {
  const out = {};
  const body = /^\s*\{(.*)\}/.exec(raw)?.[1] ?? '';
  for (const match of body.matchAll(
    /\s*("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')/g,
  )) {
    const key = tomlString(match[1]) ?? match[1];
    out[key] = tomlString(match[2]);
  }
  return out;
}

function tomlKeyValues(lines, table) {
  const out = {};
  for (let i = table.start + 1; i < table.end; i++) {
    const match = TOML_KEY.exec(lines[i].replace(/\r$/, ''));
    if (match) out[tomlString(match[1]) ?? match[1]] = match[2];
  }
  return out;
}

const TOML_KEY = /^\s*("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)\s*=\s*(.*)$/;

/** Line extents `{key, start, end}` of every top-level key of a table, including multi-line values. */
function tomlKeyExtents(lines, table) {
  const extents = [];
  let i = table.start + 1;
  while (i < table.end) {
    const match = TOML_KEY.exec(lines[i].replace(/\r$/, ''));
    if (!match) {
      i++;
      continue;
    }
    let depth = 0;
    let multi = null;
    let j = i;
    for (; j < table.end; j++) {
      const line = lines[j];
      if (multi) {
        if (line.includes(multi)) multi = null;
      } else {
        for (const delim of ['"""', "'''"]) {
          if ((line.split(delim).length - 1) % 2 === 1) multi = delim;
        }
        const code = tomlCode(line);
        depth = Math.max(0, depth + (code.split('[').length - code.split(']').length));
      }
      if (!multi && depth === 0) break;
    }
    extents.push({ key: tomlString(match[1]) ?? match[1], start: i, end: Math.min(j + 1, table.end) });
    i = Math.min(j + 1, table.end);
  }
  return extents;
}

/** Codex servers as `{name: {url, command, headers}}`, headers with `${VAR}` for env references. */
function codexServers(text) {
  const lines = (text ?? '').split('\n');
  const servers = {};
  for (const table of tomlTables(lines)) {
    if (table.path[0] !== 'mcp_servers' || table.path.length < 2) continue;
    const name = table.path[1];
    servers[name] ??= { headers: {}, raw: {} };
    const server = servers[name];
    const kv = tomlKeyValues(lines, table);
    if (table.path.length === 2) {
      Object.assign(server.raw, kv);
      server.url = kv.url !== undefined ? tomlString(kv.url) : undefined;
      server.command = kv.command !== undefined ? tomlString(kv.command) : undefined;
      if (kv.bearer_token_env_var !== undefined) {
        server.bearerEnv = tomlString(kv.bearer_token_env_var);
        server.headers.Authorization = `Bearer \${${server.bearerEnv}}`;
      }
      if (kv.http_headers) Object.assign(server.headers, tomlInlineTable(kv.http_headers));
      if (kv.env_http_headers) {
        for (const [header, variable] of Object.entries(tomlInlineTable(kv.env_http_headers))) {
          server.headers[header] = `\${${variable}}`;
        }
      }
    } else if (table.path[2] === 'http_headers') {
      for (const [key, value] of Object.entries(kv)) server.headers[key] = tomlString(value);
    } else if (table.path[2] === 'env_http_headers') {
      for (const [key, value] of Object.entries(kv)) server.headers[key] = `\${${tomlString(value)}}`;
    }
  }
  return servers;
}

function tomlUpsertServer(text, name, block) {
  const source = text ?? '';
  const lines = source.split('\n');
  const cr = source.includes('\r\n') ? '\r' : '';
  const tables = tomlTables(lines);
  const key = new RegExp(`^\\s*(?:${name}|"${name}")\\s*[.=]`);
  const rootEnd = tables.length ? tables[0].start : lines.length;
  const layoutConflict =
    lines
      .slice(0, rootEnd)
      .some((line) => new RegExp(`^\\s*mcp_servers\\s*\\.\\s*(?:${name}|"${name}")\\s*[.=]`).test(line)) ||
    tables.some(
      (table) =>
        table.path.length === 1 &&
        table.path[0] === 'mcp_servers' &&
        lines.slice(table.start + 1, table.end).some((line) => key.test(line)),
    );
  if (layoutConflict) {
    throw new CliError(
      EXIT.conflict,
      `The Codex config defines "${name}" as an inline or dotted key; move it to a [mcp_servers.${name}] table first`,
    );
  }
  const blockLines = block.map((line) => line + cr);
  const ours = tables.filter((table) => table.path[0] === 'mcp_servers' && table.path[1] === name);
  if (ours.length === 0) {
    let out = source;
    if (out.length && !out.endsWith('\n')) out += '\n';
    if (out.trim().length && !out.endsWith(`\n${cr}\n`) && !out.endsWith('\n\n')) out += `${cr}\n`;
    return `${out}${blockLines.join('\n')}\n`;
  }
  // Only the keys that decide where the gateway is and how it authenticates are rewritten; the header,
  // other keys (startup_timeout_sec, ...) and other sub-tables ([mcp_servers.NAME.env]) stay.
  // A table ends at its last key line: comments and blank lines before the next table stay put.
  const remove = new Set();
  let insertAt;
  let inserted = blockLines;
  for (const table of ours) {
    let end = table.end;
    while (end > table.start + 1 && /^\s*(#.*)?\r?$/.test(lines[end - 1])) end--;
    if (table.path.length === 2) {
      inserted = blockLines.slice(1);
      const managed = tomlKeyExtents(lines, { start: table.start, end }).filter((e) => CODEX_MANAGED_KEYS.has(e.key));
      for (const extent of managed) for (let n = extent.start; n < extent.end; n++) remove.add(n);
      insertAt = managed.length ? managed[0].start : end;
    } else if (CODEX_DROPPED_TABLES.has(table.path[2])) {
      // Its blank separator lines go with it, so no gap is left before the next table.
      let upTo = end;
      if (table.end < lines.length) while (upTo < table.end && /^\s*$/.test(lines[upTo])) upTo++;
      for (let n = table.start; n < upTo; n++) remove.add(n);
    }
  }
  const main = ours.find((table) => table.path.length === 2);
  if (!main) insertAt = ours[0].start;
  const out = [];
  lines.forEach((line, index) => {
    if (index === insertAt) out.push(...inserted);
    if (!remove.has(index)) out.push(line);
  });
  if (insertAt >= lines.length) out.push(...inserted);
  return out.join('\n');
}

const CODEX_MANAGED_KEYS = new Set([
  'url',
  'bearer_token_env_var',
  'bearer_token',
  'command',
  'args',
  'http_headers',
  'env_http_headers',
  // stdio-only keys: Codex rejects the whole file when a streamable_http server carries them.
  'env',
  'env_vars',
  'cwd',
  // a disabled leftover would leave the gateway entry silently off.
  'enabled',
]);
const CODEX_DROPPED_TABLES = new Set(['http_headers', 'env_http_headers', 'env']);

function codexBlock(name, url) {
  const table = /^[A-Za-z0-9_-]+$/.test(name) ? name : JSON.stringify(name);
  return [`[mcp_servers.${table}]`, `url = ${JSON.stringify(url)}`, `bearer_token_env_var = "${ENV_VAR}"`];
}

function upsertMarked(text, block) {
  const source = text ?? '';
  const start = source.indexOf(MARK_BEGIN);
  const end = start === -1 ? -1 : source.indexOf(MARK_END, start);
  if (start !== -1 && end !== -1) return source.slice(0, start) + block + source.slice(end + MARK_END.length);
  let out = source;
  if (out.length && !out.endsWith('\n')) out += '\n';
  if (out.trim().length) out += '\n';
  return `${out}${block}\n`;
}

function envBlock() {
  const file = shQuote(TOKEN_FILE);
  return `${MARK_BEGIN}\nif [ -r ${file} ]; then export ${ENV_VAR}="$(cat ${file})"; fi\n${MARK_END}`;
}

/** Shell startup files that carry the env block: ~/.zshenv, plus ~/.profile and ~/.bash_profile. */
function envFiles() {
  const files = [join(HOME, '.zshenv')];
  const profile = join(HOME, '.profile');
  if (existsSync(profile) || !which('zsh')) files.push(profile);
  const bashProfile = join(HOME, '.bash_profile');
  if (existsSync(bashProfile)) files.push(bashProfile);
  return files;
}

function loginShell() {
  const shell = process.env.SHELL;
  if (shell && /^(zsh|bash|sh|dash|ksh)$/.test(basename(shell)) && existsSync(shell)) return shell;
  return which('zsh') ?? '/bin/sh';
}

/** The value of a variable as a new login shell sees it (how a freshly started agent gets it). */
function loginEnv(variable) {
  const env = { ...process.env };
  delete env[variable];
  const shell = loginShell();
  const result = spawnSync(shell, ['-lc', `printf '%s' "$${variable}"`], {
    env,
    encoding: 'utf8',
    timeout: 10_000,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  return { shell, value: result.status === 0 ? result.stdout.trim() : '' };
}

// ---------------------------------------------------------------------------------------------
// Shim: a stable command for configs. auth-helper is answered by sh alone (no Node start-up).

function shimText(nodePath) {
  const token = shQuote(TOKEN_FILE);
  return `#!/bin/sh
# Generated by agentsea-mcp; holds no secret. Refresh with: agentsea-mcp sync
if [ "$1" = auth-helper ] && [ "$2" = --format ]; then
  t=
  { IFS= read -r t || [ -n "$t" ]; } 2>/dev/null < ${token} || { echo 'agentsea-mcp: no token; run: agentsea-mcp token set' >&2; exit 5; }
  case "$3" in
    claude) printf '{"Authorization":"Bearer %s"}\\n' "$t"; exit 0 ;;
    bearer) printf 'Bearer %s\\n' "$t"; exit 0 ;;
    raw) printf '%s\\n' "$t"; exit 0 ;;
  esac
fi
exec ${shQuote(nodePath)} ${shQuote(SCRIPT_COPY)} "$@"
`;
}

function ensureShim(dryRun) {
  const script = readFileSync(SELF);
  const shim = shimText(process.execPath);
  const changed =
    readText(SHIM) !== shim || !existsSync(SCRIPT_COPY) || sha256(readFileSync(SCRIPT_COPY)) !== sha256(script);
  if (!changed || dryRun) return changed;
  mkdirPrivate(CONFIG_DIR);
  mkdirPrivate(BIN_DIR);
  if (SELF !== SCRIPT_COPY) atomicWrite(SCRIPT_COPY, script, 0o700);
  atomicWrite(SHIM, shim, 0o700);
  return true;
}

const shimCommand = (format) => `${shQuote(SHIM)} auth-helper --format ${format}`;

// ---------------------------------------------------------------------------------------------
// Agents: a data-driven adapter table

const bridgeEntry = (url) => ({ command: process.execPath, args: [SCRIPT_COPY, 'bridge', '--url', url] });

const AGENTS = {
  claude: {
    detect: ['.claude.json', '.claude'],
    bin: 'claude',
    path: '.claude.json',
    format: 'json',
    keyPath: ['mcpServers'],
    authMode: 'headersHelper',
    entry: (url) => ({ type: 'http', url, headersHelper: shimCommand('claude') }),
  },
  codex: {
    detect: ['.codex'],
    bin: 'codex',
    path: '.codex/config.toml',
    format: 'toml',
    keyPath: ['mcp_servers'],
    authMode: 'env',
  },
  omp: {
    detect: ['.omp'],
    bin: 'omp',
    path: '.omp/agent/mcp.json',
    format: 'json',
    keyPath: ['mcpServers'],
    authMode: 'command',
    entry: (url) => ({ type: 'http', url, headers: { Authorization: `!${shimCommand('bearer')}` } }),
  },
  cursor: {
    detect: ['.cursor'],
    bin: 'cursor',
    path: '.cursor/mcp.json',
    format: 'json',
    keyPath: ['mcpServers'],
    authMode: 'bridge',
    urlKey: 'url',
    entry: bridgeEntry,
  },
  agy: {
    detect: ['.gemini/antigravity-cli'],
    bin: 'agy',
    path: '.gemini/antigravity-cli/mcp_config.json',
    format: 'json',
    keyPath: ['mcpServers'],
    authMode: 'bridge',
    urlKey: 'serverUrl',
    entry: bridgeEntry,
  },
};

// Claude Code reads $CLAUDE_CONFIG_DIR/.claude.json (not ~/.claude.json) when that variable is set.
const configPath = (agent) =>
  agent === 'claude' && process.env.CLAUDE_CONFIG_DIR
    ? join(process.env.CLAUDE_CONFIG_DIR, AGENTS.claude.path)
    : join(HOME, AGENTS[agent].path);

function detected(agent) {
  const spec = AGENTS[agent];
  return (
    spec.detect.some((file) => existsSync(join(HOME, file))) ||
    (agent === 'claude' && existsSync(configPath('claude'))) ||
    which(spec.bin) !== undefined
  );
}

function selectAgents(value, fallback = 'detected') {
  const raw = value ?? fallback;
  if (raw === 'all') return Object.keys(AGENTS);
  if (raw === 'detected') return Object.keys(AGENTS).filter(detected);
  const list = raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  const unknown = list.filter((agent) => !Object.hasOwn(AGENTS, agent));
  if (unknown.length || list.length === 0) {
    throw new CliError(
      EXIT.usage,
      `Unknown agent: ${unknown.join(', ') || raw}; use ${Object.keys(AGENTS).join(', ')}, detected or all`,
    );
  }
  return list;
}

/** The URL an entry points at, including a bridge entry's `--url` argument. */
function entryUrl(entry) {
  if (!entry || typeof entry !== 'object') return undefined;
  const direct = entry.url ?? entry.serverUrl ?? entry.httpUrl;
  if (typeof direct === 'string') return direct;
  const args = Array.isArray(entry.args) ? entry.args : [];
  const at = args.indexOf('--url');
  return at !== -1 && args[1] === 'bridge' ? args[at + 1] : undefined;
}

/** Every server configured for an agent: `[{scope, name, entry, kind, url, headers}]`. */
function agentServers(agent) {
  const text = readText(configPath(agent));
  if (text === undefined) return [];
  if (AGENTS[agent].format === 'toml') {
    return Object.entries(codexServers(text)).map(([name, server]) => ({
      scope: 'user',
      name,
      entry: server,
      kind: server.url ? 'http' : 'stdio',
      url: server.url,
      headers: server.headers,
    }));
  }
  const data = parseJsonc(text);
  const scopes = [['user', data.mcpServers ?? data.servers ?? {}]];
  for (const [project, value] of Object.entries(data.projects ?? {})) {
    if (value?.mcpServers) scopes.push([`project:${project}`, value.mcpServers]);
  }
  const out = [];
  for (const [scope, servers] of scopes) {
    for (const [name, entry] of Object.entries(servers)) {
      const isBridge = Array.isArray(entry?.args) && entry.args[1] === 'bridge' && entry.args.includes('--url');
      const kind = entry?.command !== undefined || entry?.type === 'stdio' ? 'stdio' : 'http';
      out.push({
        scope,
        name,
        entry,
        kind,
        url: kind === 'http' || isBridge ? entryUrl(entry) : undefined,
        headers: entry?.headers ?? {},
        bridge: isBridge,
      });
    }
  }
  return out;
}

function isCanonical(agent, server, url) {
  if (AGENTS[agent].format === 'toml') {
    return (
      normUrl(server.url ?? '') === normUrl(url) &&
      server.entry.bearerEnv === ENV_VAR &&
      Object.keys(server.headers).length === 1
    );
  }
  return isDeepStrictEqual(server.entry, AGENTS[agent].entry(url));
}

// ---------------------------------------------------------------------------------------------
// Backups: one run directory per write, with a manifest and SHA-256 of every file

function newRun(command) {
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace('.', '');
  const id = `${stamp}-${randomBytes(2).toString('hex')}`;
  const dir = join(BACKUP_DIR, id);
  mkdirPrivate(CONFIG_DIR);
  mkdirPrivate(BACKUP_DIR);
  mkdirPrivate(dir);
  mkdirPrivate(join(dir, 'files'));
  const run = { id, dir, manifest: { id, createdAt: new Date().toISOString(), command, files: [] } };
  saveManifest(run);
  return run;
}

function saveManifest(run) {
  atomicWrite(join(run.dir, 'manifest.json'), `${JSON.stringify(run.manifest, null, 2)}\n`, 0o600);
}

function backupFile(run, file, agent) {
  let record = run.manifest.files.find((item) => item.path === file);
  if (record) return record;
  const target = writeTarget(file);
  const existed = existsSync(target);
  record = { path: file, agent, existed };
  if (existed) {
    const bytes = readFileSync(target);
    record.backup = `files/${run.manifest.files.length}.bak`;
    record.before = sha256(bytes);
    record.mode = statSync(target).mode & 0o777;
    atomicWrite(join(run.dir, record.backup), bytes, 0o600);
  }
  run.manifest.files.push(record);
  saveManifest(run);
  return record;
}

function recordAfter(run, file) {
  const record = run.manifest.files.find((item) => item.path === file);
  record.after = sha256(readFileSync(writeTarget(file)));
  saveManifest(run);
}

function loadRun(id) {
  const dir = join(BACKUP_DIR, id);
  const text = readText(join(dir, 'manifest.json'));
  if (text === undefined) throw new CliError(EXIT.notFound, `No backup run ${safeName(id)}`);
  return { id, dir, manifest: JSON.parse(text) };
}

function listRuns() {
  if (!existsSync(BACKUP_DIR)) return [];
  return readdirSync(BACKUP_DIR)
    .filter((id) => existsSync(join(BACKUP_DIR, id, 'manifest.json')))
    .sort()
    .map((id) => loadRun(id));
}

/** Restore files of a run (optionally only some agents). A file changed since the write is a conflict. */
function restoreRun(run, agents) {
  const restored = [];
  const conflicts = [];
  for (const record of [...run.manifest.files].reverse()) {
    if (agents && !agents.includes(record.agent)) continue;
    if (record.restored) continue;
    const target = writeTarget(record.path);
    const current = existsSync(target) ? sha256(readFileSync(target)) : undefined;
    if (record.after !== undefined && current !== record.after && current !== record.before) {
      conflicts.push(tilde(record.path));
      continue;
    }
    if (record.existed) {
      const bytes = readFileSync(join(run.dir, record.backup));
      if (sha256(bytes) !== record.before) throw new CliError(EXIT.error, `Backup of ${tilde(record.path)} is corrupt`);
      if (current !== record.before) atomicWrite(record.path, bytes, record.mode);
    } else if (current !== undefined) unlinkSync(target);
    record.restored = new Date().toISOString();
    restored.push(tilde(record.path));
  }
  saveManifest(run);
  return { restored, conflicts };
}

/** The strings the CLI itself writes, which are safe to show in a diff. */
function canonicalStrings(ctx) {
  const keep = new Set([ctx.url, ctx.name, ENV_VAR, 'Authorization']);
  const walk = (value) => {
    if (typeof value === 'string') keep.add(value);
    else if (value && typeof value === 'object') Object.values(value).forEach(walk);
  };
  for (const spec of Object.values(AGENTS)) if (spec.entry) walk(spec.entry(ctx.url));
  return keep;
}

/**
 * Mask a whole file line by line: keep keys and the strings in `keep`, mask every other string value,
 * every comment and every line inside a multi-line string or block comment. State runs across lines,
 * so a diff slice never shows the middle of a multi-line string unmasked.
 */
function maskText(text, keep) {
  let multi = null;
  return text.split('\n').map((line) => {
    let out = '';
    let i = 0;
    if (multi) {
      const close = line.indexOf(multi);
      if (close === -1) return '[masked]';
      i = close + multi.length;
      multi = null;
      out = '[masked]';
    }
    while (i < line.length) {
      const c = line[i];
      const triple = line.startsWith('"""', i) ? '"""' : line.startsWith("'''", i) ? "'''" : null;
      if (triple) {
        const close = line.indexOf(triple, i + 3);
        out += `${triple}[masked]`;
        if (close === -1) {
          multi = triple;
          break;
        }
        out += triple;
        i = close + 3;
      } else if (c === '"' || c === "'") {
        let end = i + 1;
        while (end < line.length && line[end] !== c) end += c === '"' && line[end] === '\\' ? 2 : 1;
        if (end >= line.length) {
          out += `${c}[masked]`;
          break;
        }
        const raw = line.slice(i, end + 1);
        const isKey = /^\s*[:=]/.test(line.slice(end + 1));
        out += keep.has(raw.slice(1, -1)) || isKey ? raw : `${c}[masked]${c}`;
        i = end + 1;
      } else if (c === '#' || line.startsWith('//', i)) {
        out += `${c === '#' ? '#' : '//'} [masked]`;
        break;
      } else if (line.startsWith('/*', i)) {
        const close = line.indexOf('*/', i + 2);
        out += '/* [masked]';
        if (close === -1) {
          multi = '*/';
          break;
        }
        out += ' */';
        i = close + 2;
      } else {
        out += c;
        i++;
      }
    }
    return out;
  });
}

function lineDiff(file, before, after, keep) {
  const a = (before ?? '').split('\n');
  const b = after.split('\n');
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  const maskedA = maskText(before ?? '', keep);
  const maskedB = maskText(after, keep);
  const removed = maskedA.slice(p, a.length - s).map((line) => `-${line}`);
  const added = maskedB.slice(p, b.length - s).map((line) => `+${line}`);
  const header = [`--- ${tilde(file)}${before === undefined ? ' (new file)' : ''}`, `+++ ${tilde(file)}`];
  return redactText(
    [...header, `@@ -${p + 1},${removed.length} +${p + 1},${added.length} @@`, ...removed, ...added].join('\n'),
  );
}

// ---------------------------------------------------------------------------------------------
// Install planning

function planAgent(agent, ctx) {
  const spec = AGENTS[agent];
  const file = configPath(agent);
  const before = readText(file);
  const plan = { agent, files: [], warnings: [], action: 'unchanged' };
  const existing = agentServers(agent).find((server) => server.scope === 'user' && server.name === ctx.name);
  if (existing) {
    const existingUrl = existing.url ?? entryUrl(existing.entry);
    if (existingUrl === undefined || normUrl(existingUrl) !== normUrl(ctx.url)) {
      if (!ctx.replace) {
        plan.action = 'conflict';
        plan.message = `"${safeName(ctx.name)}" already points at ${hostOf(existingUrl) ?? 'another server'}; pass --replace to overwrite`;
        return plan;
      }
    }
  }
  let after;
  if (spec.format === 'toml') after = tomlUpsertServer(before, ctx.name, codexBlock(ctx.name, ctx.url));
  else after = jsonUpsertServer(before, ctx.name, spec.entry(ctx.url));
  if (after !== (before ?? '')) plan.files.push({ path: file, before, after });
  if (spec.authMode === 'env') {
    for (const rc of envFiles()) {
      const rcBefore = readText(rc);
      const rcAfter = upsertMarked(rcBefore, envBlock());
      if (rcAfter !== (rcBefore ?? '')) plan.files.push({ path: rc, before: rcBefore, after: rcAfter });
    }
  }
  if (spec.authMode === 'bridge') {
    plan.warnings.push({
      agent,
      field: `${spec.urlKey}, headers`,
      message: `${agent}: remote URL with header indirection is unverified; using the stdio bridge (URL passed as a bridge argument, token read from the token file)`,
    });
  }
  if (plan.files.length) plan.action = existing ? 'update' : 'add';
  plan.useClaudeCli = agent === 'claude' && which('claude') !== undefined;
  return plan;
}

function applyPlan(plan, run, ctx) {
  for (const change of plan.files) {
    const current = readText(change.path);
    if (current !== change.before) {
      throw new CliError(EXIT.conflict, `${tilde(change.path)} changed while planning; run the command again`);
    }
    backupFile(run, change.path, plan.agent);
  }
  if (plan.useClaudeCli) {
    const claude = which('claude');
    const run1 = (args) =>
      spawnSync(claude, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30_000 });
    const firstLine = (r) =>
      redactText(
        String(r.stderr ?? '')
          .split('\n')
          .find((l) => l.trim()) ?? '',
      ).trim();
    if (plan.action === 'update') run1(['mcp', 'remove', '-s', 'user', ctx.name]);
    const result = run1(['mcp', 'add-json', '-s', 'user', ctx.name, JSON.stringify(AGENTS.claude.entry(ctx.url))]);
    if (result.status !== 0) {
      const why = firstLine(result);
      throw new CliError(EXIT.error, `claude mcp add-json failed${why ? `: ${why}` : ''}`);
    }
    const server = agentServers('claude').find((item) => item.scope === 'user' && item.name === ctx.name);
    if (!server || !isCanonical('claude', server, ctx.url)) {
      plan.warnings.push({
        agent: 'claude',
        field: 'headersHelper',
        message: 'claude mcp add-json stored a different entry',
      });
    }
    for (const change of plan.files) recordAfter(run, change.path);
    return;
  }
  for (const change of plan.files) {
    atomicWrite(change.path, change.after);
    recordAfter(run, change.path);
  }
}

function urlFrom(values) {
  let endpoint;
  try {
    endpoint = new URL(values.url ?? DEFAULT_URL);
  } catch {
    throw new CliError(EXIT.usage, '--url is not a URL');
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(endpoint.hostname);
  if (
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash ||
    (endpoint.protocol !== 'https:' && !(local && endpoint.protocol === 'http:'))
  ) {
    throw new CliError(
      EXIT.usage,
      '--url must be https (http only on loopback) without credentials, query or fragment',
    );
  }
  return endpoint.href;
}

function contextFrom(values) {
  const name = values.name ?? 'agentsea';
  if (!/^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$/.test(name)) {
    throw new CliError(EXIT.usage, '--name must match [A-Za-z0-9_-]{1,64} and not start with "-"');
  }
  if ((values.scope ?? 'user') !== 'user') throw new CliError(EXIT.usage, 'Only --scope user is supported');
  return { url: urlFrom(values), name, replace: Boolean(values.replace) };
}

async function cmdInstall(values, { sync = false } = {}) {
  const ctx = contextFrom(values);
  if (sync) ctx.replace = true;
  const agents = selectAgents(values.agent, 'detected');
  if (agents.length === 0) throw new CliError(EXIT.notFound, 'No supported agent detected; pass --agent');
  let newToken;
  if (values['token-stdin'] || values['token-file']) newToken = await obtainToken(values);
  else if (!values['dry-run']) readToken();
  const plans = agents.map((agent) => planAgent(agent, ctx));
  const conflicts = plans.filter((plan) => plan.action === 'conflict');
  const result = {
    command: sync ? 'sync' : 'install',
    url: ctx.url,
    name: ctx.name,
    dryRun: Boolean(values['dry-run']),
    agents: plans.map((plan) => ({
      agent: plan.agent,
      action: plan.action,
      files: plan.files.map((change) => tilde(change.path)),
      ...(plan.message ? { message: plan.message } : {}),
    })),
    warnings: plans.flatMap((plan) => plan.warnings),
  };
  for (const plan of plans) {
    say(
      `${plan.agent.padEnd(7)} ${plan.action.padEnd(9)} ${plan.message ?? plan.files.map((c) => tilde(c.path)).join(', ')}`,
    );
  }
  for (const item of result.warnings) warn(`warning: ${item.message}`);
  if (conflicts.length) return { ...result, exitCode: EXIT.conflict };
  if (values['dry-run']) {
    result.diff = plans.flatMap((plan) =>
      plan.files.map((change) => lineDiff(change.path, change.before, change.after, canonicalStrings(ctx))),
    );
    for (const diff of result.diff) say(diff);
    return { ...result, exitCode: EXIT.ok };
  }
  const changing = plans.filter((plan) => plan.files.length);
  if (changing.length) await confirm(values, `Write ${changing.length} agent configuration(s)?`);
  if (newToken) writeToken(newToken);
  ensureShim(false);
  let run;
  if (changing.length) {
    run = newRun(sync ? 'sync' : 'install');
    result.run = run.id;
    try {
      for (const plan of changing) applyPlan(plan, run, ctx);
    } catch (error) {
      let outcome = '';
      try {
        const rollback = restoreRun(run);
        outcome = `restored ${rollback.restored.length} file(s)${rollback.conflicts.length ? `, ${rollback.conflicts.length} changed since and left alone` : ''}`;
      } catch (restoreError) {
        outcome = `restore failed (${restoreError.message}); run: agentsea-mcp rollback --run ${run.id}`;
      }
      const message = error instanceof CliError ? error.message : `Unexpected error: ${error?.message ?? error}`;
      throw new CliError(
        error instanceof CliError ? error.code : EXIT.error,
        `${message}; ${outcome}; backup run ${run.id}`,
      );
    }
  }
  if (values['no-verify']) return { ...result, exitCode: EXIT.ok };
  const options = verifyOptions(values);
  result.verify = [];
  let failed = false;
  for (const plan of plans) {
    const report = await verifyAgent(plan.agent, ctx, { ...options, negative: false });
    result.verify.push(report);
    if (!report.ok) {
      failed = true;
      say(`${plan.agent.padEnd(7)} verify    FAILED ${report.error.class}: ${report.error.message}`);
      if (run && plan.files.length) {
        const rollback = restoreRun(run, [plan.agent]);
        report.rolledBack = rollback.restored;
        if (rollback.conflicts.length) report.rollbackConflicts = rollback.conflicts;
        say(`${plan.agent.padEnd(7)} rollback  restored ${rollback.restored.join(', ') || 'nothing'}`);
      }
    } else say(`${plan.agent.padEnd(7)} verify    ok ${report.tools} tools`);
  }
  return { ...result, exitCode: failed ? EXIT.verify : EXIT.ok };
}

// ---------------------------------------------------------------------------------------------
// Streamable HTTP client

function classify(error) {
  if (error instanceof VerifyError) return error.kind;
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') return 'timeout';
  const code = String(error?.cause?.code ?? error?.code ?? '');
  if (/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO/i.test(code)) return 'tls';
  return 'unreachable';
}

async function readSse(body, onData) {
  const decoder = new TextDecoder();
  let buffer = '';
  let data = [];
  for await (const chunk of body) {
    buffer += decoder.decode(chunk, { stream: true });
    for (;;) {
      const nl = buffer.indexOf('\n');
      if (nl === -1) break;
      const line = buffer.slice(0, nl).replace(/\r$/, '');
      buffer = buffer.slice(nl + 1);
      if (line === '') {
        if (data.length && onData(data.join('\n'))) return;
        data = [];
      } else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
    }
  }
  if (data.length) onData(data.join('\n'));
}

/**
 * POST one JSON-RPC message; call `onMessage` for every message in the answer (JSON or SSE) until
 * it returns true. Tracks the session id and negotiated protocol version on `session`.
 */
async function postMessage(url, headers, session, message, { signal, onMessage = () => false } = {}) {
  const response = await fetch(url, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers: {
      ...headers,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(session.id ? { 'mcp-session-id': session.id } : {}),
      ...(session.protocol ? { 'mcp-protocol-version': session.protocol } : {}),
    },
    body: JSON.stringify(message),
  });
  const sid = response.headers.get('mcp-session-id');
  if (sid) session.id = sid;
  if (!response.ok) {
    await response.body?.cancel();
    return { status: response.status, challenge: response.headers.get('www-authenticate') ?? '' };
  }
  const type = response.headers.get('content-type') ?? '';
  if (response.status === 202 || !response.body) {
    await response.body?.cancel();
  } else if (type.includes('text/event-stream')) {
    await readSse(response.body, (data) => {
      try {
        return onMessage(JSON.parse(data));
      } catch {
        return false;
      }
    });
  } else if (type.includes('json')) {
    const body = await response.json();
    for (const item of Array.isArray(body) ? body : [body]) if (onMessage(item)) break;
  } else {
    await response.body?.cancel();
    throw new VerifyError('protocol_mismatch', `unexpected content-type ${type.split(';')[0] || 'none'}`);
  }
  return { status: response.status };
}

async function httpRequest(url, headers, session, message, timeoutMs) {
  let answer;
  const outcome = await postMessage(url, headers, session, message, {
    signal: AbortSignal.timeout(timeoutMs),
    onMessage: (item) => {
      if (item?.id === message.id && (item.result !== undefined || item.error !== undefined)) {
        answer = item;
        return true;
      }
      return false;
    },
  });
  if (outcome.status === 401) throw new VerifyError('auth_401', 'the gateway answered 401 to the token');
  if (outcome.status >= 400) throw new VerifyError('protocol_mismatch', `HTTP ${outcome.status}`);
  if (!answer) throw new VerifyError('protocol_mismatch', `no JSON-RPC answer to ${message.method}`);
  if (answer.error) throw new VerifyError('protocol_mismatch', `JSON-RPC error ${answer.error.code}`);
  return answer.result;
}

function httpTransport(url, headers, timeoutMs) {
  const session = {};
  let nextId = 1;
  return {
    async request(method, params) {
      return httpRequest(url, headers, session, { jsonrpc: '2.0', id: nextId++, method, params }, timeoutMs);
    },
    async notify(method) {
      await postMessage(url, headers, session, { jsonrpc: '2.0', method }, { signal: AbortSignal.timeout(timeoutMs) });
    },
    setProtocol(version) {
      session.protocol = version;
    },
    async close() {
      if (!session.id) return;
      await fetch(url, {
        method: 'DELETE',
        headers: { ...headers, 'mcp-session-id': session.id },
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      })
        .then((response) => response.body?.cancel())
        .catch(() => {});
    },
  };
}

function stdioTransport(command, args, timeoutMs) {
  const env = { ...process.env };
  delete env[ENV_VAR];
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], env });
  const pending = new Map();
  let buffer = '';
  let stderr = '';
  let nextId = 1;
  let exited = false;
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    for (;;) {
      const nl = buffer.indexOf('\n');
      if (nl === -1) break;
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 1);
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        continue;
      }
      const waiter = pending.get(message.id);
      if (waiter && message.method === undefined) {
        pending.delete(message.id);
        waiter(message);
      }
    }
  });
  child.stderr.on('data', (chunk) => {
    stderr = (stderr + chunk).slice(-400);
  });
  const failAll = (kind, text) => {
    exited = true;
    for (const [id, waiter] of pending) {
      pending.delete(id);
      waiter({ error: { code: -32000, message: text, data: { agentsea: kind } } });
    }
  };
  child.on('error', () => failAll('protocol_mismatch', 'the stdio command could not start'));
  child.on('exit', () =>
    failAll('protocol_mismatch', `the stdio command exited: ${redactText(stderr.trim()) || 'no output'}`),
  );
  const send = (message) => {
    if (!exited) child.stdin.write(`${JSON.stringify(message)}\n`);
  };
  return {
    request(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new VerifyError('timeout', `${method} timed out`));
        }, timeoutMs);
        pending.set(id, (message) => {
          clearTimeout(timer);
          if (message.error) {
            const kind = message.error.data?.agentsea ?? 'protocol_mismatch';
            reject(new VerifyError(kind, message.error.message ?? 'JSON-RPC error'));
          } else resolve(message.result);
        });
        if (exited)
          pending.get(id)({ error: { message: 'the stdio command exited', data: { agentsea: 'protocol_mismatch' } } });
        else send({ jsonrpc: '2.0', id, method, params });
      });
    },
    async notify(method) {
      send({ jsonrpc: '2.0', method });
    },
    setProtocol() {},
    async close() {
      if (exited) return;
      child.stdin.end();
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          child.kill('SIGTERM');
          resolve();
        }, 2000);
        child.on('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
  };
}

const initializeParams = () => ({
  protocolVersion: PROTOCOL_VERSION,
  capabilities: {},
  clientInfo: { name: 'agentsea-mcp', version: '1.0.0' },
});

async function handshake(transport) {
  const started = performance.now();
  const init = await transport.request('initialize', initializeParams());
  const initializeMs = Math.round(performance.now() - started);
  if (typeof init?.protocolVersion !== 'string' || typeof init?.serverInfo !== 'object') {
    throw new VerifyError('protocol_mismatch', 'initialize answered without protocolVersion and serverInfo');
  }
  transport.setProtocol(init.protocolVersion);
  await transport.notify('notifications/initialized');
  return { initializeMs, protocolVersion: init.protocolVersion };
}

async function listTools(transport) {
  const tools = [];
  let cursor;
  let pages = 0;
  do {
    const page = await transport.request('tools/list', cursor ? { cursor } : {});
    if (!Array.isArray(page?.tools)) throw new VerifyError('protocol_mismatch', 'tools/list answered without tools');
    tools.push(...page.tools);
    cursor = page.nextCursor;
    pages++;
  } while (cursor && pages < 100);
  return tools;
}

async function exercise(transport, repeat) {
  try {
    const { initializeMs, protocolVersion } = await handshake(transport);
    const times = [];
    let tools = [];
    for (let i = 0; i < repeat; i++) {
      const started = performance.now();
      tools = await listTools(transport);
      times.push(Math.round(performance.now() - started));
    }
    if (tools.length === 0) throw new VerifyError('zero_tools', 'tools/list returned no tools');
    const sorted = [...times].sort((a, b) => a - b);
    return {
      ok: true,
      protocolVersion,
      initialize_ms: initializeMs,
      tools_list_ms: { p50: sorted[Math.floor((sorted.length - 1) / 2)], max: sorted[sorted.length - 1] },
      tools: tools.length,
      toolSchemaBytes: Buffer.byteLength(JSON.stringify(tools)),
    };
  } finally {
    await transport.close();
  }
}

async function negativeCheck(url, timeoutMs) {
  try {
    const outcome = await postMessage(
      url,
      {},
      {},
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: initializeParams() },
      {
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
    const ok = outcome.status === 401 && outcome.challenge.length > 0;
    return { ok, status: outcome.status, challenge: Boolean(outcome.challenge) };
  } catch (error) {
    return { ok: false, error: classify(error) };
  }
}

/** Why a negative probe failed: a network error says nothing about auth, only an answer does. */
function negativeFailure(negative) {
  if (negative.ok) return undefined;
  if (negative.error) {
    return {
      class: 'negative_probe_failed',
      message: `the request without a token could not be completed (${negative.error}); auth enforcement is unknown`,
    };
  }
  return {
    class: 'auth_not_enforced',
    message: 'a request without a token was not refused with 401 and a challenge',
  };
}

// ---------------------------------------------------------------------------------------------
// Verify: obtain auth exactly as the agent would

function runHelper(command) {
  const result = spawnSync('/bin/sh', ['-c', command], {
    encoding: 'utf8',
    timeout: 10_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const out = result.status === 0 ? result.stdout.trim() : '';
  if (out) secrets.add(out);
  return out;
}

function remember(value) {
  const token = /^Bearer\s+(\S+)$/i.exec(value)?.[1];
  if (token) secrets.add(token);
  return value;
}

/** What the agent would send: `{mode:'http', url, headers}` or `{mode:'stdio', command, args}`. */
function agentAuth(agent, name) {
  const server = agentServers(agent).find((item) => item.scope === 'user' && item.name === name);
  if (!server) throw new VerifyError('not_installed', `${agent} has no "${safeName(name)}" entry`);
  const entry = server.entry;
  if (AGENTS[agent].format === 'toml') {
    const headers = {};
    for (const [header, value] of Object.entries(server.headers)) {
      const variable = /^(?:Bearer )?\$\{(\w+)\}$/.exec(value ?? '')?.[1];
      if (!variable) headers[header] = remember(value);
      else {
        const { value: resolved, shell } = loginEnv(variable);
        if (!resolved)
          throw new VerifyError('env_missing', `${variable} is empty in a new ${basename(shell)} login shell`);
        secrets.add(resolved);
        headers[header] = value.startsWith('Bearer ') ? `Bearer ${resolved}` : resolved;
      }
    }
    return { mode: 'http', url: server.url, headers };
  }
  if (server.kind === 'stdio') return { mode: 'stdio', command: entry.command, args: entry.args ?? [] };
  const headers = {};
  if (typeof entry.headersHelper === 'string') {
    const out = runHelper(entry.headersHelper);
    let parsed;
    try {
      parsed = JSON.parse(out);
    } catch {
      throw new VerifyError('env_missing', 'headersHelper printed no JSON headers');
    }
    for (const [key, value] of Object.entries(parsed)) headers[key] = remember(String(value));
  }
  for (const [key, value] of Object.entries(entry.headers ?? {})) {
    if (typeof value === 'string' && value.startsWith('!')) {
      const out = runHelper(value.slice(1));
      if (!out) throw new VerifyError('env_missing', `the ${key} header command printed nothing`);
      headers[key] = remember(out);
    } else headers[key] = remember(String(value));
  }
  return { mode: 'http', url: entryUrl(entry), headers };
}

function verifyOptions(values) {
  const transport = values.transport ?? 'native';
  if (!['native', 'http', 'stdio', 'both'].includes(transport))
    throw new CliError(EXIT.usage, '--transport is http, stdio or both');
  const repeat = Number(values.repeat ?? 1);
  if (!Number.isInteger(repeat) || repeat < 1 || repeat > 100) throw new CliError(EXIT.usage, '--repeat is 1-100');
  const match = /^(\d+)(ms|s)?$/.exec(values.timeout ?? '10s');
  if (!match) throw new CliError(EXIT.usage, '--timeout is like 10s or 500ms');
  const timeoutMs = Number(match[1]) * (match[2] === 'ms' ? 1 : 1000);
  return { transport, repeat, timeoutMs, negative: true };
}

const bridgeArgs = (url) => [existsSync(SCRIPT_COPY) ? SCRIPT_COPY : SELF, 'bridge', '--url', url];

async function runTransports(auth, url, options) {
  const wanted =
    options.transport === 'native'
      ? [auth.mode]
      : options.transport === 'both'
        ? ['http', 'stdio']
        : [options.transport];
  const results = {};
  for (const mode of wanted) {
    try {
      let transport;
      if (mode === auth.mode && auth.mode === 'stdio')
        transport = stdioTransport(auth.command, auth.args, options.timeoutMs);
      else if (mode === 'stdio') transport = stdioTransport(process.execPath, bridgeArgs(url), options.timeoutMs);
      else if (auth.mode === 'http') transport = httpTransport(auth.url, auth.headers, options.timeoutMs);
      else {
        const token = readToken();
        transport = httpTransport(url, { authorization: `Bearer ${token}` }, options.timeoutMs);
      }
      results[mode] = await exercise(transport, options.repeat);
    } catch (error) {
      results[mode] = { ok: false, error: { class: classify(error), message: redactText(error.message) } };
    }
  }
  return results;
}

async function verifyAgent(agent, ctx, options) {
  const report = { agent, ok: false };
  let auth;
  try {
    auth = agentAuth(agent, ctx.name);
  } catch (error) {
    report.error = { class: classify(error), message: redactText(error.message) };
    return report;
  }
  const configured = auth.mode === 'http' ? auth.url : entryUrl({ args: auth.args });
  const url = configured ?? ctx.url;
  report.transport = auth.mode;
  report.url = displayUrl(url);
  if ((auth.mode === 'http' || configured !== undefined) && normUrl(configured ?? '') !== normUrl(ctx.url)) {
    report.error = {
      class: 'url_mismatch',
      message: `${agent} "${safeName(ctx.name)}" points at ${hostOf(configured ?? '') ?? 'no valid URL'}, not ${hostOf(ctx.url)}; the token was not sent (pass --url to verify another gateway)`,
    };
    return report;
  }
  report.results = await runTransports(auth, url, options);
  const failures = Object.values(report.results).filter((item) => !item.ok);
  Object.assign(report, Object.values(report.results)[0]);
  report.ok = failures.length === 0;
  if (failures.length) report.error = failures[0].error;
  if (options.negative) {
    report.negative = await negativeCheck(url, options.timeoutMs);
    if (!report.negative.ok && report.ok) {
      report.ok = false;
      report.error = negativeFailure(report.negative);
    }
  }
  return report;
}

async function cmdVerify(values) {
  const ctx = contextFrom(values);
  const options = verifyOptions(values);
  const reports = [];
  const direct = values.url !== undefined && values.agent === undefined;
  let agents = [];
  if (!direct) {
    agents = values.agent
      ? selectAgents(values.agent)
      : Object.keys(AGENTS).filter((agent) =>
          agentServers(agent).some((s) => s.scope === 'user' && s.name === ctx.name),
        );
  }
  if (direct || agents.length === 0) {
    const report = { agent: null, url: displayUrl(ctx.url), ok: false };
    try {
      const token = readToken();
      report.results = await runTransports(
        { mode: 'http', url: ctx.url, headers: { authorization: `Bearer ${token}` } },
        ctx.url,
        options,
      );
      const failures = Object.values(report.results).filter((item) => !item.ok);
      Object.assign(report, Object.values(report.results)[0]);
      report.ok = failures.length === 0;
      if (failures.length) report.error = failures[0].error;
    } catch (error) {
      if (error instanceof CliError) throw error;
      report.error = { class: classify(error), message: redactText(error.message) };
    }
    report.negative = await negativeCheck(ctx.url, options.timeoutMs);
    if (report.ok && !report.negative.ok) {
      report.ok = false;
      report.error = negativeFailure(report.negative);
    }
    reports.push(report);
  } else {
    for (const agent of agents) reports.push(await verifyAgent(agent, ctx, options));
  }
  for (const report of reports) {
    const who = (report.agent ?? 'direct').padEnd(7);
    if (report.ok) {
      say(
        `${who} ok   ${report.tools} tools, ${report.toolSchemaBytes} schema bytes, initialize ${report.initialize_ms} ms, tools/list p50 ${report.tools_list_ms.p50} ms max ${report.tools_list_ms.max} ms, 401 without token ${report.negative?.ok ? 'yes' : 'no'}`,
      );
    } else say(`${who} FAIL ${report.error?.class}: ${report.error?.message}`);
  }
  return { command: 'verify', reports, exitCode: reports.every((r) => r.ok) ? EXIT.ok : EXIT.verify };
}

// ---------------------------------------------------------------------------------------------
// list / status

function inventory(ctx, agents) {
  const state = loadState();
  const folded = new Set(state.folded);
  const servers = agents.flatMap((agent) => agentServers(agent).map((server) => ({ agent, ...server })));
  const byName = new Map();
  for (const server of servers) {
    if (!byName.has(server.name)) byName.set(server.name, new Set());
    byName.get(server.name).add(server.agent);
  }
  return servers.map((server) => {
    let status;
    if (server.name === ctx.name && server.scope === 'user')
      status = isCanonical(server.agent, server, ctx.url) ? 'agentsea' : 'drift';
    else if (server.url && normUrl(server.url) === normUrl(ctx.url)) status = 'duplicate';
    else if (server.url && folded.has(sha256(normUrl(server.url)))) status = 'folded';
    else if (byName.get(server.name).size > 1) status = 'duplicate';
    else status = 'local-only';
    return {
      agent: server.agent,
      scope: server.scope.startsWith('project:') ? 'project' : 'user',
      name: safeName(server.name),
      kind: server.kind,
      host: server.url ? hostOf(server.url) : undefined,
      state: status,
    };
  });
}

function cmdList(values) {
  const ctx = contextFrom(values);
  const agents = selectAgents(values.agent, 'all').filter((agent) => existsSync(configPath(agent)));
  const items = inventory(ctx, agents);
  for (const item of items) {
    say(
      `${item.agent.padEnd(7)} ${item.state.padEnd(10)} ${item.kind.padEnd(5)} ${item.name}${item.host ? ` (${item.host})` : ''}`,
    );
  }
  if (items.length === 0) say('No MCP servers configured.');
  return { command: 'list', servers: items, exitCode: EXIT.ok };
}

function cmdStatus(values) {
  const ctx = contextFrom(values);
  const token = readToken({ required: false });
  const all = inventory(
    ctx,
    Object.keys(AGENTS).filter((agent) => existsSync(configPath(agent))),
  );
  const agents = Object.keys(AGENTS).map((agent) => {
    const items = all.filter((item) => item.agent === agent);
    const ours = items.find((item) => item.name === ctx.name && item.scope === 'user');
    return {
      agent,
      detected: detected(agent),
      config: tilde(configPath(agent)),
      state: ours ? ours.state : 'missing',
      servers: items.length,
      duplicates: items.filter((item) => item.state === 'duplicate').length,
    };
  });
  const result = {
    command: 'status',
    url: ctx.url,
    token: token ? { present: true, fingerprint: fingerprint(token) } : { present: false },
    shim: existsSync(SHIM),
    agents,
  };
  say(`token   ${token ? fingerprint(token) : 'missing (agentsea-mcp token set)'}`);
  for (const item of agents) {
    say(
      `${item.agent.padEnd(7)} ${(item.detected ? item.state : 'not detected').padEnd(12)} ${item.servers} servers, ${item.duplicates} duplicates`,
    );
  }
  return { ...result, exitCode: EXIT.ok };
}

// ---------------------------------------------------------------------------------------------
// fold: move remote HTTP servers configured in agents into the gateway (import preview, apply)

const PLACEHOLDER = /\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}/g;

function resolvePlaceholders(value, resolveEnv) {
  if (!/\$\{[^}]*\}/.test(value)) return { value };
  if (!resolveEnv) return { reason: 'unresolved_variable' };
  let missing;
  const resolved = value.replace(PLACEHOLDER, (_, name) => {
    const found = process.env[name];
    if (found === undefined || found === '') missing = name;
    return found ?? '';
  });
  if (missing || /\$\{[^}]*\}/.test(resolved)) return { reason: 'env_missing' };
  secrets.add(resolved);
  return { value: resolved };
}

async function apiPost(base, path, token, body, timeoutMs) {
  let response;
  try {
    response = await fetch(new URL(path, base), {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
    });
  } catch (error) {
    throw new CliError(EXIT.error, `${path}: ${classify(error)}`);
  }
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) throw new CliError(EXIT.error, 'The management token was refused (401)');
  if (response.status === 403) throw new CliError(EXIT.error, 'The management token lacks the mcp:manage scope (403)');
  if (!response.ok && !Array.isArray(data.items)) {
    throw new CliError(EXIT.error, `${path} answered ${response.status} ${safeName(String(data.error ?? ''))}`);
  }
  return data;
}

async function cmdFold(values) {
  const ctx = contextFrom(values);
  const options = verifyOptions(values);
  const agents = selectAgents(values.agent, 'all').filter((agent) => existsSync(configPath(agent)));
  const only = values.only ? new Set(values.only.split(',').map((item) => item.trim())) : undefined;
  const local = [];
  const byUrl = new Map();
  for (const agent of agents) {
    for (const server of agentServers(agent)) {
      if (server.name === ctx.name || server.bridge) continue;
      if (only && !only.has(server.name)) continue;
      if (server.kind === 'stdio') {
        local.push({ name: safeName(server.name), agents: [agent], action: 'local-only', reason: 'stdio' });
        continue;
      }
      if (!server.url || normUrl(server.url) === normUrl(ctx.url)) continue;
      const key = normUrl(server.url);
      const seen = byUrl.get(key);
      if (seen) {
        if (!seen.agents.includes(agent)) seen.agents.push(agent);
        continue;
      }
      byUrl.set(key, { name: server.name, agents: [agent], server });
    }
  }
  const usedNames = new Set();
  const entries = {};
  const results = [];
  for (const [key, item] of byUrl) {
    const { server } = item;
    let name = item.name;
    for (let n = 2; usedNames.has(name); n++) name = `${item.name}-${item.agents[0]}${n > 2 ? `-${n}` : ''}`;
    usedNames.add(name);
    const record = { name: safeName(name), source: name, agents: item.agents, url: displayUrl(server.url), key };
    if (
      typeof server.entry?.headersHelper === 'string' ||
      Object.values(server.headers ?? {}).some((v) => String(v).startsWith('!'))
    ) {
      results.push({ ...record, action: 'skip', reason: 'dynamic_auth' });
      continue;
    }
    const url = resolvePlaceholders(server.url, values['resolve-env']);
    const headers = {};
    let reason = url.reason;
    for (const [header, raw] of Object.entries(server.headers ?? {})) {
      const resolved = resolvePlaceholders(String(raw), values['resolve-env']);
      reason ??= resolved.reason;
      headers[header] = resolved.value;
    }
    if (reason) {
      results.push({ ...record, action: 'skip', reason });
      continue;
    }
    entries[name] = {
      type: server.entry?.type === 'sse' ? 'sse' : 'http',
      url: url.value,
      ...(Object.keys(headers).length ? { headers } : {}),
    };
    results.push({ ...record, action: 'pending' });
  }
  const names = Object.keys(entries);
  const dryRun = Boolean(values['dry-run']);
  const result = { command: 'fold', dryRun, items: [], local };
  if (names.length && dryRun) {
    // A dry run sends nothing anywhere, not even the preview: it lists what would be imported.
    for (const record of results) if (record.action === 'pending') record.action = 'would-import';
  } else if (names.length) {
    let manageToken;
    if (values['manage-token-stdin']) manageToken = (await readStdinAll()).trim();
    else manageToken = (await promptHidden('AgentSea management token (mcp:manage, not stored): ')).trim();
    validateToken(manageToken);
    secrets.add(manageToken);
    // Preview every batch first and show it; only then ask, and import what the preview says is new.
    const answered = new Map();
    const batches = [];
    for (let i = 0; i < names.length; i += BATCH) {
      const batch = names.slice(i, i + BATCH);
      const config = { mcpServers: Object.fromEntries(batch.map((name) => [name, entries[name]])) };
      const preview = await apiPost(
        ctx.url,
        '/api/v1/connections/import/preview',
        manageToken,
        { config },
        options.timeoutMs,
      );
      batches.push({ config, items: preview.items ?? [] });
    }
    result.preview = batches.flatMap((batch) =>
      batch.items.map((item) => ({
        name: safeName(String(item.source)),
        action: item.action,
        ...(item.reason ? { reason: safeName(String(item.reason)) } : {}),
      })),
    );
    for (const item of result.preview)
      say(`preview  ${item.action.padEnd(8)} ${item.name}${item.reason ? ` ${item.reason}` : ''}`);
    const creatable = batches.reduce(
      (sum, batch) => sum + batch.items.filter((item) => item.action === 'create').length,
      0,
    );
    if (creatable) await confirm(values, `Import ${creatable} server(s) into the gateway?`);
    for (const { config, items: previewed } of batches) {
      let items = previewed;
      const only = items.filter((item) => item.action === 'create').map((item) => item.source);
      if (only.length) {
        const applied = await apiPost(
          ctx.url,
          '/api/v1/connections/import/apply',
          manageToken,
          { config, only },
          options.timeoutMs,
        );
        const byName = new Map((applied.items ?? []).map((item) => [item.source, item]));
        items = items.map((item) => byName.get(item.source) ?? item);
      }
      for (const item of items) answered.set(item.source, item);
    }
    const state = loadState();
    for (const record of results) {
      if (record.action !== 'pending') continue;
      const item = answered.get(record.source);
      record.action = item?.action ?? 'refuse';
      if (item?.reason) record.reason = safeName(String(item.reason));
      if (item?.message) record.message = redactText(item.message);
      if (item?.id) record.id = item.id;
      if (item?.action === 'create' && item.id) {
        const hash = sha256(record.key);
        if (!state.folded.includes(hash)) state.folded.push(hash);
      }
    }
    saveState(state);
  }
  result.items = results.map(({ key, source, ...rest }) => rest);
  for (const item of result.items)
    say(`${item.action.padEnd(8)} ${item.name} (${item.agents.join(', ')})${item.reason ? ` ${item.reason}` : ''}`);
  for (const item of local) say(`local    ${item.name} (${item.agents.join(', ')}) stdio, untouched`);
  if (!result.items.length) say('No remote HTTP servers to fold.');
  return { ...result, exitCode: EXIT.ok };
}

// ---------------------------------------------------------------------------------------------
// doctor

function scanFiles() {
  const files = new Set(Object.keys(AGENTS).map(configPath));
  for (const rc of ['.zshenv', '.zshrc', '.profile', '.bashrc', '.bash_profile', '.claude/settings.json'])
    files.add(join(HOME, rc));
  for (const run of listRuns()) {
    for (const record of run.manifest.files) if (record.backup) files.add(join(run.dir, record.backup));
  }
  return [...files].filter((file) => existsSync(file));
}

async function cmdDoctor(values) {
  const ctx = contextFrom(values);
  const options = verifyOptions(values);
  const checks = [];
  const check = (name, ok, detail, level = 'error') =>
    checks.push({ check: name, ok, level: ok ? 'ok' : level, detail });
  const token = readToken({ required: false });
  if (!token) check('token', false, 'no token file; run: agentsea-mcp token set');
  else {
    const fileMode = statSync(TOKEN_FILE).mode & 0o777;
    const dirMode = statSync(CONFIG_DIR).mode & 0o777;
    check(
      'token',
      fileMode === 0o600 && dirMode === 0o700 && TOKEN_RE.test(token),
      `file ${fileMode.toString(8)}, dir ${dirMode.toString(8)}, ${fingerprint(token)}`,
    );
  }
  const known = new Set(loadState().fingerprints);
  if (token) known.add(fingerprint(token));
  const leaks = [];
  for (const file of scanFiles()) {
    const text = readFileSync(file, 'utf8');
    const found = new Set();
    for (const match of new Set(text.match(TOKEN_CANDIDATES) ?? [])) {
      // `KEY=token` and `scheme:token` glue a prefix on; try the parts after each separator too.
      const parts = [
        match,
        ...match.split(/[=:]/),
        ...[...match.matchAll(/[=:]/g)].map((m) => match.slice(m.index + 1)),
      ];
      for (const part of parts) {
        const fp = fingerprint(part);
        if (known.has(fp)) found.add(fp);
      }
    }
    for (const fp of found) {
      leaks.push({ file: tilde(file), fingerprint: fp, current: token !== undefined && fp === fingerprint(token) });
    }
  }
  check(
    'raw_token',
    leaks.length === 0,
    leaks.length ? leaks : 'no stored token found in agent configs, shell files or backups',
  );
  const installed = Object.keys(AGENTS).filter((agent) =>
    agentServers(agent).some((server) => server.scope === 'user' && server.name === ctx.name),
  );
  if (installed.length) {
    const shim = readText(SHIM);
    const nodePath = shim ? /^exec (.+?) .*agentsea-mcp\.mjs/m.exec(shim)?.[1]?.replace(/^'|'$/g, '') : undefined;
    const alive =
      shim !== undefined &&
      (statSync(SHIM).mode & 0o100) !== 0 &&
      nodePath !== undefined &&
      existsSync(nodePath) &&
      existsSync(SCRIPT_COPY);
    check(
      'shim',
      alive,
      alive ? `${tilde(SHIM)} -> ${nodePath}` : 'shim, node or script copy missing; run: agentsea-mcp sync',
    );
    for (const agent of installed.filter((item) => AGENTS[item].authMode === 'bridge')) {
      const server = agentServers(agent).find((item) => item.scope === 'user' && item.name === ctx.name);
      const command = server.entry.command;
      if (typeof command === 'string') check(`${agent}_node`, existsSync(command), command);
    }
    if (installed.includes('codex')) {
      const { value, shell } = loginEnv(ENV_VAR);
      if (value) secrets.add(value);
      const same = token !== undefined && value === token;
      check(
        'env',
        same,
        same
          ? `${ENV_VAR} set in a ${basename(shell)} login shell`
          : `${ENV_VAR} ${value ? 'differs from the token file' : 'missing'} in a ${basename(shell)} login shell`,
      );
    }
    const drift = inventory(ctx, installed).filter((item) => item.name === ctx.name && item.state === 'drift');
    check('drift', drift.length === 0, drift.length ? drift.map((item) => item.agent) : 'canonical everywhere', 'warn');
  }
  const present = Object.keys(AGENTS).filter((agent) => existsSync(configPath(agent)));
  const duplicates = inventory(ctx, present).filter((item) => item.state === 'duplicate');
  check(
    'duplicates',
    duplicates.length === 0,
    duplicates.length ? duplicates.map((item) => `${item.agent}:${item.name}`) : 'none',
    'warn',
  );
  try {
    const response = await fetch(new URL('/healthz', ctx.url), {
      redirect: 'error',
      signal: AbortSignal.timeout(options.timeoutMs),
    });
    const body = await response.json().catch(() => ({}));
    check('healthz', response.ok, `${response.status} ${body.version ?? ''}`.trim());
  } catch (error) {
    check('healthz', false, classify(error));
  }
  for (const item of checks) {
    const detail = typeof item.detail === 'string' ? item.detail : JSON.stringify(item.detail);
    say(`${item.ok ? 'ok  ' : item.level === 'warn' ? 'warn' : 'FAIL'} ${item.check.padEnd(11)} ${detail}`);
  }
  const failed = checks.some((item) => !item.ok && item.level === 'error');
  return { command: 'doctor', checks, exitCode: failed ? EXIT.error : EXIT.ok };
}

// ---------------------------------------------------------------------------------------------
// rollback, backups

async function cmdRollback(values) {
  const runs = listRuns();
  if (runs.length === 0) throw new CliError(EXIT.notFound, 'No backups yet');
  const run = values.run ? loadRun(values.run) : runs[runs.length - 1];
  await confirm(values, `Restore ${run.manifest.files.length} file(s) from ${run.id}?`);
  const { restored, conflicts } = restoreRun(run);
  for (const file of restored) say(`restored ${file}`);
  for (const file of conflicts) say(`conflict ${file} changed since ${run.id}; left as is`);
  return {
    command: 'rollback',
    run: run.id,
    restored,
    conflicts,
    exitCode: conflicts.length ? EXIT.conflict : EXIT.ok,
  };
}

function cmdBackups(sub) {
  if (sub !== 'list') throw new CliError(EXIT.usage, 'Usage: agentsea-mcp backups list');
  const runs = listRuns().map((run) => ({
    id: run.id,
    createdAt: run.manifest.createdAt,
    command: run.manifest.command,
    files: run.manifest.files.map((record) => ({
      path: tilde(record.path),
      agent: record.agent,
      existed: record.existed,
      sha256: record.before,
      restored: Boolean(record.restored),
    })),
  }));
  for (const run of runs) say(`${run.id}  ${run.command.padEnd(7)} ${run.files.map((f) => f.path).join(', ')}`);
  if (runs.length === 0) say('No backups.');
  return { command: 'backups', runs, exitCode: EXIT.ok };
}

// ---------------------------------------------------------------------------------------------
// token

async function cmdToken(sub, values) {
  if (sub === 'set') {
    const token = await obtainToken(values);
    if (!values['dry-run']) writeToken(token);
    say(`stored ${fingerprint(token)} in ${tilde(TOKEN_FILE)}`);
    return { command: 'token set', fingerprint: fingerprint(token), file: tilde(TOKEN_FILE), exitCode: EXIT.ok };
  }
  if (sub === 'rotate') {
    const ctx = contextFrom(values);
    const options = verifyOptions(values);
    const old = readToken({ required: false });
    const token = await obtainToken(values);
    try {
      await handshake(httpTransport(ctx.url, { authorization: `Bearer ${token}` }, options.timeoutMs));
    } catch (error) {
      say(`the new token failed the handshake (${classify(error)}); the stored token is unchanged`);
      return {
        command: 'token rotate',
        ok: false,
        error: { class: classify(error), message: redactText(error.message) },
        exitCode: EXIT.verify,
      };
    }
    if (!values['dry-run']) writeToken(token);
    say(`rotated ${old ? fingerprint(old) : 'none'} -> ${fingerprint(token)}; Codex picks it up in new shells`);
    return {
      command: 'token rotate',
      ok: true,
      previous: old ? fingerprint(old) : null,
      fingerprint: fingerprint(token),
      exitCode: EXIT.ok,
    };
  }
  if (sub === 'fingerprint') {
    const token = readToken();
    say(fingerprint(token));
    return { command: 'token fingerprint', fingerprint: fingerprint(token), exitCode: EXIT.ok };
  }
  if (sub === 'remove') {
    const token = readToken();
    await confirm(values, 'Remove the stored token? Agents lose access until you set one again.');
    if (!values['dry-run']) unlinkSync(TOKEN_FILE);
    say(`removed ${fingerprint(token)}`);
    return { command: 'token remove', fingerprint: fingerprint(token), exitCode: EXIT.ok };
  }
  throw new CliError(EXIT.usage, 'Usage: agentsea-mcp token set|rotate|fingerprint|remove');
}

// ---------------------------------------------------------------------------------------------
// auth-helper and bridge (run by agents)

function cmdAuthHelper(values) {
  const format = values.format ?? 'bearer';
  if (!['claude', 'bearer', 'raw'].includes(format))
    throw new CliError(EXIT.usage, '--format is claude, bearer or raw');
  const text = readText(TOKEN_FILE);
  if (text === undefined) throw new CliError(EXIT.notFound, 'No token; run: agentsea-mcp token set');
  const token = text.trim();
  const line =
    format === 'claude'
      ? JSON.stringify({ Authorization: `Bearer ${token}` })
      : format === 'bearer'
        ? `Bearer ${token}`
        : token;
  process.stdout.write(`${line}\n`);
  return { exitCode: EXIT.ok, raw: true };
}

/** stdio <-> Streamable HTTP. The token is read from the token file for every request. */
async function cmdBridge(values) {
  const url = urlFrom(values);
  const session = {};
  const out = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
  const errorFor = (message, code, text, kind) => {
    if (message.id !== undefined && message.method !== undefined) {
      out({ jsonrpc: '2.0', id: message.id, error: { code, message: text, data: { agentsea: kind } } });
    }
  };
  let listening = false;
  const stopListening = new AbortController();
  const listen = async () => {
    // Server-initiated messages on the optional GET stream; a 405 means the server has none.
    listening = true;
    try {
      const token = readText(TOKEN_FILE)?.trim();
      const response = await fetch(url, {
        method: 'GET',
        redirect: 'error',
        signal: stopListening.signal,
        headers: {
          accept: 'text/event-stream',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(session.id ? { 'mcp-session-id': session.id } : {}),
          ...(session.protocol ? { 'mcp-protocol-version': session.protocol } : {}),
        },
      });
      if (!response.ok || !(response.headers.get('content-type') ?? '').includes('text/event-stream')) {
        await response.body?.cancel();
        return;
      }
      await readSse(response.body, (data) => {
        try {
          out(JSON.parse(data));
        } catch {}
        return false;
      });
    } catch {}
  };
  const handle = async (message) => {
    const token = readText(TOKEN_FILE)?.trim();
    if (!token) return errorFor(message, -32001, 'No AgentSea token; run: agentsea-mcp token set', 'env_missing');
    try {
      const outcome = await postMessage(url, { authorization: `Bearer ${token}` }, session, message, {
        onMessage: (item) => {
          if (message.method === 'initialize' && item.id === message.id && item.result?.protocolVersion) {
            session.protocol = item.result.protocolVersion;
          }
          out(item);
          return false;
        },
      });
      if (outcome.status === 401)
        errorFor(
          message,
          -32001,
          'The AgentSea gateway refused the token (401); run: agentsea-mcp token set',
          'auth_401',
        );
      else if (outcome.status === 404 && session.id) {
        session.id = undefined;
        errorFor(message, -32000, 'The gateway session expired; reconnect the server', 'protocol_mismatch');
      } else if (outcome.status >= 400)
        errorFor(message, -32000, `The AgentSea gateway answered HTTP ${outcome.status}`, 'protocol_mismatch');
      else if (message.method === 'notifications/initialized' && !listening) void listen();
    } catch (error) {
      const kind = classify(error);
      errorFor(message, kind === 'tls' ? -32003 : -32004, `The AgentSea gateway is unreachable (${kind})`, kind);
    }
  };
  let gate = Promise.resolve();
  const inflight = new Set();
  const rl = createInterface({ input: process.stdin, crlfDelay: Number.POSITIVE_INFINITY });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      out({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      continue;
    }
    // initialize runs alone so that later messages carry the session id it returns.
    const task = gate.then(() => handle(message));
    if (message.method === 'initialize') gate = task;
    inflight.add(task);
    task.finally(() => inflight.delete(task));
  }
  await Promise.allSettled([...inflight]);
  stopListening.abort();
  if (session.id) {
    const token = readText(TOKEN_FILE)?.trim();
    await fetch(url, {
      method: 'DELETE',
      headers: { 'mcp-session-id': session.id, ...(token ? { authorization: `Bearer ${token}` } : {}) },
      redirect: 'error',
      signal: AbortSignal.timeout(3000),
    })
      .then((response) => response.body?.cancel())
      .catch(() => {});
  }
  return { exitCode: EXIT.ok, raw: true, exit: true };
}

// ---------------------------------------------------------------------------------------------
// remote: drive another machine over ssh (never the reverse)

function runChild(command, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    // The far end may exit before reading its input (EPIPE); its exit status says what happened.
    child.stdin.on('error', () => {});
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding('utf8').on('data', (chunk) => {
      stderr = (stderr + chunk).slice(-2000);
    });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(input ?? '');
  });
}

async function cmdRemote(sub, values) {
  if (!['install', 'verify', 'doctor'].includes(sub))
    throw new CliError(EXIT.usage, 'Usage: agentsea-mcp remote install|verify|doctor --ssh HOST');
  const host = values.ssh;
  const as = values.as;
  const container = values['docker-exec'];
  if (!host || !/^[A-Za-z0-9_][\w.@-]*$/.test(host)) throw new CliError(EXIT.usage, '--ssh HOST is required');
  if (as !== undefined && !/^[a-z_][\w-]*$/.test(as)) throw new CliError(EXIT.usage, '--as must be a user name');
  if (container !== undefined && !/^[A-Za-z0-9_][\w.-]*$/.test(container))
    throw new CliError(EXIT.usage, '--docker-exec must be a container name');
  const ctx = contextFrom(values);
  if (values['dry-run']) {
    say(`${host}: remote ${sub} --dry-run: nothing copied, nothing run`);
    return {
      command: `remote ${sub}`,
      host,
      as: as ?? null,
      container: container ?? null,
      dryRun: true,
      exitCode: EXIT.ok,
    };
  }
  const wrap = (command) => {
    if (container) return `docker exec -i ${as ? `-u ${as} ` : ''}-- ${container} sh -c ${shQuote(command)}`;
    if (as) return `sudo -u ${as} -H -- sh -c ${shQuote(command)}`;
    return `sh -c ${shQuote(command)}`;
  };
  const ssh = (command, input) => runChild('ssh', ['-o', 'BatchMode=yes', '--', host, wrap(command)], input);
  const remoteScript = '"$HOME/.local/bin/agentsea-mcp.mjs"';
  // 1. The script, into the target user's ~/.local/bin.
  if (!as && !container) {
    const made = await ssh('mkdir -p "$HOME/.local/bin"');
    if (made.status !== 0) throw new CliError(EXIT.error, `ssh ${host} failed: ${redactText(made.stderr.trim())}`);
    const copied = await runChild('scp', [
      '-q',
      '-o',
      'BatchMode=yes',
      '--',
      SELF,
      `${host}:.local/bin/agentsea-mcp.mjs`,
    ]);
    if (copied.status !== 0)
      throw new CliError(EXIT.error, `scp to ${host} failed: ${redactText(copied.stderr.trim())}`);
  } else {
    const copied = await ssh(`umask 077; mkdir -p "$HOME/.local/bin" && cat > ${remoteScript}`, readFileSync(SELF));
    if (copied.status !== 0)
      throw new CliError(EXIT.error, `copy to ${host} failed: ${redactText(copied.stderr.trim())}`);
  }
  // 2. Run it there; for install the token travels on stdin only.
  const args = [sub, '--json', '--url', ctx.url, '--name', ctx.name];
  if (values.agent) args.push('--agent', values.agent);
  let input = '';
  if (sub === 'install') {
    args.push('--yes', '--token-stdin');
    if (values.replace) args.push('--replace');
    if (values['no-verify']) args.push('--no-verify');
    input = `${values['token-stdin'] || values['token-file'] ? await obtainToken(values) : readToken()}\n`;
  }
  const ran = await ssh(`umask 077; exec node ${remoteScript} ${args.map(shQuote).join(' ')}`, input);
  let remote;
  try {
    remote = JSON.parse(ran.stdout);
  } catch {
    remote = { error: redactText(ran.stderr.trim() || 'no JSON from the remote command') };
  }
  const exitCode = ran.status === 255 ? EXIT.error : (ran.status ?? EXIT.error);
  say(`${host}${as ? ` as ${as}` : ''}${container ? ` in ${container}` : ''}: ${sub} exit ${ran.status}`);
  return {
    command: `remote ${sub}`,
    host,
    as: as ?? null,
    container: container ?? null,
    remoteExit: ran.status,
    remote,
    exitCode,
  };
}

// ---------------------------------------------------------------------------------------------

const OPTIONS = {
  json: { type: 'boolean' },
  'dry-run': { type: 'boolean' },
  yes: { type: 'boolean', short: 'y' },
  url: { type: 'string' },
  name: { type: 'string' },
  agent: { type: 'string' },
  scope: { type: 'string' },
  replace: { type: 'boolean' },
  'no-verify': { type: 'boolean' },
  'token-stdin': { type: 'boolean' },
  'token-file': { type: 'string' },
  'manage-token-stdin': { type: 'boolean' },
  only: { type: 'string' },
  'resolve-env': { type: 'boolean' },
  transport: { type: 'string' },
  repeat: { type: 'string' },
  timeout: { type: 'string' },
  last: { type: 'boolean' },
  run: { type: 'string' },
  format: { type: 'string' },
  ssh: { type: 'string' },
  as: { type: 'string' },
  'docker-exec': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
};

async function main(argv) {
  if (argv.some((arg) => /^--(token|manage-token)(=|$)/.test(arg))) {
    throw new CliError(
      EXIT.usage,
      'Tokens are never accepted as arguments; use --token-stdin, --token-file or the prompt',
    );
  }
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (error) {
    throw new CliError(EXIT.usage, `${error.message}\n\n${USAGE}`);
  }
  const { values, positionals } = parsed;
  ui.json = Boolean(values.json);
  const [command, sub] = positionals;
  if (!command || values.help) {
    process.stdout.write(`${USAGE}\n`);
    return { exitCode: command || values.help ? EXIT.ok : EXIT.usage, raw: true };
  }
  if (values['token-stdin'] && values['manage-token-stdin']) {
    throw new CliError(EXIT.usage, 'stdin carries one secret: pass --token-stdin or --manage-token-stdin, not both');
  }
  if (values['token-stdin'] || values['manage-token-stdin']) {
    if (process.stdin.isTTY)
      throw new CliError(EXIT.usage, 'Pipe the secret into stdin, or omit the flag to be prompted');
  }
  switch (command) {
    case 'token':
      return cmdToken(sub, values);
    case 'install':
      return cmdInstall(values);
    case 'sync':
      return cmdInstall(values, { sync: true });
    case 'verify':
      return cmdVerify(values);
    case 'list':
      return cmdList(values);
    case 'status':
      return cmdStatus(values);
    case 'fold':
      return cmdFold(values);
    case 'doctor':
      return cmdDoctor(values);
    case 'rollback':
      return cmdRollback(values);
    case 'backups':
      return cmdBackups(sub);
    case 'remote':
      return cmdRemote(sub, values);
    case 'auth-helper':
      return cmdAuthHelper(values);
    case 'bridge':
      return cmdBridge(values);
    default:
      throw new CliError(EXIT.usage, `Unknown command ${safeName(command)}\n\n${USAGE}`);
  }
}

main(process.argv.slice(2))
  .then((result) => {
    if (!result.raw && ui.json) {
      const { exitCode, ...rest } = result;
      process.stdout.write(`${redactText(JSON.stringify({ ok: exitCode === EXIT.ok, exitCode, ...rest }))}\n`);
    }
    process.exitCode = result.exitCode;
    // The bridge may hold idle sockets open; leave once stdout has drained.
    if (result.exit) process.stdout.write('', () => process.exit(result.exitCode));
  })
  .catch((error) => {
    const code = error instanceof CliError ? error.code : EXIT.error;
    const message = redactText(
      error instanceof CliError ? error.message : `Unexpected error: ${error?.message ?? error}`,
    );
    if (ui.json) process.stdout.write(`${JSON.stringify({ ok: false, exitCode: code, error: message })}\n`);
    else process.stderr.write(`agentsea-mcp: ${message}\n`);
    process.exitCode = code;
  });
