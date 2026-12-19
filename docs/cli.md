# agentsea-mcp CLI

`scripts/agentsea-mcp.mjs` connects coding agents to an AgentSea MCP Gateway (Streamable HTTP,
bearer personal access token) and keeps them connected. One file, Node 22.13+, no dependencies.
From a clone run `node scripts/agentsea-mcp.mjs`, or `npm link` once to get `agentsea-mcp` (the
root `package.json` declares the bin). After an install, `~/.config/agentsea/bin/agentsea-mcp` is a
stable copy that agent configs call, so they never depend on the clone or the working directory.

```bash
agentsea-mcp token set                       # hidden prompt; or --token-stdin / --token-file FILE
agentsea-mcp install --dry-run               # show the diff for every detected agent, write nothing
agentsea-mcp install --yes                   # plan -> backup -> atomic write -> verify -> auto-rollback
agentsea-mcp verify --transport both --repeat 5
agentsea-mcp doctor                          # read-only: permissions, leaked tokens, env, /healthz
```

Global flags: `--json`, `--dry-run`, `--yes`, `--url` (default `https://mcp.agentsea.space/mcp`),
`--name` (default `agentsea`). Exit codes: 0 ok, 1 error, 2 usage, 3 verify failed, 4 conflict,
5 not found.

## Where the token lives

Only in `~/.config/agentsea/token` (directory `700`, file `600`). There is no `--token` flag, it is
never printed, and `--json` output is redacted. `token rotate` checks the new token with an MCP
`initialize` before it atomically replaces the old one. Agent configs hold an indirection, never the
token: Claude Code `headersHelper` (the shim prints the header; `sh` only, no Node start-up), Codex
`bearer_token_env_var = "AGENTSEA_MCP_TOKEN"` filled by a marked block in `~/.zshenv` (plus
`~/.profile` and `~/.bash_profile` when present, `~/.profile` when zsh is missing) that reads the
file, omp an `Authorization: "!<shim> auth-helper --format bearer"` command, and Cursor and
Antigravity (`agy`) a stdio `bridge` that reads the token file for every request.

The Codex block exports `AGENTSEA_MCP_TOKEN` from the shell startup files above, so every process
started from such a shell inherits the token, not only Codex. Codex has no per-server command
helper, so this is the cost of keeping the token out of `config.toml`. If that is not acceptable,
use another agent, or remove the marked block and start Codex through your own wrapper that exports
the variable for that one process. Backups under `~/.config/agentsea/backups/` hold the original
bytes of every file the CLI changed (mode `600`), including any secret that file already contained;
`doctor` lists them, and you can delete a run once you no longer need to roll back to it.

| Agent  | File                                               | Auth                        |
| ------ | -------------------------------------------------- | --------------------------- |
| claude | `claude mcp add-json -s user`, or `~/.claude.json` | `headersHelper`             |
| codex  | `~/.codex/config.toml` (only its block)            | env var from the token file |
| omp    | `~/.omp/agent/mcp.json`                            | `!command` header           |
| cursor | `~/.cursor/mcp.json`                               | stdio bridge                |
| agy    | `~/.gemini/antigravity-cli/mcp_config.json`        | stdio bridge                |

When `CLAUDE_CONFIG_DIR` is set, the claude file is `$CLAUDE_CONFIG_DIR/.claude.json`, as Claude Code reads it.

## Commands

- `install [--agent a,b|detected|all] [--replace] [--no-verify]` edits one entry and keeps every
  other byte (JSONC comments, other servers, TOML tables). It is idempotent, refuses an entry of the
  same name that points elsewhere unless `--replace` (exit 4), backs files up to
  `~/.config/agentsea/backups/<run>/` with a SHA-256 manifest, and restores them if verification fails.
  If a write fails part-way (for example `claude mcp add-json`), every file already touched in that
  run is restored, the backup run id is printed and the exit code is non-zero. In a Codex block only
  `url`, `bearer_token_env_var` and the auth keys are rewritten; other keys such as
  `startup_timeout_sec` and `tool_timeout_sec` stay. Keys and tables that a streamable HTTP server
  must not have (`command`, `args`, `env`, `env_vars`, `cwd`, `enabled`, `[mcp_servers.agentsea.env]`,
  `http_headers`, `env_http_headers`) are dropped, because Codex rejects the whole file otherwise.
  `--dry-run` shows the diff with every
  string value, comment and multi-line string masked except the strings the CLI writes itself.
- `sync` restores the canonical entry on every detected agent. `rollback [--last|--run ID]` and
  `backups list` work on the backup runs; a file changed since the run is reported, not overwritten.
- `verify [--agent ..|--url U] [--transport http|stdio|both] [--repeat N] [--timeout 10s]` gets the
  auth the way the agent does (runs the helper, the `!` command, reads the env in a login shell,
  spawns the bridge), then `initialize`, `notifications/initialized` and `tools/list` (all pages,
  JSON or SSE). It reports `initialize_ms`, `tools_list_ms` p50/max, tool count and schema bytes,
  checks that a request without a token gets `401` with `WWW-Authenticate`, and classifies failures
  as `auth_401`, `env_missing`, `tls`, `timeout`, `zero_tools`, `protocol_mismatch` or `unreachable`.
  The URL in the agent's entry must equal `--url` (default gateway) or the token is not sent and the
  result is `url_mismatch`; a probe without a token that fails at the network level is
  `negative_probe_failed`, not `auth_not_enforced`.
- `list` / `status` show every configured server as `agentsea`, `drift`, `folded`, `duplicate` or
  `local-only`, without URLs, headers or credential-shaped names.
- `fold [--only a,b] [--resolve-env] --manage-token-stdin` moves remote HTTP servers found in the
  agents into the gateway with `POST /api/v1/connections/import/preview` then `/apply`, 20 per batch,
  deduplicated by URL. It needs a one-time `mcp:manage` token, never stored; `${VAR}` values are sent
  only with `--resolve-env`; stdio servers stay local and untouched. Nothing is pruned. It previews
  every batch and prints the result before it asks (`--yes` skips only the question), keeps
  `type: "sse"` as it is, and `--dry-run` contacts nothing: it lists what would be imported.
- `remote install|verify|doctor --ssh HOST [--as USER] [--docker-exec CONTAINER]` copies the script
  to the target user's `~/.local/bin` and runs it there; the token travels on ssh stdin only
  (from the stored token, `--token-stdin` or `--token-file`). `HOST`, `USER` and `CONTAINER` must
  not start with `-`. `--dry-run` copies and runs nothing.

## Compared with `ak mcp` and `add-mcp`

|                                | agentsea-mcp                                                   | `ak mcp` (AgentKit)                      | `add-mcp`                                     |
| ------------------------------ | -------------------------------------------------------------- | ---------------------------------------- | --------------------------------------------- |
| Agents                         | claude, codex, omp, cursor, agy                                | Claude-style JSON; Codex mirror (`link`) | many                                          |
| Token in config files          | never (helper, env, bridge)                                    | entry as given                           | header as given, `${VAR}` or a bearer env var |
| Backup, atomic write, rollback | SHA-256 manifest; auto-rollback on failed verify               | not documented                           | not documented                                |
| Verify                         | auth as the agent gets it, both transports, 401 check, latency | starts stdio servers                     | no                                            |
| Leaked-token scan              | `doctor` (fingerprints, backups too)                           | no                                       | no                                            |
| Move servers into a gateway    | `fold` (preview, apply)                                        | no                                       | no (`sync` unifies names)                     |
| Remote machines                | `remote` over ssh, sudo, docker exec                           | no                                       | no                                            |

Compiled from their public docs (December 2026); they target many servers, this CLI one gateway.
