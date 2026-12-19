# Self-host with Node or Docker

`apps/node` serves the same gateway as the Worker on Node 22.13+, including SkillX packages, with
gateway state in a SQLite file (`node:sqlite`, no native modules). It reads the variables in the
[configuration reference](configuration.md) from the environment, plus:

| Variable                    | Meaning                                                                                                             |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `PORT`                      | Listen port, default `8787`                                                                                         |
| `AGENTSEA_MCP_HOST`         | Bind address, default `127.0.0.1` (the Docker image sets `0.0.0.0`). The generic `HOST` variable is ignored         |
| `DATABASE_PATH`             | SQLite file, default `./data/agentsea-mcp.db` relative to the working directory (`/data/agentsea-mcp.db` in Docker) |
| `ARTIFACTS_DIR`             | Directory for artifact bytes, created owner-only; unset leaves artifacts unavailable                                |
| `DATA_ENCRYPTION_KEYS_FILE` | File holding the `DATA_ENCRYPTION_KEYS` keyring, e.g. a Docker secret; set this or `DATA_ENCRYPTION_KEYS`, not both |

Empty variables count as unset. A non-loopback bind address prints a warning on stderr, and
`AUTH_MODE=disabled` refuses to start on one, because the `Host` header that the loopback rule
relies on is client-controlled; the Docker image therefore does not support `AUTH_MODE=disabled`.
The data directory is created owner-only (`0700`) and the database with its `-wal` and `-shm` files
is owner-only (`0600`); an existing database file is tightened on start.

To have the AgentSea authorization server issue tokens for a self-hosted instance, register its
`/mcp` URL in your AgentSea account (`POST /api/account/oauth/gateway-instances` on the
authorization server) and set `GATEWAY_VERIFICATION_TOKENS` to the `verificationToken` it answers;
the instance then serves the proof itself, and a reverse proxy in front of it must forward
`/.well-known/agentsea-mcp-gateway`. Keep the token configured while the registration should last
([auth contract](auth-contract.md#self-hosted-registration-proof)).

A single-owner instance can skip OAuth and use static bearer tokens: set `PERSONAL_INVOKE_TOKEN`
(or its alias `PERSONAL_ACCESS_TOKEN`) for agents, optionally `PERSONAL_INVOKE_TOKENS` (up to 16
more invoke tokens, comma separated, for example one per machine so each can be revoked alone) and
`PERSONAL_ADMIN_TOKEN` for management, each
random and at least 32 bytes (`openssl rand -hex 32`; repeated or low-entropy values stop startup),
and leave `OAUTH_ISSUER` unset. That PAT-only mode refuses `CONSOLE_ENABLED`, `KIT_SKILLS_ENABLED`
and `EMA_ENABLED`. Rotate a token by setting a new value and restarting: the old one stops working
immediately. To [rotate an invoke token without a gap](auth-contract.md#personal-bearer-tokens-pat-only),
add the new value to `PERSONAL_INVOKE_TOKENS` and restart. Switch clients to the new token, then
remove the old value and restart again.

With Docker Compose, recreate the container after each edit to `.env` by running
`docker compose up -d --force-recreate agentsea-mcp`. The `docker compose restart` command
keeps the old environment.

For the AgentSea module (`AGENTSEA_MODULE_ENABLED=true`) add `AGENTSEA_LEASE_HMAC_KEY`
(32+ bytes; `hex:` or `base64:` prefix to decode, else UTF-8), optionally `AGS_SHIELD_URL`, and, to
read the instance-wide Shield status, `OBSERVABILITY_ENABLED=true` with
`OBSERVABILITY_OPERATOR_SUBJECTS` naming the owner subject (`GATEWAY_OWNER_SUBJECT`, or
`agentsea:personal`). `GET /llms.txt` is always public and lists the endpoint, auth methods, tool
names and client snippets, never a secret.

> **Upgrade note: `AGENTSEA_LEASE_HMAC_KEY` encoding.** The key is no longer sniffed: only a
> `hex:` or `base64:` prefix decodes it, and any other value is used as its UTF-8 bytes. If your key
> is an unprefixed hex or base64 string (for example from `openssl rand -hex 32` or
> `openssl rand -base64 32`), set it as `hex:<value>` or `base64:<value>` before upgrading, so the
> gateway keeps signing with the same key bytes. Without the prefix the key bytes change, and every
> skill lease issued before the upgrade stops verifying (agents must request a new lease).

A personal instance should set `GATEWAY_OWNER_SUBJECT` to its owner's AgentSea user id, and keep
`AUTH_MODE=required`. Without it, the instance accepts any valid token the authorization server
issues for its audience, so whoever later controls that audience registration could have tokens
issued for another account. With it, a token for any other subject, or a service client token not
owned by that user (a team-owned client included), is refused with the same `401 invalid_token`
challenge as an expired or forged token, and the instance logs the fixed line `owner pin refused a
token` (no subject or token data). A client acting on the owner's behalf still works, because its
token's `sub` is the owner. A service client owned by the user also passes, but it still acts as
its own principal, keyed by its client id, not as the user; the authorization server currently
issues service tokens only for the hosted gateway audience, so on a self-hosted instance that path
is for future use. `GET /api/v1/capabilities` (and `server_info`) report `auth.ownerPinned`, never
the id itself. Leave the setting unset only for a deployment that deliberately serves several
accounts.

To find your user id, sign in from an MCP host while the instance is still unpinned and call
`server_info`: `principal.subject` is the `sub` of your access token. You can also decode the `sub`
claim of your AgentSea access token. It is a lowercase UUID; a value of another shape logs a startup
warning, and a value with whitespace inside stops startup with a configuration error.

The pin applies only to presented tokens. With `AUTH_MODE=optional` a refused caller can still use
the anonymous, public capabilities, and with `AUTH_MODE=disabled` the pin has no effect (startup
logs a warning). Pinning an instance that other subjects already used does not remove their data:
their connections, catalogs, policies and audit rows stay in the database, and their enabled
connections are still refreshed on schedule. Have each of them delete their connections with
`DELETE /api/v1/connections/{id}` (or disable them) before you set the pin; afterwards their tokens
are refused, so the remaining rows can only be removed from the database directly.

With `MODULES=gateway`, upstream requests pass the same SSRF checks as on Workers, and Node also pins
each connection: a connect-time DNS lookup refuses any address outside that policy, so a hostname
cannot pass the DNS check with a public address and then connect to a private, link-local or cloud
metadata one. SkillX registry requests, MCP Events webhooks and artifact pulls are pinned the same way, always
refusing private addresses even with `UPSTREAM_ALLOW_PRIVATE_NETWORKS=true`; the token key-set and DNS-over-HTTPS
requests, whose targets the operator sets, are not. Network egress rules that deny RFC 1918,
link-local and metadata ranges are still good defense in depth for the container. Expired audit events and rate limit counters are purged at
start and every 15 minutes; a failed run is logged by error name and retried on the next tick.

`SIGTERM` or `SIGINT` stops accepting connections and lets in-flight requests finish for up to 8
seconds, then closes the remaining connections. Handlers still running after that get up to 5 more
seconds to finish their state and audit writes before the database closes; if one is still running
then, the server logs a warning and its audit row can be lost. `/healthz` answers as on the Worker.

```bash
pnpm --filter @agentsea-mcp/node build
MCP_RESOURCE_URL=http://127.0.0.1:8787/mcp OAUTH_ISSUER=https://agentsea.space AUTH_MODE=disabled \
  pnpm --filter @agentsea-mcp/node start
```

This command runs in `apps/node`, so the database lands in `apps/node/data/`, which git and the
Docker build context ignore.

With Docker, `docker compose up -d --build` builds a non-root image from the pinned `Dockerfile` and
publishes the port on `127.0.0.1` only, with the database on the `agentsea-mcp-data` volume. Put
your settings in a `.env` file next to `compose.yaml` and never commit it: Compose passes every
variable in it to the container (Docker Compose 2.24+ for the optional `env_file`).
`AGENTSEA_MCP_PORT` is the only port setting in Docker: it changes the published port and the
default `MCP_RESOURCE_URL` with it, while compose pins `PORT`, `AGENTSEA_MCP_HOST` and
`DATABASE_PATH` inside the container so a `.env` value cannot break the port mapping or the health
check. To keep the keyring out of `docker inspect`, mount it as a Docker secret and set
`DATA_ENCRYPTION_KEYS_FILE=/run/secrets/<name>` instead of `DATA_ENCRYPTION_KEYS`. A secret with a
`file:` source keeps its host owner and mode, so make the file readable by UID 1000 (the image's
`node` user), for example `chown 1000 agentsea-mcp-keys.json && chmod 0400 agentsea-mcp-keys.json`;
otherwise startup fails with `DATA_ENCRYPTION_KEYS_FILE could not be read (EACCES)`. To serve remote clients,
put a TLS reverse proxy in front, set `MCP_RESOURCE_URL` to the public `https` URL it serves (the
OAuth audience) and keep the proxy's `Host` header. Back up the volume together with
`DATA_ENCRYPTION_KEYS`: sealed upstream credentials cannot be read without the keyring.

## Federation proof on a throwaway staging instance

`scripts/stage-federation.sh` shows, without touching a running gateway, that federated tools stay
quarantined until a person approves them. It starts the built Node gateway on `127.0.0.1:8797`
(`pnpm --filter @agentsea-mcp/node build` first) with a fresh database, random personal tokens,
`UPSTREAM_REQUIRE_TOOL_APPROVAL=true` and `UPSTREAM_ALLOW_PRIVATE_NETWORKS=true` (allowed because
`MCP_RESOURCE_URL` is loopback), registers read-only MCP servers as upstreams, and then checks
through `/mcp` that discovered tools are held, that the invoke token cannot approve, that an approved
read-only tool runs through `mcp_call_tool` and that tools nobody approved are refused. It stops the
instance and deletes the database when it ends.

`STAGE_UPSTREAMS` picks the upstreams (any of `BRAIN AMON MEMORY`, default `BRAIN AMON`). Their URLs
and tokens are yours to supply: set `BRAIN_URL` and `AMON_URL`, and either `BRAIN_TOKEN` and
`AMON_TOKEN` or the `BRAIN_ENV_FILE` and `AMON_ENV_FILE` paths (with `BRAIN_ENV_KEY` and
`AMON_ENV_KEY` naming the variable inside each file). `MEMORY` is DeepSea Memory, whose MCP endpoint
is `POST <deepsea>/api/deepsea/mcp-rpc`: set `MEMORY_URL`, `MEMORY_TOKEN` and `MEMORY_SCOPE`, or leave
`MEMORY_URL` unset to start a throwaway DeepSea instance from `DEEPSEA_DIR` with its own database,
key and token, seeded with one memory and deleted at the end. Only `memory_recall` is approved; the
write and delete tools (`memory_ingest`, `memory_append`, `memory_retract`, `memory_vault_write`,
`memory_scope_settings`) must stay refused. Nothing is written to the repository and no token is
printed. The probe and refused tool names are set in the script; edit them for other upstreams.
