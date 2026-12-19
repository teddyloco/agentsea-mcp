# Quickstart: run your own gateway

Run the gateway with two personal tokens, connect an agent, and add an upstream MCP server whose tools
stay quarantined until you approve them. From your clone, with Node 22.13+, pnpm 9, openssl, curl.
Docker and TLS: [self-hosting guide](self-hosting.md).

## 1. Build and run

```bash
pnpm install --frozen-lockfile && pnpm --filter @agentsea-mcp/node build
export PORT=8787; export GW=http://127.0.0.1:$PORT
export PERSONAL_INVOKE_TOKEN=$(openssl rand -hex 32)  # agents use this one
export PERSONAL_ADMIN_TOKEN=$(openssl rand -hex 32)   # you use this one: upstreams, approvals
export DATA_ENCRYPTION_KEYS="{\"k1\":\"$(openssl rand -base64 32)\"}"  # seals upstream credentials
export MCP_RESOURCE_URL=$GW/mcp MODULES=gateway UPSTREAM_REQUIRE_TOOL_APPROVAL=true
node --disable-warning=ExperimentalWarning apps/node/dist/main.js &
AGENTSEA_MCP_TOKEN=$PERSONAL_INVOKE_TOKEN node scripts/smoke.mjs $GW/mcp
```

Keep the three secrets in a secret manager (without the keyring, sealed upstream credentials are lost).
State: `./data/agentsea-mcp.db`. Remote clients need a TLS proxy and `MCP_RESOURCE_URL=https://…/mcp`.

## 2. Connect an agent

```bash
printf '%s' "$PERSONAL_INVOKE_TOKEN" | node scripts/agentsea-mcp.mjs token set --token-stdin
node scripts/agentsea-mcp.mjs install --url $GW/mcp --dry-run   # the diff for every detected agent
node scripts/agentsea-mcp.mjs install --url $GW/mcp --yes       # or --agent claude,codex,omp,cursor,agy
node scripts/agentsea-mcp.mjs verify --url $GW/mcp
```

The token stays in `~/.config/agentsea/token`; agent configs only reference it. Details and every
command: [CLI guide](cli.md).

## 3. Register an upstream and approve its tools

```bash
curl -sS -X POST $GW/api/v1/connections -H "Authorization: Bearer $PERSONAL_ADMIN_TOKEN" \
  -H 'content-type: application/json' -d '{"name":"memory","url":"<UPSTREAM_MCP_URL>",
  "credential":{"type":"headers","headers":{"Authorization":"Bearer <UPSTREAM_TOKEN>"}}}'
curl -sS $GW/api/v1/connections/<CONNECTION_ID>/tools -H "Authorization: Bearer $PERSONAL_ADMIN_TOKEN"
curl -sS -X PATCH $GW/api/v1/connections/<CONNECTION_ID>/tools/<TOOL> \
  -H "Authorization: Bearer $PERSONAL_ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"approve":true,"fingerprint":"<FINGERPRINT>"}'
curl -sS -X POST $GW/api/v1/approvals/<APPROVAL_ID>/decision -H "Authorization: Bearer $PERSONAL_ADMIN_TOKEN" \
  -H 'content-type: application/json' -d '{"decision":"approved"}'
```

Every discovered tool starts quarantined; the invoke token cannot approve (`403`). Approve only
read-only tools you reviewed, with the fingerprint from the tool list (DeepSea Memory at
`<deepsea>/api/deepsea/mcp-rpc`: only `memory_recall`). Agents find them with `mcp_search_tools` and
run them with `mcp_call_tool`; when a call answers `approval_required`, decide it (last command) and
the agent repeats the call with `approvalId`. Upstreams on localhost or a private network also need
`UPSTREAM_ALLOW_PRIVATE_NETWORKS=true`, accepted only while `MCP_RESOURCE_URL` is loopback.

## 4. Rotate the tokens

```bash
kill %1  # or stop your service
export PERSONAL_INVOKE_TOKEN=$(openssl rand -hex 32) PERSONAL_ADMIN_TOKEN=$(openssl rand -hex 32)
node --disable-warning=ExperimentalWarning apps/node/dist/main.js &
```

Old tokens get `401` after the restart; give agents the new one with
`printf '%s' "$PERSONAL_INVOKE_TOKEN" | node scripts/agentsea-mcp.mjs token rotate --token-stdin --url $GW/mcp`.
Keep `DATA_ENCRYPTION_KEYS` unchanged.
