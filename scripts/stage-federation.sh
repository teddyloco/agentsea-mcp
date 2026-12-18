#!/usr/bin/env bash
# Reproduce the v2.1 federation proof on a throwaway STAGING gateway; production is never touched.
#
# Starts the built Node gateway on 127.0.0.1:8797 with its own database and random personal tokens,
# registers read-only MCP servers as upstreams, runs scripts/stage-federation.mjs and stops the
# instance. It is not secret-bearing: upstream tokens are read from env files (or from the
# BRAIN_TOKEN, AMON_TOKEN and MEMORY_TOKEN variables) at run time and only handed to the processes by
# environment.
#
# Usage (from a clone whose apps/node is built: pnpm --filter @agentsea-mcp/node build):
#   scripts/stage-federation.sh                          # company brain + Amon media
#   STAGE_UPSTREAMS=MEMORY scripts/stage-federation.sh   # DeepSea Memory only
#
# Settings (defaults are the vps-cloud layout; override per variable):
#   STAGE_UPSTREAMS upstreams to prove, any of BRAIN AMON MEMORY  default "BRAIN AMON"
#   STAGE_DIR       state directory (database, log, tokens)   default <repo>/data/stage-federation (gitignored)
#   STAGE_PORT      loopback port                              default 8797
#   STAGE_RUN_AS    uid:gid to drop to when started as root    default 1500:1500
#   BRAIN_URL       default http://127.0.0.1:3113/mcp          BRAIN_ENV_FILE + BRAIN_ENV_KEY (or BRAIN_TOKEN)
#   AMON_URL        default http://127.0.0.1:3133/mcp          AMON_ENV_FILE + AMON_ENV_KEY (or AMON_TOKEN)
#   MEMORY_URL      a DeepSea Memory MCP endpoint (<deepsea>/api/deepsea/mcp-rpc) with MEMORY_TOKEN and
#                   MEMORY_SCOPE. Unset: a throwaway DeepSea instance is started from DEEPSEA_DIR
#                   (default /srv/deepsea-memory-js/mvp) on 127.0.0.1:MEMORY_PORT (default 8798) with
#                   its own database, key and token, seeded with one memory, and deleted at the end.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
port=${STAGE_PORT:-8797}
dir=${STAGE_DIR:-$root/data/stage-federation}
dist=$root/apps/node/dist/main.js
upstreams=${STAGE_UPSTREAMS:-BRAIN AMON}
[ -f "$dist" ] || { echo "apps/node is not built: pnpm --filter @agentsea-mcp/node build" >&2; exit 2; }

has() { case " ${upstreams//,/ } " in *" $1 "*) return 0 ;; esac; return 1; }
in_use() { ss -ltn "sport = :$1" 2>/dev/null | grep -q LISTEN; }

# Read one KEY=value from an env file without sourcing it or exporting its other variables.
env_value() {
  [ -r "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

if has BRAIN; then
  BRAIN_TOKEN=${BRAIN_TOKEN:-$(env_value "${BRAIN_ENV_FILE:-/srv/teddy-company/shared/company-brain.env}" "${BRAIN_ENV_KEY:-COMPANY_BRAIN_MCP_AUTH_TOKEN}")}
  [ -n "$BRAIN_TOKEN" ] || { echo "BRAIN_TOKEN is not set and BRAIN_ENV_FILE has no ${BRAIN_ENV_KEY:-COMPANY_BRAIN_MCP_AUTH_TOKEN}" >&2; exit 2; }
  export BRAIN_NAME=company-brain BRAIN_URL=${BRAIN_URL:-http://127.0.0.1:3113/mcp} BRAIN_TOKEN \
    BRAIN_PROBE_TOOL=company_context_code_mode BRAIN_PROBE_ARGS='{"operations":[{"op":"catalog","scope":"roles"}]}' \
    BRAIN_REFUSED_TOOLS=company_graph_query
fi
if has AMON; then
  AMON_TOKEN=${AMON_TOKEN:-$(env_value "${AMON_ENV_FILE:-/srv/agents/amon/runtime/secrets/amon-media.env}" "${AMON_ENV_KEY:-MCP_AUTH_TOKEN}")}
  [ -n "$AMON_TOKEN" ] || { echo "AMON_TOKEN is not set and AMON_ENV_FILE has no ${AMON_ENV_KEY:-MCP_AUTH_TOKEN}" >&2; exit 2; }
  export AMON_NAME=amon-media AMON_URL=${AMON_URL:-http://127.0.0.1:3133/mcp} AMON_TOKEN \
    AMON_PROBE_TOOL=media_route AMON_PROBE_ARGS='{"text":"stage federation probe"}' \
    AMON_REFUSED_TOOLS=media_probe
fi
memory_port=${MEMORY_PORT:-8798}
memory_marker='AgentSea staging probe: the gateway federates DeepSea Memory read-only'
deepsea=${DEEPSEA_DIR:-/srv/deepsea-memory-js/mvp}/bin/deepsea.mjs
if has MEMORY && [ -z "${MEMORY_URL:-}" ]; then
  [ -f "$deepsea" ] || { echo "DeepSea Memory not found at $deepsea: set DEEPSEA_DIR, or MEMORY_URL and MEMORY_TOKEN" >&2; exit 2; }
  ! in_use "$memory_port" || { echo "port $memory_port is already in use" >&2; exit 2; }
elif has MEMORY; then
  [ -n "${MEMORY_TOKEN:-}" ] && [ -n "${MEMORY_SCOPE:-}" ] || { echo "MEMORY_URL needs MEMORY_TOKEN and MEMORY_SCOPE" >&2; exit 2; }
fi

if in_use "$port"; then
  echo "port $port is already in use" >&2
  exit 2
fi

mkdir -p "$dir"
chmod 700 "$dir"
rm -f "$dir"/gateway.db "$dir"/gateway.db-wal "$dir"/gateway.db-shm
launch=()
if [ "$(id -u)" = 0 ]; then
  ids=${STAGE_RUN_AS:-1500:1500}
  chown "${ids%%:*}:${ids##*:}" "$dir"
  launch=(setpriv --reuid="${ids%%:*}" --regid="${ids##*:}" --clear-groups)
fi

invoke=$(openssl rand -hex 32)
admin=$(openssl rand -hex 32)
keyring="{\"stage\":\"$(openssl rand -base64 32)\"}"
pid=
memory_pid=
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
  rm -f "$dir"/gateway.db "$dir"/gateway.db-wal "$dir"/gateway.db-shm
  echo "staging gateway stopped"
  if [ -n "$memory_pid" ]; then
    kill "$memory_pid" 2>/dev/null && wait "$memory_pid" 2>/dev/null || true
    rm -rf "$dir/deepsea"
    echo "throwaway DeepSea Memory stopped and deleted"
  fi
}
trap cleanup EXIT

# Wait until $1 answers on /healthz while process $2 is alive.
await_health() {
  for _ in $(seq 1 50); do
    curl -fsS "$1/healthz" >/dev/null 2>&1 && return 0
    kill -0 "$2" 2>/dev/null || { echo "$3 exited early; see $4" >&2; exit 1; }
    sleep 0.2
  done
  echo "$3 did not become healthy; see $4" >&2
  exit 1
}

if has MEMORY && [ -z "${MEMORY_URL:-}" ]; then
  MEMORY_TOKEN=$(openssl rand -hex 32)
  MEMORY_SCOPE=stage
  mkdir -p "$dir/deepsea"
  chmod 700 "$dir/deepsea"
  if [ "$(id -u)" = 0 ]; then chown "${ids%%:*}:${ids##*:}" "$dir/deepsea"; fi
  env -i PATH="$PATH" \
    DEEPSEA_ENCRYPTION_KEY="$(openssl rand -hex 32)" DEEPSEA_BEARER_TOKEN="$MEMORY_TOKEN" \
    DEEPSEA_PRINCIPAL_ID=stage-owner DEEPSEA_SCOPES="$MEMORY_SCOPE" \
    "${launch[@]}" node --disable-warning=ExperimentalWarning "$deepsea" serve \
    --host 127.0.0.1 --port "$memory_port" --db "$dir/deepsea/deepsea.sqlite" >"$dir/deepsea.log" 2>&1 &
  memory_pid=$!
  await_health "http://127.0.0.1:$memory_port" "$memory_pid" "DeepSea Memory" "$dir/deepsea.log"
  # Seed one memory over DeepSea's own HTTP API (the gateway never gets a write tool approved).
  printf 'Authorization: Bearer %s\n' "$MEMORY_TOKEN" |
    curl -fsS -o /dev/null -H @- -H 'content-type: application/json' \
      --data "{\"scopeId\":\"$MEMORY_SCOPE\",\"sourceId\":\"stage-probe\",\"content\":\"$memory_marker.\"}" \
      "http://127.0.0.1:$memory_port/api/deepsea/sources/ingest"
  MEMORY_URL=http://127.0.0.1:$memory_port/api/deepsea/mcp-rpc
  echo "throwaway DeepSea Memory on 127.0.0.1:$memory_port, one memory seeded"
fi
if has MEMORY; then
  export MEMORY_NAME=deepsea-memory MEMORY_URL MEMORY_TOKEN MEMORY_PROBE_TOOL=memory_recall \
    MEMORY_PROBE_ARGS="{\"scopeId\":\"$MEMORY_SCOPE\",\"query\":\"gateway federates DeepSea Memory\"}" \
    MEMORY_REFUSED_TOOLS=memory_ingest,memory_append,memory_retract,memory_vault_write,memory_scope_settings
  if [ -n "$memory_pid" ]; then export MEMORY_PROBE_EXPECT="$memory_marker"; fi
fi

env -i PATH="$PATH" \
  PORT="$port" AGENTSEA_MCP_HOST=127.0.0.1 MCP_RESOURCE_URL="http://127.0.0.1:$port/mcp" \
  AUTH_MODE=required MODULES=gateway DEPLOY_ENV=staging \
  DATABASE_PATH="$dir/gateway.db" DATA_ENCRYPTION_KEYS="$keyring" \
  PERSONAL_INVOKE_TOKEN="$invoke" PERSONAL_ADMIN_TOKEN="$admin" \
  UPSTREAM_REQUIRE_TOOL_APPROVAL=true UPSTREAM_ALLOW_PRIVATE_NETWORKS=true \
  "${launch[@]}" node --disable-warning=ExperimentalWarning "$dist" >"$dir/gateway.log" 2>&1 &
pid=$!
await_health "http://127.0.0.1:$port" "$pid" "gateway" "$dir/gateway.log"
echo "staging gateway: $(curl -fsS "http://127.0.0.1:$port/healthz")"

STAGE_URL="http://127.0.0.1:$port" STAGE_INVOKE_TOKEN="$invoke" STAGE_ADMIN_TOKEN="$admin" \
STAGE_UPSTREAMS="$upstreams" \
  node "$root/scripts/stage-federation.mjs"
