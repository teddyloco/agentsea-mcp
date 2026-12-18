#!/usr/bin/env bash
# Reproduce the v2.1 federation proof on a throwaway STAGING gateway; production is never touched.
#
# Starts the built Node gateway on 127.0.0.1:8797 with its own database and random personal tokens,
# registers two read-only internal MCP servers as upstreams, runs scripts/stage-federation.mjs and
# stops the instance. It is not secret-bearing: upstream tokens are read from env files (or from the
# BRAIN_TOKEN and AMON_TOKEN variables) at run time and only handed to the processes by environment.
#
# Usage (from a clone whose apps/node is built: pnpm --filter @agentsea-mcp/node build):
#   scripts/stage-federation.sh
#
# Settings (defaults are the vps-cloud layout; override per variable):
#   STAGE_DIR       state directory (database, log, tokens)   default <repo>/data/stage-federation (gitignored)
#   STAGE_PORT      loopback port                              default 8797
#   STAGE_RUN_AS    uid:gid to drop to when started as root    default 1500:1500
#   BRAIN_URL       default http://127.0.0.1:3113/mcp          BRAIN_ENV_FILE + BRAIN_ENV_KEY (or BRAIN_TOKEN)
#   AMON_URL        default http://127.0.0.1:3133/mcp          AMON_ENV_FILE + AMON_ENV_KEY (or AMON_TOKEN)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
port=${STAGE_PORT:-8797}
dir=${STAGE_DIR:-$root/data/stage-federation}
dist=$root/apps/node/dist/main.js
[ -f "$dist" ] || { echo "apps/node is not built: pnpm --filter @agentsea-mcp/node build" >&2; exit 2; }

# Read one KEY=value from an env file without sourcing it or exporting its other variables.
env_value() {
  [ -r "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}
BRAIN_TOKEN=${BRAIN_TOKEN:-$(env_value "${BRAIN_ENV_FILE:-/srv/teddy-company/shared/company-brain.env}" "${BRAIN_ENV_KEY:-COMPANY_BRAIN_MCP_AUTH_TOKEN}")}
AMON_TOKEN=${AMON_TOKEN:-$(env_value "${AMON_ENV_FILE:-/srv/agents/amon/runtime/secrets/amon-media.env}" "${AMON_ENV_KEY:-MCP_AUTH_TOKEN}")}
[ -n "$BRAIN_TOKEN" ] || { echo "BRAIN_TOKEN is not set and BRAIN_ENV_FILE has no ${BRAIN_ENV_KEY:-COMPANY_BRAIN_MCP_AUTH_TOKEN}" >&2; exit 2; }
[ -n "$AMON_TOKEN" ] || { echo "AMON_TOKEN is not set and AMON_ENV_FILE has no ${AMON_ENV_KEY:-MCP_AUTH_TOKEN}" >&2; exit 2; }

if ss -ltn "sport = :$port" 2>/dev/null | grep -q LISTEN; then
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
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
  rm -f "$dir"/gateway.db "$dir"/gateway.db-wal "$dir"/gateway.db-shm
  echo "staging gateway stopped"
}
trap cleanup EXIT

env -i PATH="$PATH" \
  PORT="$port" AGENTSEA_MCP_HOST=127.0.0.1 MCP_RESOURCE_URL="http://127.0.0.1:$port/mcp" \
  AUTH_MODE=required MODULES=gateway DEPLOY_ENV=staging \
  DATABASE_PATH="$dir/gateway.db" DATA_ENCRYPTION_KEYS="$keyring" \
  PERSONAL_INVOKE_TOKEN="$invoke" PERSONAL_ADMIN_TOKEN="$admin" \
  UPSTREAM_REQUIRE_TOOL_APPROVAL=true UPSTREAM_ALLOW_PRIVATE_NETWORKS=true \
  "${launch[@]}" node --disable-warning=ExperimentalWarning "$dist" >"$dir/gateway.log" 2>&1 &
pid=$!

for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break
  kill -0 "$pid" 2>/dev/null || { echo "gateway exited early; see $dir/gateway.log" >&2; exit 1; }
  sleep 0.2
done
echo "staging gateway: $(curl -fsS "http://127.0.0.1:$port/healthz")"

STAGE_URL="http://127.0.0.1:$port" STAGE_INVOKE_TOKEN="$invoke" STAGE_ADMIN_TOKEN="$admin" \
BRAIN_URL="${BRAIN_URL:-http://127.0.0.1:3113/mcp}" BRAIN_TOKEN="$BRAIN_TOKEN" \
BRAIN_PROBE_TOOL=company_context_code_mode BRAIN_PROBE_ARGS='{"operations":[{"op":"catalog","scope":"roles"}]}' \
BRAIN_REFUSED_TOOL=company_graph_query \
AMON_URL="${AMON_URL:-http://127.0.0.1:3133/mcp}" AMON_TOKEN="$AMON_TOKEN" \
AMON_PROBE_TOOL=media_route AMON_PROBE_ARGS='{"text":"stage federation probe"}' \
AMON_REFUSED_TOOL=media_probe \
  node "$root/scripts/stage-federation.mjs"
