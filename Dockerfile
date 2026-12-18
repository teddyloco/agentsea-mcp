# syntax=docker/dockerfile:1.7
# AgentSea MCP Gateway — Multi-Stage Non-Root Production Image (Apache-2.0)

FROM node:22-alpine AS builder
WORKDIR /app

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/package.json
COPY packages/console/package.json packages/console/package.json
COPY apps/node/package.json apps/node/package.json

# Align ephemeral workspace importer when .dockerignore omits test/
RUN mkdir -p test/conformance && \
    printf '{"name":"@agentsea/mcp-conformance","version":"1.0.0","private":true,"type":"module","devDependencies":{"@agentsea/mcp-gateway":"workspace:*","@agentsea/mcp-gateway-node":"workspace:*"}}\n' > test/conformance/package.json

RUN pnpm install --frozen-lockfile

COPY packages/core packages/core
COPY packages/console packages/console
COPY apps/node apps/node

RUN pnpm --filter @agentsea/mcp-gateway build && \
    pnpm --filter @agentsea/mcp-console build && \
    pnpm --filter @agentsea/mcp-gateway-node build

FROM node:22-alpine AS prod-deps
WORKDIR /app

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/core/package.json packages/core/package.json
COPY packages/console/package.json packages/console/package.json
COPY apps/node/package.json apps/node/package.json

RUN mkdir -p test/conformance && \
    printf '{"name":"@agentsea/mcp-conformance","version":"1.0.0","private":true,"type":"module","devDependencies":{"@agentsea/mcp-gateway":"workspace:*","@agentsea/mcp-gateway-node":"workspace:*"}}\n' > test/conformance/package.json

RUN pnpm install --frozen-lockfile --prod

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    AUTH_MODE=personal \
    DATABASE_PATH=/app/data/gateway.db \
    ARTIFACTS_DIR=/app/data/artifacts \
    CONSOLE_ENABLED=true \
    CONSOLE_DIST_DIR=/app/packages/console/dist

COPY --from=prod-deps /app/package.json ./package.json
COPY --from=prod-deps /app/pnpm-workspace.yaml ./pnpm-workspace.yaml
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=prod-deps /app/packages/core/package.json ./packages/core/package.json
COPY --from=prod-deps /app/packages/core/node_modules ./packages/core/node_modules
COPY --from=prod-deps /app/packages/console/package.json ./packages/console/package.json
COPY --from=prod-deps /app/apps/node/package.json ./apps/node/package.json
COPY --from=prod-deps /app/apps/node/node_modules ./apps/node/node_modules

COPY --from=builder /app/packages/core/dist ./packages/core/dist
COPY --from=builder /app/packages/console/dist ./packages/console/dist
COPY --from=builder /app/apps/node/dist ./apps/node/dist

RUN mkdir -p /app/data/artifacts && chown -R node:node /app/data

USER node

VOLUME ["/app/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "apps/node/dist/index.js"]
