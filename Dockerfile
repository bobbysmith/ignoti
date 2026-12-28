FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
# Node 25+ images no longer ship corepack. It checks the pnpm hash in packageManager.
RUN npm install -g corepack@0.37.0 && corepack enable

FROM base AS builder
WORKDIR /build

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/server/package.json ./packages/server/

RUN pnpm install --frozen-lockfile

COPY packages/shared ./packages/shared
COPY packages/server ./packages/server

RUN pnpm --filter @ignoti/shared build
RUN pnpm --filter @ignoti/server build

RUN pnpm --filter @ignoti/server deploy --prod --legacy /app

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runner
WORKDIR /app

RUN addgroup -S ignoti && adduser -S ignoti -G ignoti

COPY --from=builder --chown=ignoti:ignoti /app ./
COPY --from=builder --chown=ignoti:ignoti /build/packages/server/src/db/migrations ./dist/db/migrations

USER ignoti

EXPOSE 8787
ENV NODE_ENV=production

CMD ["sh", "-c", "node dist/db/migrate.js && node dist/index.js"]
