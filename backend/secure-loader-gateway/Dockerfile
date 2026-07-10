FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile

FROM node:22-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN corepack enable && pnpm run build && pnpm prune --prod

FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -S rageauth && adduser -S rageauth -G rageauth
COPY --from=build --chown=rageauth:rageauth /app/dist ./dist
COPY --from=build --chown=rageauth:rageauth /app/node_modules ./node_modules
COPY --from=build --chown=rageauth:rageauth /app/package.json ./package.json
USER rageauth
EXPOSE 3000
CMD ["node", "dist/index.js"]
