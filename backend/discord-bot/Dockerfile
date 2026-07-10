FROM node:22-alpine AS build
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN pnpm run build && pnpm prune --prod

FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN addgroup -S rageauth && adduser -S -G rageauth rageauth
COPY --from=build --chown=rageauth:rageauth /app/package.json ./
COPY --from=build --chown=rageauth:rageauth /app/node_modules ./node_modules
COPY --from=build --chown=rageauth:rageauth /app/dist ./dist
USER rageauth
EXPOSE 3000
CMD ["node", "dist/index.js"]
