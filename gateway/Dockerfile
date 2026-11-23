FROM node:22.23.1-alpine3.24@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2 AS deps
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack enable \
    && corepack prepare pnpm@11.9.0 --activate \
    && pnpm install --frozen-lockfile --ignore-scripts

FROM deps AS source
COPY . .

FROM source AS test
RUN test "$(find tests -type f -name '*.test.mjs' | wc -l)" -ge 20
CMD ["pnpm", "test"]

FROM source AS build
RUN pnpm run build && pnpm prune --prod

FROM node:22.23.1-alpine3.24@sha256:16e22a550f3863206a3f701448c45f7912c6896a62de43add43bb9c86130c3e2 AS runtime
ENV NODE_ENV=production \
    NODE_OPTIONS="--disable-proto=throw --unhandled-rejections=strict" \
    PORT=3000
WORKDIR /app
RUN addgroup -S -g 10001 rageauth \
    && adduser -S -D -H -u 10001 -G rageauth rageauth \
    && rm -rf \
        /opt/yarn-v* \
        /usr/local/lib/node_modules/corepack \
        /usr/local/lib/node_modules/npm \
    && rm -f \
        /usr/local/bin/corepack \
        /usr/local/bin/npm \
        /usr/local/bin/npx \
        /usr/local/bin/pnpm \
        /usr/local/bin/pnpx \
        /usr/local/bin/yarn \
        /usr/local/bin/yarnpkg
COPY --from=build --chown=rageauth:rageauth /app/dist ./dist
COPY --from=build --chown=rageauth:rageauth /app/node_modules ./node_modules
COPY --from=build --chown=rageauth:rageauth /app/package.json ./package.json
USER 10001:10001
EXPOSE 3000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:' + process.env.PORT + '/health/live').then((response) => { if (!response.ok) process.exit(1); }).catch(() => process.exit(1));"
CMD ["node", "dist/index.js"]
