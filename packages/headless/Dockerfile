# syntax=docker/dockerfile:1.7

FROM node:24.17.0-bookworm-slim@sha256:862263c612aa437e3037674b85419622a9d93bff80aa1eee5398dfe686375532 AS build

RUN apt-get update \
  && apt-get install --yes --no-install-recommends \
    ca-certificates \
    g++ \
    git \
    libasound2 \
    libpulse0 \
    make \
    python3 \
  && rm -rf /var/lib/apt/lists/*

RUN corepack enable && corepack prepare pnpm@11.5.2 --activate

WORKDIR /source
COPY . .

RUN pnpm install --frozen-lockfile
RUN pnpm run generate
RUN pnpm --filter @signal-web/headless build
RUN pnpm --filter @signal-web/headless deploy \
    --prod --legacy --ignore-scripts --offline /release/app \
  && cp -a \
    /source/node_modules/.pnpm/@signalapp+ringrtc@2.69.7/node_modules/@signalapp/ringrtc/build \
    /release/app/node_modules/.pnpm/@signalapp+ringrtc@2.69.7/node_modules/@signalapp/ringrtc/

FROM node:24.17.0-bookworm-slim@sha256:862263c612aa437e3037674b85419622a9d93bff80aa1eee5398dfe686375532 AS runtime

RUN apt-get update \
  && apt-get install --yes --no-install-recommends \
    ca-certificates \
    libasound2 \
    libpulse0 \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /release/app/ /app/

RUN mkdir /data \
  && chown node:node /data

ENV NODE_ENV=production \
  SIGNAL_WEB_DATA_DIR=/data \
  SIGNAL_WEB_HOST=0.0.0.0 \
  SIGNAL_WEB_PORT=8080 \
  SIGNAL_WEB_PUBLIC_DIR=/app/public

USER node
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8080/api/health').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]

CMD ["node", "dist/main.mjs"]
