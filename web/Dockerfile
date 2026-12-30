# syntax=docker/dockerfile:1
# ==============================================================================
# Multi-Stage Dockerfile for Next.js 16
# ==============================================================================
# Single Dockerfile with targets for both development and production.
#
# Development (with hot reload):
#   docker-compose up
#   OR: docker build --target development -t ui:dev .
#
# Production:
#   server/deploy/docker-compose.yml (the whole stack behind one HTTPS port)
#   OR: docker build --target production -t ui:prod .
# ==============================================================================

# ==============================================================================
# BASE STAGE - Common dependencies
# ==============================================================================
FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS base

# Add libc6-compat for Alpine compatibility with some npm packages
RUN apk add --no-cache libc6-compat

WORKDIR /app

# ==============================================================================
# DEPS STAGE - Install dependencies
# ==============================================================================
FROM base AS deps

# Copy package files
COPY package.json package-lock.json* ./

# Install all dependencies with BuildKit cache mount for faster builds
# Cache is shared across builds, significantly speeding up npm ci
RUN --mount=type=cache,target=/root/.npm \
    npm ci

# ==============================================================================
# DEVELOPMENT STAGE - Hot reload enabled
# ==============================================================================
FROM base AS development

WORKDIR /app

# Copy dependencies from deps stage
COPY --from=deps /app/node_modules ./node_modules

# Copy package.json for scripts
COPY package.json ./

# Set development environment
ENV NODE_ENV=development
ENV NEXT_TELEMETRY_DISABLED=1

# Enable file watching in Docker (required for hot reload)
ENV WATCHPACK_POLLING=true
ENV CHOKIDAR_USEPOLLING=true

# Expose port
EXPOSE 3000

# Start development server with Turbopack
CMD ["npm", "run", "dev"]

# -----------------------------------------------------------------------------
# Third-party notices (About > Open-source licenses): every production package
# the web app and the console ship, with its license and license text, read
# from the installed node_modules (no network). Both apps serve the file
# read-only (server/docs/architecture/third-party-notices.md).
# -----------------------------------------------------------------------------
FROM base AS notices
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json ./
COPY scripts/third-party-notices.mjs ./scripts/
RUN node scripts/third-party-notices.mjs --out /app/third-party-notices.json

# ==============================================================================
# BUILDER STAGE - Build production application
# ==============================================================================
FROM base AS builder

WORKDIR /app

# Copy dependencies
COPY --from=deps /app/node_modules ./node_modules

# Copy source code
COPY . .

# Build-time environment variables (NEXT_PUBLIC_*)
# These are baked into the client bundle - NEVER put secrets here!
ARG NEXT_PUBLIC_APP_URL
ARG NEXT_PUBLIC_SENTRY_DSN
# Release version and commit, shown in Help > About (empty outside releases)
ARG NEXT_PUBLIC_APP_VERSION
ARG NEXT_PUBLIC_APP_COMMIT
# Server-side only (NOT exposed to browser)
ARG BACKEND_API_URL

# Set environment for build
ENV DOCKER_BUILD=true
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

# Pass build args to env (NEXT_PUBLIC_* are baked into client bundle)
ENV NEXT_PUBLIC_APP_URL=$NEXT_PUBLIC_APP_URL
ENV NEXT_PUBLIC_SENTRY_DSN=$NEXT_PUBLIC_SENTRY_DSN
ENV NEXT_PUBLIC_APP_VERSION=$NEXT_PUBLIC_APP_VERSION
ENV NEXT_PUBLIC_APP_COMMIT=$NEXT_PUBLIC_APP_COMMIT
# Server-side only
ENV BACKEND_API_URL=$BACKEND_API_URL

# Build application
RUN npm run build

# ==============================================================================
# CONSOLE: the platform administration console (web/console), its own image
# ==============================================================================
# Its own Next.js app built from the same dependencies (RFC-022 revision 21):
#   docker build --target console -t openctem-console .
# The tenant image (production, the last and default stage) contains no console route and this one no tenant
# route. Same minimal runtime: Alpine + node, no package manager, non-root,
# read-only application files.
FROM base AS console-builder

WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .

ARG NEXT_PUBLIC_APP_VERSION
ARG NEXT_PUBLIC_APP_COMMIT
ENV DOCKER_BUILD=true
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV NEXT_PUBLIC_APP_VERSION=$NEXT_PUBLIC_APP_VERSION
ENV NEXT_PUBLIC_APP_COMMIT=$NEXT_PUBLIC_APP_COMMIT

RUN npm run build:console

# The pinned digest ships older packages than the repository; `apk upgrade` (every package, not a list: a list missed busybox) brings
# in the fixes. OS_PATCH_EPOCH is the date the upgrade was last forced: a layer
# cache hit would otherwise keep the old packages for ever, because the
# instruction and the base are unchanged. Build workflows also build this stage
# with no cache (no-cache-filters in build-images.yml), so a new advisory needs
# no edit here; bump the date only to force a refresh by hand.
# The upgrade runs in its own stage and the patched root filesystem is copied
# into one layer: a RUN on top of the base would keep the old OpenSSL in the
# base layer and add the new one beside it (+12 MB per image).
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS alpine-patched
ARG OS_PATCH_EPOCH=2026-12-02
RUN : "os patch epoch ${OS_PATCH_EPOCH}" && apk upgrade --no-cache

FROM scratch AS console
COPY --from=alpine-patched / /

RUN apk add --no-cache libstdc++ libgcc libatomic
COPY --from=base /usr/local/bin/node /usr/local/bin/node
RUN node --version

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

RUN addgroup -S -g 1001 nodejs && \
  adduser -S -D -H -u 1001 -G nodejs -h /app nextjs

# The standalone build of web/console keeps its path under the tracing root
# (web/): the server is console/server.js. Writable only: console/.next/cache
# (and /tmp), as for the tenant image.
COPY --from=console-builder /app/console/.next/standalone ./
COPY --from=console-builder /app/console/.next/static ./console/.next/static
# The console server runs in console/ (standalone server.js changes into it).
COPY --from=notices /app/third-party-notices.json ./console/third-party-notices.json
# The self-hosted fonts (src/styles/fonts.css loads /fonts/*.woff2). The console
# app has no public/ of its own, so without these the browser got 404 and fell
# back to a system font, unlike the tenant console.
COPY --from=console-builder /app/public/fonts ./console/public/fonts
RUN mkdir -p console/.next/cache && chown nextjs:nodejs console/.next/cache

LABEL org.opencontainers.image.title="OpenCTEM platform console" \
      org.opencontainers.image.description="OpenCTEM platform administration console (Next.js standalone, non-root)" \
      org.opencontainers.image.source="https://github.com/openctemio/openctem" \
      org.opencontainers.image.licenses="GPL-3.0-only"

USER nextjs
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health || exit 1

CMD ["node", "console/server.js"]

# ==============================================================================
# PRODUCTION STAGE - Minimal production image
# ==============================================================================
# Plain Alpine plus the node binary of the base stage, and nothing else: no
# npm/npx (a runtime image must not carry a package manager, and npm's bundled
# dependency tree carried advisories none of this image's code can reach), no
# C headers, no glibc shim. Deleting npm in a later layer would still ship its
# bytes in the base layer; not copying it ships none. Keep this Alpine release
# the one the node image is built on (node:26-alpine), so node finds the C++
# runtime it was linked against; `node --version` below fails the build
# otherwise.
# The pinned digest ships older packages than the repository; `apk upgrade` (every package, not a list: a list missed busybox) brings
# in the fixes. OS_PATCH_EPOCH is the date the upgrade was last forced: a layer
# cache hit would otherwise keep the old packages for ever, because the
# instruction and the base are unchanged. Build workflows also build this stage
# with no cache (no-cache-filters in build-images.yml), so a new advisory needs
# no edit here; bump the date only to force a refresh by hand.
# The upgrade runs in its own stage and the patched root filesystem is copied
# into one layer: a RUN on top of the base would keep the old OpenSSL in the
# base layer and add the new one beside it (+12 MB per image).
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS alpine-patched-prod
ARG OS_PATCH_EPOCH=2026-12-02
RUN : "os patch epoch ${OS_PATCH_EPOCH}" && apk upgrade --no-cache

FROM scratch AS production
COPY --from=alpine-patched-prod / /

# node's shared libraries (see `ldd /usr/local/bin/node` in the node image).
RUN apk add --no-cache libstdc++ libgcc libatomic && apk upgrade --no-cache
COPY --from=base /usr/local/bin/node /usr/local/bin/node
RUN node --version

WORKDIR /app

# Set production environment
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

# Non-root runtime user (same uid/gid as before: 1001 nextjs / 1001 nodejs).
RUN addgroup -S -g 1001 nodejs && \
  adduser -S -D -H -u 1001 -G nodejs -h /app nextjs

# The application is owned by root and read-only to the runtime user, which
# cannot rewrite its own server code. The standalone server keeps what it makes
# again in memory (isrFlushToDisk in next.config.ts). .next/cache is the one
# directory it owns, for what Next.js may still keep there, and the image runs with a read-only root filesystem when
# those two are writable mounts:
#   read_only: true
#   tmpfs: [/tmp, "/app/.next/cache:uid=1001,gid=1001"]
# (server/deploy/docker-compose.yml does this).
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
# Production entry: the standalone server plus same-origin WebSocket forwarding
# of /api/v1/ws to BACKEND_API_URL (read at start, not frozen into the build).
COPY --from=builder /app/server-with-ws.mjs ./server-with-ws.mjs
COPY --from=notices /app/third-party-notices.json ./third-party-notices.json
RUN mkdir -p .next/cache && chown nextjs:nodejs .next/cache

LABEL org.opencontainers.image.title="OpenCTEM web console" \
      org.opencontainers.image.description="OpenCTEM web console (Next.js standalone, non-root)" \
      org.opencontainers.image.source="https://github.com/openctemio/openctem" \
      org.opencontainers.image.licenses="GPL-3.0-only"

# Switch to non-root user
USER nextjs

# Expose port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health || exit 1

# Start application
CMD ["node", "server-with-ws.mjs"]

