# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Frontend-Build & Abhängigkeiten (Alpine Linux)
# ==============================================================================
FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then \
      npm ci --no-audit --no-fund; \
    else \
      npm install --no-audit --no-fund; \
    fi

COPY index.html tsconfig.json vite.config.ts server.ts ./
COPY public ./public
COPY src ./src
COPY server ./server
COPY rust-backend ./rust-backend

# React + PWA Produktions-Build erzeugen und Dev-Abhängigkeiten entfernen
RUN npm run build && npm prune --omit=dev

# ==============================================================================
# Stage 2: Minimales Alpine-Linux-Runtime-Image (Non-Root)
# ==============================================================================
FROM node:22-alpine AS runtime

LABEL org.opencontainers.image.title="TresorRS" \
      org.opencontainers.image.description="Webbasierter KDBX4-Passwortmanager mit WebDAV, Freigaben & SSO auf Alpine Linux" \
      org.opencontainers.image.base.name="node:22-alpine"

# tini als sauberer PID-1-Init-Prozess, TLS-Zertifikate & Zeitzonen
RUN apk add --no-cache tini ca-certificates tzdata \
 && addgroup -g 1001 -S tresor \
 && adduser -u 1001 -S -G tresor -h /app tresor

WORKDIR /app

# Produktionsartefakte mit korrektem Besitzer kopieren
COPY --from=builder --chown=tresor:tresor /app/package.json ./package.json
COPY --from=builder --chown=tresor:tresor /app/node_modules ./node_modules
COPY --from=builder --chown=tresor:tresor /app/dist ./dist
COPY --from=builder --chown=tresor:tresor /app/server.ts ./server.ts
COPY --from=builder --chown=tresor:tresor /app/server ./server
COPY --from=builder --chown=tresor:tresor /app/rust-backend ./rust-backend

# Persistentes Datenverzeichnis für SQLite-DB & KDBX4-Tresore vorbereiten
RUN mkdir -p /app/data/vaults /app/data/webdav-staging \
 && chown -R tresor:tresor /app/data

ENV NODE_ENV=production \
    PORT=3000 \
    DATA_DIR=/app/data \
    SQLITE_PATH=/app/data/tresor.db

VOLUME ["/app/data"]
EXPOSE 3000

USER tresor

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "server.ts"]
