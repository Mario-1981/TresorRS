# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Frontend-Build auf dem nativen Build-Host ($BUILDPLATFORM)
# Verhindert langsame/instabile QEMU-Emulation (SIGILL) bei linux/arm64-Builds
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:22-alpine AS builder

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

# Architekturunabhängiges React- & PWA-Produktionsbundle erzeugen
RUN npm run build

# ==============================================================================
# Stage 2: Minimale, architekturunabhängige Server-Abhängigkeiten (Pure JS/WASM)
# Läuft ebenfalls nativ auf $BUILDPLATFORM — kein Vite/Rolldown/Oxide im Runtime-Image
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:22-alpine AS runtime-deps

WORKDIR /runtime

COPY package.json ./
RUN node -e '\
  const fs = require("node:fs"); \
  const pkg = JSON.parse(fs.readFileSync("./package.json", "utf8")); \
  const keep = ["dotenv", "express", "hash-wasm", "kdbxweb", "mysql2", "otpauth"]; \
  const dependencies = {}; \
  for (const name of keep) { \
    if (pkg.dependencies && pkg.dependencies[name]) { \
      dependencies[name] = pkg.dependencies[name]; \
    } \
  } \
  fs.writeFileSync("./package.json", JSON.stringify({ \
    name: "tresor-rs", \
    private: true, \
    type: "module", \
    dependencies \
  }, null, 2)); \
' && npm install --omit=dev --no-audit --no-fund

# ==============================================================================
# Stage 3: Minimales Alpine-Linux-Runtime-Image (linux/amd64 & linux/arm64, Non-Root)
# ==============================================================================
FROM node:22-alpine AS runtime

LABEL org.opencontainers.image.title="TresorRS" \
      org.opencontainers.image.description="Webbasierter KDBX4-Passwortmanager mit WebDAV, Freigaben & SSO auf Alpine Linux" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="node:22-alpine"

# tini als sauberer PID-1-Init-Prozess, TLS-Zertifikate & Zeitzonen
RUN apk add --no-cache tini ca-certificates tzdata \
 && addgroup -g 1001 -S tresor \
 && adduser -u 1001 -S -G tresor -h /app tresor

WORKDIR /app

# Produktionsartefakte & reine Server-Abhängigkeiten kopieren
COPY --from=runtime-deps --chown=tresor:tresor /runtime/package.json ./package.json
COPY --from=runtime-deps --chown=tresor:tresor /runtime/node_modules ./node_modules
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
