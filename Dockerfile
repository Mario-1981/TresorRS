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
  const keep = ["@noble/post-quantum", "dotenv", "express", "hash-wasm", "kdbxweb", "mysql2", "otpauth"]; \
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

# tini (PID-1-Init), su-exec (PUID/PGID Privilege-Drop), TLS-Zertifikate & Zeitzonen
RUN apk add --no-cache tini su-exec ca-certificates tzdata

WORKDIR /app

# Produktionsartefakte & reine Server-Abhängigkeiten (read-only für beliebige PUID:PGID)
COPY --from=runtime-deps /runtime/package.json ./package.json
COPY --from=runtime-deps /runtime/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/server.ts ./server.ts
COPY --from=builder /app/server ./server
COPY --from=builder /app/rust-backend ./rust-backend

# Entrypoint für PUID/PGID/TZ-Konfiguration installieren (CRLF-sicher)
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
 && chmod 0755 /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /app/data/vaults /app/data/webdav-staging \
 && chown -R 1000:1000 /app/data

ENV NODE_ENV=production \
    PORT=3000 \
    PUID=1000 \
    PGID=1000 \
    TZ=UTC \
    DB_TYPE=sqlite \
    STORAGE_TYPE=local \
    DATA_DIR=/app/data \
    SQLITE_PATH=/app/data/tresor.db

# Hinweis: Kein festes VOLUME ["/app/data"], damit zustandslose Deployments
# (DB_TYPE=mariadb + STORAGE_TYPE=s3|webdav) ohne anonyme Docker-Volumes laufen.
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "server.ts"]
