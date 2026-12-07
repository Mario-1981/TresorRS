# Stage 1: React Frontend bauen (Alpine Linux)
FROM node:22-alpine AS frontend
WORKDIR /app
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY . .
RUN npm run build

# Stage 2: Nativen Rust-Server bauen (Alpine Linux / musl)
FROM rust:1.83-alpine AS backend
WORKDIR /app/rust-backend
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static
COPY rust-backend/Cargo.toml ./
COPY rust-backend/src ./src
RUN cargo build --release

# Stage 3: Minimales Alpine-Runtime-Image (Non-Root)
FROM alpine:3.21
RUN apk add --no-cache tini ca-certificates tzdata libgcc \
 && addgroup -g 1001 -S tresor \
 && adduser -u 1001 -S -G tresor -h /app tresor
WORKDIR /app
COPY --from=backend /app/rust-backend/target/release/tresor-rs /usr/local/bin/tresor-rs
COPY --from=frontend --chown=tresor:tresor /app/dist /app/dist
RUN mkdir -p /data && chown -R tresor:tresor /data
ENV PORT=3000 \
    DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 3000
USER tresor
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["tresor-rs"]
