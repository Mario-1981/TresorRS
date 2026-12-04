# Stage 1: Build React Frontend
FROM node:22-slim AS frontend
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Stage 2: Build Native Rust Server
FROM rust:1.83-slim AS backend
WORKDIR /app/rust-backend
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY rust-backend/Cargo.toml ./
COPY rust-backend/src ./src
RUN cargo build --release

# Stage 3: Minimal Runtime Image
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=backend /app/rust-backend/target/release/tresor-rs /usr/local/bin/tresor-rs
COPY --from=frontend /app/dist /app/dist
ENV PORT=3000
ENV DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 3000
CMD ["tresor-rs"]
