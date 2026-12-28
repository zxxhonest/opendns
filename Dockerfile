# Multi-stage Dockerfile for OpenDNS (single static/slim binary with embedded React WebUI)
FROM node:22-alpine AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json* ./
RUN npm install
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS rust-builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src/ ./src/
COPY --from=web-builder /app/web/dist ./web/dist
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /etc/opendns
COPY --from=rust-builder /app/target/release/opendns /usr/local/bin/opendns
COPY opendns.example.conf /etc/opendns/opendns.conf
COPY data/ /etc/opendns/data/
EXPOSE 53/udp 53/tcp 8080/tcp
ENTRYPOINT ["/usr/local/bin/opendns", "-c", "/etc/opendns/opendns.conf"]
