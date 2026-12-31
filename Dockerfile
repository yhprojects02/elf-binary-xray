FROM rust:1.83-alpine AS builder
WORKDIR /app
RUN apk add --no-cache musl-dev
COPY Cargo.toml ./
COPY src ./src
COPY web ./web
RUN cargo build --release

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 appuser
WORKDIR /app
COPY --from=builder /app/target/release/elf-binary-xray /usr/local/bin/elf-binary-xray
USER appuser
ENV PORT=8080
ENV RUST_LOG=info
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT:-8080}/api/health >/dev/null || exit 1
CMD ["elf-binary-xray"]
