# Multi-stage Dockerfile for Chimera (headless CLI, embedded Web UI, and MCP server).
#
# Usage:
#   docker build -t chimera .
#   docker run --rm -p 8080:8080 -v "$PWD:/work:ro" chimera serve /work/target.elf --host 0.0.0.0
#   docker run --rm -i -v "$PWD:/work:ro" chimera mcp /work/target.elf

FROM node:22-slim AS ui-builder
WORKDIR /src/ui
RUN corepack enable
COPY ui/package.json ui/pnpm-lock.yaml ui/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY ui/ ./
RUN pnpm build

FROM rust:1.85-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY src-tauri/ ./src-tauri/
COPY plugins/ ./plugins/
COPY --from=ui-builder /src/ui/dist ./ui/dist
RUN cargo build --release -p chimera-cli

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=rust-builder /src/target/release/chimera /usr/local/bin/chimera
COPY --from=rust-builder /src/target/release/chimera-cli /usr/local/bin/chimera-cli
COPY plugins/ /usr/local/share/chimera/plugins/
WORKDIR /work
EXPOSE 8080
ENTRYPOINT ["chimera"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
