# syntax=docker/dockerfile:1
# Host-networked sidecar. debian bookworm (not alpine/musl) because quinn /
# rustls-ring + wtransport link more reliably on glibc, and the droplet is
# Ubuntu 22.04.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/xpilot-edge

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /var/lib/xpilot-edge --create-home --uid 10001 xpilot
COPY --from=build /src/target/release/xpilot-edge /usr/local/bin/xpilot-edge
USER 10001:10001
VOLUME ["/var/lib/xpilot-edge"]
EXPOSE 4433/tcp 4433/udp
ENV CERT_DIR=/var/lib/xpilot-edge
ENTRYPOINT ["/usr/local/bin/xpilot-edge"]
