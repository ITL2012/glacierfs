# syntax=docker/dockerfile:1
FROM rust:1.98-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests
RUN cargo test --locked
RUN cargo build --locked --release --features fuse

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fuse3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/glacierpack glacierpack \
    && mkdir -p /var/lib/glacierpack /data /reports \
    && chown -R glacierpack:glacierpack /var/lib/glacierpack /reports
COPY --from=build /build/target/release/glacierpack /usr/local/bin/glacierpack
USER glacierpack
WORKDIR /var/lib/glacierpack
ENV GLACIERPACK_CONFIG=/var/lib/glacierpack/config.toml
VOLUME ["/var/lib/glacierpack", "/data", "/reports"]
ENTRYPOINT ["glacierpack"]
CMD ["--help"]
