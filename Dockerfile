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
    && useradd --system --uid 10001 --home-dir /var/lib/glacierfs glacierfs \
    && mkdir -p /var/lib/glacierfs /data /reports /scratch \
    && chown -R glacierfs:glacierfs /var/lib/glacierfs /reports /scratch
COPY --from=build /build/target/release/glacierfs /usr/local/bin/glacierfs
COPY tests/fixtures/observe /fixture
USER glacierfs
WORKDIR /var/lib/glacierfs
ENV GLACIERPACK_CONFIG=/var/lib/glacierfs/config.toml
VOLUME ["/var/lib/glacierfs", "/data", "/reports"]
ENTRYPOINT ["glacierfs"]
CMD ["--help"]
