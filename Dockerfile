# syntax=docker/dockerfile:1
# Multi-stage build. NOTE: not build-tested in the dev sandbox (no
# docker daemon there); verify with `docker build .` before publishing.
# Base images pinned by digest (OpenSSF Scorecard Pinned-Dependencies);
# digests are the multi-arch manifest-index digests fetched from
# registry-1.docker.io on 2026-12-21. Refresh tag+digest together
# (Dependabot docker ecosystem can propose digest updates).
FROM rust:1-slim@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app
COPY --from=builder /src/target/release/pqc-ast /usr/local/bin/pqc-ast
USER app
WORKDIR /home/app
ENTRYPOINT ["pqc-ast"]
CMD ["--help"]
