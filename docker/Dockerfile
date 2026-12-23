# syntax=docker/dockerfile:1.7

# Multi-stage build for pgroles binaries from source.
# Used for local builds and CI paths that build images directly from the repo.

# ---------------------------------------------------------------------------
# Stage 1: Shared build base
# ---------------------------------------------------------------------------
FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS base

RUN apk add --no-cache musl-dev openssl-dev openssl-libs-static pkgconf

WORKDIR /build

# Copy the real workspace source.
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

ENV SQLX_OFFLINE=true

FROM base AS builder-cli
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    cargo build --release --package pgroles-cli && \
    install -Dm755 /build/target/release/pgroles /out/pgroles && \
    install -Dm755 /build/target/release/kubectl-pgroles /out/kubectl-pgroles

FROM base AS builder-operator
ARG OPERATOR_FEATURES=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    cargo build --release --package pgroles-operator --features "$OPERATOR_FEATURES" && \
    install -Dm755 /build/target/release/pgroles-operator /out/pgroles-operator

# ---------------------------------------------------------------------------
# Stage 2: Runtime — CLI
# ---------------------------------------------------------------------------
FROM cgr.dev/chainguard/static@sha256:60582b2ae6074f641094af0f370d4ab241aab271858a66223dcde7eee9f51638 AS cli

COPY --from=builder-cli /out/pgroles /usr/local/bin/pgroles

WORKDIR /work
USER 65534
ENTRYPOINT ["pgroles"]

# ---------------------------------------------------------------------------
# Stage 3: Runtime — Operator
# ---------------------------------------------------------------------------
FROM cgr.dev/chainguard/static@sha256:60582b2ae6074f641094af0f370d4ab241aab271858a66223dcde7eee9f51638 AS operator

COPY --from=builder-operator /out/pgroles-operator /usr/local/bin/pgroles-operator

USER 65534
ENTRYPOINT ["pgroles-operator"]
