# syntax=docker/dockerfile:1

FROM rust:1-alpine AS build

ARG TARGETARCH

RUN apk add --no-cache musl-dev

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN --mount=type=cache,id=wgproxy-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=wgproxy-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=wgproxy-target-${TARGETARCH},target=/src/target \
    TARGET="$(rustc -vV | awk '/host:/ { print $2 }')" && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --target "$TARGET" --bin wgproxy && \
    mkdir -p /out && \
    cp "/src/target/${TARGET}/release/wgproxy" /out/wgproxy

FROM gcr.io/distroless/static-debian12:nonroot AS runtime

USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGTERM

ENTRYPOINT ["/wgproxy"]

# Prebuilt stage for callers supplying static binaries directly.
FROM runtime AS prebuilt

ARG TARGETOS
ARG TARGETARCH

COPY wgproxy-${TARGETOS}-${TARGETARCH} /wgproxy

# Source-based build by default for Docker and Compose.
FROM runtime AS final

COPY --from=build /out/wgproxy /wgproxy
