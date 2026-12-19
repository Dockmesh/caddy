# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Caddy is cross-compiled on the build platform; the runtime stage only copies
# the binary, so a multi-arch build needs no emulation and stays reproducible.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

ARG TARGETOS
ARG TARGETARCH
# Empty means the version pinned in build/go.mod.
ARG CADDY_VERSION=
# Empty means the Go of the build image; a newer patch (go1.27.6) is fetched
# by the go command and checked against the Go checksum database.
ARG GO_TOOLCHAIN=

ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
WORKDIR /src
COPY build/go.mod build/go.sum ./
RUN --mount=type=cache,target=/root/go/pkg/mod \
    if [ -n "$GO_TOOLCHAIN" ]; then export GOTOOLCHAIN="$GO_TOOLCHAIN"; fi; \
    go mod download
COPY build/ ./
RUN --mount=type=cache,target=/root/go/pkg/mod \
    set -eu; \
    if [ -n "$GO_TOOLCHAIN" ]; then export GOTOOLCHAIN="$GO_TOOLCHAIN"; fi; \
    if [ -n "$CADDY_VERSION" ] && ! grep -Eq "^[[:space:]]*github.com/caddyserver/caddy/v2 v${CADDY_VERSION}$" go.mod; then \
      go get "github.com/caddyserver/caddy/v2@v${CADDY_VERSION}"; \
      go mod tidy; \
    fi; \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -ldflags='-s -w -buildid=' -o /out/caddy .

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

COPY --from=build /out/caddy /usr/bin/caddy

LABEL org.opencontainers.image.title="Dockmesh Caddy" \
      org.opencontainers.image.description="Caddy with the Cloudflare, Google Cloud DNS, Route53, Hetzner, OVH and DuckDNS modules" \
      org.opencontainers.image.source="https://github.com/Dockmesh/caddy" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Dockmesh"
