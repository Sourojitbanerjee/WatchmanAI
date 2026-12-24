# syntax=docker/dockerfile:1.7
# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0
#
# Watchman production image.
#
# Base images are pinned by multi-architecture index digest. Override only with
# a reviewed digest-pinned image:
#   docker build \
#     --build-arg GO_IMAGE=golang:1.26.12-bookworm@sha256:<digest> \
#     --build-arg RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:<digest> \
#     -t watchman:<version> .

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${GO_IMAGE} AS build

WORKDIR /src

# Dependency layer: cached unless go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.0.0-dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown

ENV CGO_ENABLED=0 GOFLAGS=
RUN GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
      -trimpath \
      -buildvcs=false \
      -ldflags "-s -w \
        -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.Version=${VERSION} \
        -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.GitCommit=${GIT_COMMIT} \
        -X github.com/Sourojitbanerjee/WatchmanAI/internal/cliutil.BuildDate=${BUILD_DATE}" \
      -o /out/watchman ./cmd/watchman \
 && /out/watchman version

# Smoke-test the static binary inside the builder before it reaches the runtime stage.
RUN /out/watchman check >/dev/null

FROM ${RUNTIME_IMAGE}

# Release metadata is injected as OCI labels for traceability. Values default to
# development placeholders; release builds pass real values.
ARG VERSION=0.0.0-dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="Watchman" \
      org.opencontainers.image.description="AI-agent security firewall with verifiable evidence" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/Sourojitbanerjee/WatchmanAI" \
      org.opencontainers.image.licenses="Apache-2.0"

# Distroless static includes CA certificates and /etc/passwd for uid 65532.
COPY --from=build /out/watchman /usr/local/bin/watchman

# Explicit non-root identity (distroless nonroot is 65532:65532).
USER 65532:65532

# Read-only-friendly working directory that exists in the base image.
WORKDIR /home/nonroot

# Runtime ports (metadata only):
#   8888 fetch proxy / forward proxy
#   8081 authenticated admin API (keep private)
#   9090 metrics (requires bearer token when bound off loopback)
EXPOSE 8888 8081 9090

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/watchman", "health", "--liveness", "--config", "/etc/watchman/watchman.yaml"]

ENTRYPOINT ["/usr/local/bin/watchman"]
CMD ["run", "--config", "/etc/watchman/watchman.yaml"]
