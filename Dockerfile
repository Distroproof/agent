# syntax=docker/dockerfile:1
# Distroproof agent image: a static (musl) binary on distroless/static
# (CA certificates, /etc/passwd, no shell, no package manager), run as the
# non-root user 65532. Built natively per platform (linux/amd64,
# linux/arm64); see .github/workflows/release.yml.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY protocol protocol
COPY src src
ARG DP_GIT_SHA=unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    DP_GIT_SHA="$DP_GIT_SHA" cargo build --release --locked -p distroproof-agent \
    && cp target/release/distroproof-agent /distroproof-agent \
    && /distroproof-agent version

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
ARG DP_GIT_SHA=unknown
LABEL org.opencontainers.image.title="distroproof-agent" \
      org.opencontainers.image.description="Runs Distroproof Linux package tests in isolated containers or Kubernetes pods and reports the raw results" \
      org.opencontainers.image.source="https://github.com/Distroproof/agent" \
      org.opencontainers.image.url="https://distroproof.com" \
      org.opencontainers.image.documentation="https://github.com/Distroproof/agent#run-on-your-kubernetes-cluster" \
      org.opencontainers.image.vendor="Distroproof" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$DP_GIT_SHA"
COPY --from=build /distroproof-agent /usr/local/bin/distroproof-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/distroproof-agent"]
CMD ["run"]
