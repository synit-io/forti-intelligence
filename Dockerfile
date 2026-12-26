# BuildKit skips the unused base. Forks can test with RUNTIME=distroless
# without needing the registry login required for the release image.
ARG RUNTIME=hardened
FROM --platform=$BUILDPLATFORM golang:1.27.5 AS build

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,id=forti-intelligence-go-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/synit-io/forti-intelligence/internal/mcpserver.ServerVersion=${VERSION}" -o /out/forti-intelligence ./cmd/forti-intelligence

# Both bases include trusted roots for HTTPS and IANA time zones for FortiAnalyzer.
FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75 AS distroless
FROM dhi.io/static:20250419-debian13@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c AS hardened

FROM ${RUNTIME}
LABEL org.opencontainers.image.title="Forti Intelligence" \
      org.opencontainers.image.description="Read-only Fortinet troubleshooting MCP server" \
      org.opencontainers.image.source="https://github.com/synit-io/forti-intelligence" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/forti-intelligence /forti-intelligence
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/forti-intelligence/
USER 65532:65532
EXPOSE 8080
# Auto mode reads the probe port and bearer token from the same YAML as
# the server. Keep the port in YAML aligned with the container command.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD ["/forti-intelligence", "--healthcheck=auto"]
ENV FORTI_INTELLIGENCE_CONFIG=/etc/forti-intelligence/config.yaml
ENTRYPOINT ["/forti-intelligence"]
CMD ["--transport", "http", "--listen", "0.0.0.0:8080"]
