FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/cxmllint ./cmd/cxmllint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/cxmllint"
LABEL org.opencontainers.image.description="Zero-float cXML 1.2 & SAP OCI procurement validator, virtual buyer & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/cxmllint"
COPY --from=builder /out/cxmllint /usr/local/bin/cxmllint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/cxmllint", "mcp"]
