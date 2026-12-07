# Multi-stage static Go build for edge-proxy (zero third-party Go modules)
FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod peek.go ja4.go proxy.go main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/edge-proxy .

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/edge-proxy /edge-proxy

USER 65532:65532
EXPOSE 8443

ENTRYPOINT ["/edge-proxy"]
