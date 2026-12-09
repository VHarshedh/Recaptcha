# edge-proxy (Go Stdlib TLS & JA4 Edge Sidecar)

Zero-dependency Go standard-library TLS-terminating reverse proxy placed in front of `attestation/server.js`.

## Architecture & Files

- **[peek.go](peek.go)**: `peekListener` and `peekConn` read the initial TLS record (`5`-byte header + body, capped at `16384` bytes with a `5s` read deadline) via `io.ReadFull`, replay bytes unmodified to `crypto/tls`, fast-replay non-TLS or oversized headers without stalling, and bind `ClientHelloInfo` to request contexts via `http.Server.ConnContext`.
- **[ja4.go](ja4.go)**: Bounds-checked `ParseClientHello` extracting TLS version (`supported_versions` `0x002b`), SNI (`0x0000`), cipher suites, extensions, ALPN (`0x0010`), and TLS GREASE (`(v & 0x0f0f) == 0x0a0a`) into a normalized JA4 string and 16-hex-char `fpHash`.
- **[proxy.go](proxy.go)**: Validates env config (including optional `ALLOWED_HOSTS` / `CANONICAL_HOST`), enforces `ALLOWED_HOSTS` (`421 Misdirected Request`), strips incoming `X-Edge-FP`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`, preserves or pins `Host` (`CANONICAL_HOST`), sets `X-Forwarded-For` (`net.SplitHostPort(RemoteAddr)`) and `X-Forwarded-Proto: https`, checks Chrome/Safari GREASE, browser UA, and HTTP/2 negotiation, and signs `{ ts, ja4Mismatch, http2Mismatch, asnRisk, fpHash, method, path, host, ip }` as unpadded `base64url(json).base64url(hmacSha256)` matching `attestation/edge_fingerprint.js`.
- **[main.go](main.go)**: TCP/TLS listener entrypoint (`TLS 1.2+`, `NextProtos: ["h2", "http/1.1"]`, `ReadHeaderTimeout: 10s`, `ReadTimeout: 15s`, `WriteTimeout: 30s`, `IdleTimeout: 60s`).
- **[ja4_test.go](ja4_test.go)**: Unit tests, `peekConn` replay/non-TLS deadline tests, live TLS/HTTP2 proxy tests, and cross-language Node `verifyEdgeFingerprint()` parity tests.

## Environment Variables

- `EDGE_FP_SECRET` **(required)**: 32-byte shared HMAC secret (64-char hex or base64/base64url matching Node `EDGE_FP_SECRET`).
- `TLS_CERT_PATH` **(required)**: Path to TLS leaf/chain certificate PEM.
- `TLS_KEY_PATH` **(required)**: Path to matching TLS private key PEM.
- `LISTEN_ADDR` *(default `:8443`)*: Public TLS listen address.
- `UPSTREAM_URL` *(default `http://127.0.0.1:3100`)*: Upstream URL for `attestation/server.js`.
- `ALLOWED_HOSTS` *(optional)*: Comma-separated lowercase hostnames or `host:port` allowlist (e.g. `captcha.example.com,localhost:8443`). Requests with unlisted or malformed `Host` headers receive `421 Misdirected Request`. Note `GET /healthz` is served directly by `edge-proxy` before `ALLOWED_HOSTS` checks (`200 {"status":"ok"}`), and `/edge-proxy --healthcheck` probes `https://127.0.0.1:<port>/healthz` for `FROM scratch` container healthchecks.
- `CANONICAL_HOST` *(optional)*: Overwrites upstream `Host` and the signed `X-Edge-FP` `host` claim with a pinned hostname/port.
- `EDGE_ALLOW_HTTP1` *(default unset / `false`)*: Set to `1` to allow HTTP/1.1 connections without setting `http2Mismatch` (for corporate TLS proxies that downgrade H2).
- `EDGE_RELAX_GREASE` *(default unset / `false`)*: Set to `1` to allow Chrome/Safari user agents without TLS GREASE extensions (for corporate TLS-inspecting proxies).

## Deployment & Tests

```sh
cd edge-proxy
go test -v ./...
```

For Docker Compose deployment (`docker-compose.yml`), see [Deployment Guide](../docs/deployment.md).
