# edge-proxy (Go Stdlib TLS & JA4 Edge Sidecar)

Zero-dependency Go TLS-terminating reverse proxy placed in front of `attestation/server.js`.

## Architecture

1. **Raw TLS `ClientHello` Inspection (`ja4.go`)**:
   - `peekListener` / `peekConn` reads the initial TLS record (`5`-byte header + body, capped at `16 KiB` with a `5s` read deadline) and replays those bytes unmodified to `crypto/tls`.
   - Non-TLS or oversized record headers replay immediately without stalling for the read deadline.
   - Extracts TLS version (`supported_versions` `0x002b`), SNI presence (`0x0000`), cipher suites, extensions, ALPN (`0x0010`), and TLS GREASE markers (`(v & 0x0f0f) == 0x0a0a`), producing a normalized JA4 string and 16-hex-char `fpHash`.
   - Binds per-connection `ClientHelloInfo` to request contexts via `http.Server.ConnContext`.

2. **Sanitization & `X-Edge-FP` Signing (`main.go`)**:
   - Strips incoming `X-Edge-FP`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`.
   - Preserves original `Host`, sets `X-Forwarded-For` from the real peer socket IP (`net.SplitHostPort(RemoteAddr)`), and sets `X-Forwarded-Proto: https`.
   - Flags `ja4Mismatch` when Blink/Safari UAs omit TLS GREASE or `ClientHello` fails to parse, and `http2Mismatch` when modern browser UAs negotiate `HTTP/1.1` or omit `h2` ALPN.
   - Signs `{ ts, ja4Mismatch, http2Mismatch, asnRisk, fpHash }` as `base64url(json).base64url(hmacSha256)` matching Node's `attestation/header_check.js`.

## Environment Variables

- `EDGE_FP_SECRET` **(required)**: 32-byte shared HMAC secret (64-char hex or base64/base64url matching Node `EDGE_FP_SECRET`).
- `TLS_CERT_PATH` **(required)**: Path to TLS leaf/chain certificate PEM.
- `TLS_KEY_PATH` **(required)**: Path to matching TLS private key PEM.
- `LISTEN_ADDR` *(default `:8443`)*: Public TLS listen address.
- `UPSTREAM_URL` *(default `http://127.0.0.1:3100`)*: Upstream URL for `attestation/server.js`.

## Deployment & Tests

```sh
# Run Go unit and HTTP/2 + Node-parity tests
cd edge-proxy
go test -v ./...
```

Before starting `docker compose up`, provision:
1. Shared `EDGE_FP_SECRET` (32 random bytes in hex or base64).
2. TLS keypair in `./certs/tls.crt` and `./certs/tls.key`.
3. Ed25519 signing identity in `./secrets/attestation_key.json` (`privateKeyDer` PKCS#8 base64), plus your production `authorize` / Passkeys entrypoint module (`attestation/server.js` fails closed in `NODE_ENV=production` without an explicit authorization policy).
