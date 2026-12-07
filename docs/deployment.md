# Deployment Guide

## Production Architecture (`edge-proxy` + Internal Node Service)

In production, terminate client TLS inside the Go `edge-proxy` sidecar and keep the Node `attestation` service on an isolated internal network with no published host ports.

1. Client connects over HTTPS (TLS 1.2+, `h2` / `http/1.1`) to `edge-proxy` (`:8443`).
2. `edge-proxy` inspects `ClientHello` (`peek.go` / `ja4.go`), strips spoofed `X-Edge-FP` and `X-Forwarded-*` headers, preserves `Host`, writes `X-Forwarded-For` / `X-Forwarded-Proto: https`, and injects an HMAC-signed `X-Edge-FP` header (`proxy.go`).
3. Internal Node `attestation` service (`TRUST_PROXY=1`) validates `X-Edge-FP` with the shared `EDGE_FP_SECRET`, decrypts ECDH telemetry, scores requests, or executes FIDO2 passkey ceremonies against Redis.

## Secret & Key Provisioning

1. **Ed25519 Signing Identity (`ATTESTATION_KEY_PATH`)**:
   Provision a JSON file outside source control matching `{ "privateKeyDer": "<base64 PKCS8 DER>" }` and share the public key across issuer and verifier instances.
2. **Edge HMAC Secret (`EDGE_FP_SECRET`)**:
   Generate a random 32-byte key (`64` hex chars or canonical base64/base64url) and provide the exact same value to both `edge-proxy` and `attestation`.
3. **Redis Encryption & Challenge Secrets**:
   Generate two independent 32-byte base64 secrets (`STATE_ENCRYPTION_KEY`, `CHALLENGE_SECRET`) for `createRedisDeployment(...)`. Redis 6.2+ must use `maxmemory-policy noeviction`.
4. **TLS Certificate & Key**:
   Mount `./certs/tls.crt` and `./certs/tls.key` for `edge-proxy`.

## Environment Variables

| Variable | Service | Required in Prod | Description |
| --- | --- | --- | --- |
| `NODE_ENV` | `attestation` | Yes (`production`) | Enables production strict checks (`ATTESTATION_KEY_PATH`, `TRUST_PROXY=1` with `EDGE_FP_SECRET`, non-demo token policy). |
| `ATTESTATION_KEY_PATH` | `attestation` | Yes | Path to Ed25519 PKCS#8 JSON key file. |
| `TRUST_PROXY` | `attestation` | Yes if behind proxy | Set to `1` only behind a trusted proxy that strips client `X-Forwarded-*` / `X-Edge-FP` headers. |
| `EDGE_FP_SECRET` | Both | Recommended | Shared 32-byte HMAC-SHA256 secret for `X-Edge-FP`. |
| `ATTESTATION_STATE_MODE` | `attestation` | When single-process | Set to `single-process` only if using local in-memory stores rather than Redis. |
| `ALLOWED_ORIGINS` | `attestation` | Optional | Comma-separated canonical origins permitted for cross-origin `/collector.js` embeds (`<script crossorigin="anonymous">`). |
| `ATTESTATION_ISSUANCE_ALERT_PER_MIN` | `attestation` | Optional (`100`) | Structured `"token_issuance_burst"` log threshold per minute. |
| `LISTEN_ADDR` | `edge-proxy` | Optional (`:8443`) | TCP bind address for public TLS listener. |
| `UPSTREAM_URL` | `edge-proxy` | Optional (`http://127.0.0.1:3100`) | Upstream URL for `attestation` service (`http://attestation:3100` in Compose). |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | `edge-proxy` | Yes | PEM certificate and private key paths for HTTPS termination. |

## Docker Compose

[docker-compose.yml](../docker-compose.yml) builds `./edge-proxy` via multi-stage [Dockerfile](../edge-proxy/Dockerfile) and runs upstream `attestation` on an `internal: true` bridge network:

- `edge-proxy/` is listed in root `.dockerignore` and excluded from `package.json` `"files"`, while Compose builds `./edge-proxy` directly (`build: ./edge-proxy`).
- Replace the `attestation` command/entrypoint in `docker-compose.yml` with your production bootstrap calling `createRedisDeployment(...)` or `createServer({ adaptive })` (`attestation/server.js` exits when run directly under `NODE_ENV=production` without an explicit authorization or Passkey policy).

## Host Page Hardening (CSP, SRI & FIDO2 Roots)

- Enforce a strict nonce- or hash-based `Content-Security-Policy` (`script-src`) on host pages so untrusted scripts cannot hook `SubtleCrypto` or `window.fetch` before `/collector.js` executes (static scripts can use pinned SRI hashes; `/collector.js` is polymorphic per request).
- For hardware-bound FIDO2 enrollment, configure `requireHardwareBound: true` with vendor root PEMs in `trustedAttestationRootsPem` and optional `allowedAaguids` on `Passkeys`.
