# Architecture Overview

`recaptcha-attestation` is structured into five focused subsystems: browser collectors, a per-request polymorphic compiler, a zero-dependency Go TLS/JA4 reverse proxy, a Node.js attestation/scoring service, and an isolated local verification harness.

```mermaid
flowchart LR
    Browser["Browser Client\n(client/ collectors + pow worker)"]
    Edge["Go Edge Proxy (edge-proxy/)\n- peekConn (ClientHello <= 16 KiB, 5s)\n- ParseClientHello (JA4 + GREASE + H2)\n- Sign X-Edge-FP (HMAC-SHA256)"]
    Server["Attestation Service (attestation/)\n- GET /collector.js\n- POST /attest (ECDH + PoW gate)\n- POST /attest/verify-challenge\n- POST /passkeys/* (FIDO2/WebAuthn)"]
    RP["Relying Party App\n- verifyToken / verifyTokenAsync\n- attestationMiddleware"]
    Redis[("Redis 6.2+\nnoeviction AEAD store")]

    Browser -->|"HTTPS (TLS 1.2+, h2 / http/1.1)"| Edge
    Edge -->|"HTTP :3100\nX-Edge-FP, X-Forwarded-For/Proto"| Server
    Server <-->|"Encrypted state & atomic nonces"| Redis
    Browser -->|"ATT.* Ed25519 token"| RP
    RP <-->|"Shared replay check"| Redis
```

## Module Map

| Directory / File | Role |
| --- | --- |
| [index.js](../index.js) | Top-level Node package entry exposing `compiler`, `attestation`, `pow`, and `client`. |
| [client/](../client/index.js) | Browser signal collectors (`runtime_integrity.js`, `hardware_consistency.js`, `kinematics.js`), inline Web Worker PoW (`pow_worker.js`, `pow_inline.js`, `pow_client.js`), and browser WebAuthn helpers (`passkeys.mjs`). |
| [compiler/](../compiler/index.js) | Per-request polymorphic bundle pipeline (`pipeline.js`, `compile_async.js`, `compile_worker.js`), AST identifier randomization (`identifiers.js`), XOR string encryption (`string_table.js`), opaque dead code (`dead_code.js`), runtime state KDF (`runtime_state.js`), ECDH/AES-GCM (`ecdh_session.js`), visual step-up UI (`step_up.js`), and Express/HTTP middleware (`middleware.js`, `session_store.js`). |
| [edge-proxy/](../edge-proxy/README.md) | Zero-dependency Go stdlib TLS/HTTP2 reverse proxy: socket peeker (`peek.go`), ClientHello & JA4 parser (`ja4.go`), proxy rewriting & `X-Edge-FP` HMAC signer (`proxy.go`), entrypoint (`main.go`), tests (`ja4_test.go`), and multi-stage `Dockerfile`. |
| [attestation/](../attestation/index.js) | HTTP microservice (`server.js`, `http_utils.js`), risk scoring (`scorer.js`, `scoring/*`, `telemetry_monitor.js`), header & edge-FP verification (`header_check.js`, `edge_fingerprint.js`), IP/origin normalization (`ip_mask.js`, `origin.js`), Ed25519 issuance/verification (`keys.js`, `token.js`, `token_verify.js`, `verifier.js`, `nonce_cache.js`), adaptive/visual CAPTCHA (`adaptive_challenge.js`, `visual_captcha.js`, `raster.js`, `modal_kinematics.js`), FIDO2/Passkeys (`passkeys.js`, `passkey_attestation.js`), Redis Cluster adapters (`deployment.js`, `redis_*.js`), and structured warning logger (`security_log.js`). |
| [pow/](../pow/index.js) | Challenge generation and cache64 scratchpad PoW hashing/verification shared by JS and Python (`pow_verifier.js`, `pow_verifier.py`). |
| [sim/](../sim/README.md) | Local adversary/research suite split into `bundle_parser.py`, `session_crypto.py`, `telemetry_builder.py`, `common.py` (facade), and demo-only attack runners (`run_all.py`). |

## Scoring Pipeline & Hardening Layers

1. **Polymorphic Delivery & ECDH Binding**: Each `GET /collector.js` mints an ephemeral P-256 ECDH keypair, PoW challenge, and runtime VM seed stored in `SessionStore` alongside the initial request header profile.
2. **Mandatory PoW Gate**: `POST /attest` validates body/envelope bounds, enforces single-use session consumption and canonical origin/host checks, decrypts telemetry using `deriveSessionKey(sharedSecret, expectedVmState)`, and verifies the scratchpad PoW solution server-side before scoring.
3. **Edge Proxy & Header Consistency**: Behind `edge-proxy/` with `TRUST_PROXY=1`, `verifyEdgeFingerprint()` authenticates the proxy-signed `X-Edge-FP` header (`HMAC-SHA256`, `<= 30s` freshness) covering TLS JA4 GREASE presence, HTTP/2 ALPN negotiation, and ASN risk.
4. **Composite Score & Step-Up**: `computeScore()` combines weighted sub-scorers (`runtime: 0.30`, `hardware: 0.20`, `kinematics: 0.25`, `pow: 0.25`) with hard-clamp gates for SubtleCrypto/runtime tampering, missing interactions, invalid/spoofed pointer/kinematic/font evidence, header/edge mismatches (`<= 0.10`), impossible wall-clock timelines (`<= 0.30`), and cross-subnet telemetry fingerprint reuse.
5. **Independent Production Authorization**: Telemetry scoring alone only issues `demo: true` tokens in explicit non-production demo mode. Production deployments require an independent `authorize(req, action)` / `authBypass` policy or the `/passkeys/*` WebAuthn flow (optionally hardware-bound with offline `x5c` root pinning).
