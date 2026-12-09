# Intensive Security Audit — Air-Gapped Attestation & reCAPTCHA Suite

**Audited Commit:** `a95b2b322d8693c019456e8893aa0c9c91c54805`  
**Audit Date:** December 7, 2026  
**Scope:** Full Node.js attestation service (`attestation/*`), polymorphic compiler (`compiler/*`), browser collectors (`client/*`), scratchpad PoW (`pow/*`), Go TLS/JA4 edge sidecar (`edge-proxy/*`), and public-repository reverse-engineering exposure.

## 1. Executive Summary & Overall Posture

After the P0–P3 hardening passes, the Go JA4 edge proxy, and the A1–A3 / B2–B3 fixes, this repository has a **well-engineered cryptographic and server-side defense-in-depth boundary**, with zero critical authorization bypasses left in its default production configuration.

The system's real security rests on **four verified server-side pillars**:
1. **Production Authorization Isolation:** `createRedisDeployment()` defaults to `authorize: () => false`, `attestation/server.js` refuses direct CLI startup under `NODE_ENV=production`, and demo tokens carry a distinct `ATT-DEMO+JWT` header that `verifyToken()` and `attestationMiddleware()` unconditionally reject outside `NODE_ENV=test` / `_verifyDemoTokenForTest()`.
2. **Offline Ed25519 Token & Replay Security:** Tokens are signed with an externally provisioned Ed25519 key, bound to `action`, `origin`, `host`, `/24` or `/48` canonical IP subnet, `30–60s` TTL (`±5s` skew), and single-use nonces (backed by Redis `noeviction` in clustered mode or issuer-process identity in single-process mode).
3. **Transport-Layer Bot Rejection (`edge-proxy/`):** The zero-dependency Go sidecar peeks raw TLS `ClientHello` records, requires HTTP/2 + ALPN `h2` + recognized browser TLS/GREASE signatures, strips client proxy headers, and signs a 30-second HMAC-SHA256 `X-Edge-FP` assertion bound to `method`, `path`, `host`, and `ip`.
4. **Hardware-Bound FIDO2 / Passkeys (Opt-In):** When `requireHardwareBound: true` is enabled, `Passkeys` fails closed at startup unless `trustedAttestationRootsPem` is supplied, rejecting `fmt: "none"`, synced/multi-device credentials, and untrusted `x5c` chains offline via `node:crypto.X509Certificate`.

All **8/8** intensive boundary checks in `test_edge_cases.js` passed against `a95b2b32` (clock skew `±5s`, canonical IPv4-mapped/expanded IPv6, `X-Edge-FP` replay across method/path/host/IP, `RateLimiter` ban preservation, `__proto__` pollution immunity, `TelemetryMonitor` bounded subnet sets, mobile IME modal kinematics, and 3-frame temporal visual CAPTCHA output).

## 2. Residual Security Findings

| ID | Severity | Component & Location | Finding & Impact | Recommended Fix |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-1** | **Medium** | `attestation/server.js:67-69, 140-166` | **`X-Edge-FP` is only verified on `POST /attest`, not on `GET /collector.js`, `POST /attest/verify-challenge`, or `POST /passkeys/*`.** A client with a forged/missing `X-Edge-FP` or `ja4Mismatch`/`http2Mismatch` can still trigger polymorphic compilation on `GET /collector.js` (burning worker-pool CPU and consuming up to 15 sessions per subnet) and submit step-up/passkey calls without edge-fingerprint enforcement. | Enforce `verifyEdgeFingerprint(..., { requireRequestBinding: true })` in the top-level router (for `/collector.js`, `/attest`, `/attest/verify-challenge`, and `/passkeys/*`) whenever `configuredEdgeSecret && TRUST_PROXY === "1"`. Reject missing/invalid HMAC signatures with `403` before invoking the compiler worker pool. |
| **SEC-2** | **Medium** | `attestation/passkey_attestation.js:55-115` | **Offline X.509 validation omits `pathLenConstraint`, KeyUsage checks, and offline revocation lists.** While `x5c` signature chaining, `ca` flags, and validity dates are enforced, an air-gapped deployment cannot check online CRLs/OCSP if a hardware authenticator batch is compromised. | Support an optional `revokedCertFingerprints` (SHA-256 allow/deny list) and `revokedAaguids` config loaded alongside `trustedAttestationRootsPem` at startup. |
| **SEC-3** | **Low-Medium** | `attestation/telemetry_monitor.js:42-99`, `attestation/deployment.js` | **`TelemetryMonitor` is process-local even in clustered Redis deployments.** In multi-replica production setups, repeated identical forged telemetry fingerprints and global token-issuance bursts are tracked per Node worker rather than across the cluster, diluting detection thresholds by `1/N` replicas. | Add an optional Redis-backed `TelemetryMonitor` adapter (using short-TTL Redis keys) when `createRedisDeployment()` is used. |
| **SEC-4** | **Low-Medium** | `attestation/server.js:114-133` | **Missing `Cross-Origin-Resource-Policy` header and unauthenticated `/pubkey` / `/health` routing.** Embedding sites enforcing `Cross-Origin-Embedder-Policy: require-corp` (`COEP`) will block `<script src=".../collector.js">` unless `Cross-Origin-Resource-Policy: cross-origin` (or `same-site`) is returned on `/collector.js`. | Set `Cross-Origin-Resource-Policy: cross-origin` specifically on `GET /collector.js` (keeping `same-origin` on API endpoints). |
| **SEC-5** | **Informational** | `compiler/pipeline.js`, `compiler/runtime_state.js`, `attestation/visual_captcha.js` | **Client-side telemetry, `vmState`, PoW, and 3-frame visual CAPTCHA remain heuristic friction, not cryptographic human authentication.** Any attacker controlling a real browser (e.g., residential Playwright/CDP) can still observe Web Crypto keys, replace telemetry JSON, or composite the 3 rasterized PNG frames. | Never authorize sensitive actions solely on telemetry scores; keep `authorize` / Passkeys + backend account-level rate limits as the authoritative gate. |

## 3. Public Repository Reverse-Engineering Assessment

**Question:** *Can someone reverse engineer this reCAPTCHA if they view your public GitHub repository?*

**Answer: Yes—completely for the client-side layer, and no for the cryptographic server-side layer.** This follows **Kerckhoffs's Principle**: security must rest on secret keys and server-side state, never on keeping source code hidden.

### What an Attacker Learns From Your Public Repo

| Component | Exposed by Public Repo? | Practical Impact |
| :--- | :--- | :--- |
| **Ed25519 tokens (`token.js`), ECDH/AES-GCM (`ecdh_session.js`), HMAC `X-Edge-FP` (`edge_fingerprint.js`), WebAuthn (`passkeys.js`)** | Algorithm only (keys are external) | **Safe.** Knowing the code does not help forge Ed25519 signatures, HMAC `X-Edge-FP` headers, or hardware-bound FIDO2 assertions without the private keys/secrets. |
| **Polymorphic compiler (`pipeline.js`, `string_table.js`, `runtime_state.js`)** | **Fully exposed** | An attacker can write a static parser in minutes to decode the XOR string table, extract `stateSlots` + `challengeProgram`, and recompute `expectedVmState` without a browser. |
| **Scoring weights & exact thresholds (`attestation/scoring/*`)** | **Fully exposed** | An attacker knows every exact cutoff (`>= 0.70` pass, `< 0.35` visual, `sessionAgeMs >= 250ms`, `>= 4` font samples, `mouse.pointCount <= mousemove`, `dwellVariance >= 4`, `intervalVariance >= 8`) and can craft minimal compliant payloads. |
| **Scratchpad PoW (`pow/scratchpad.js`)** | **Fully exposed** | Attackers can port the exact 64 KiB scratchpad loop to C/Rust/CUDA to mine difficulty 16–22 orders of magnitude faster than a browser Web Worker. |
| **Visual CAPTCHA font & generator (`attestation/visual_captcha.js`)** | **Fully exposed** | The exact 5×7 `FONT` bitmap (`32` characters), transform ranges (`±28°`, shear `±0.14`), and 3-layer offset logic are public, making template-matching or fine-tuned OCR training straightforward. |
| **Edge-proxy mismatch rules (`edge-proxy/proxy.go`)** | **Fully exposed** | Attackers see the exact `evaluateMismatches()` rule (`Chrome/`/`Safari/` requires GREASE + `h2`; `Firefox/` requires `h2` without GREASE) and know that `curl-impersonate` or real Playwright satisfies it. |

### Concrete Measures to Mitigate Public-Repo Exposure

1. **Externalize all tunable thresholds, weights, and visual glyph assets into private runtime config (never commit them):**
   - Load scoring weights, timeline thresholds, and rate-limit/fingerprint budgets from a private deployment config file or environment variables rather than hardcoding exact constants in `attestation/scoring/*`.
   - Load custom visual CAPTCHA glyph templates/fonts from a private directory outside the public repo so attackers cannot train OCR on your exact 5×7 `FONT` bitmaps.
2. **Keep `sim/` and `audit_bypass.cjs` out of the public repo (or move them to a private security-testing repo):**
   - Publishing ready-made bundle parsers (`sim/common.py`) and bypass harnesses in the same public repo hands casual script-kiddies copy-paste tooling against your own deployment.
3. **Never rely on JS obfuscation or static PoW as a security boundary:**
   - Keep `NODE_ENV=production`, `authorize` / hardware-bound `Passkeys`, `TRUST_PROXY=1` + `EDGE_FP_SECRET`, and `ALLOWED_HOSTS`/`CANONICAL_HOST` mandatory. Even if an attacker reads 100% of the public repo, they still cannot forge `X-Edge-FP` (requires 32-byte `EDGE_FP_SECRET`), forge `ATT+JWT` (requires external Ed25519 private key), bypass `authorize`, or enroll a fake hardware key (requires `trustedAttestationRootsPem`).
4. **Rotate secrets & monitor structured security logs:**
   - Rotate `EDGE_FP_SECRET` and Ed25519 signing keys on a schedule, and alert on `edge_fingerprint_mismatch`, `repeated_telemetry_fingerprint`, `impossible_timeline`, and `token_issuance_burst` events emitted by `security_log.js`.

## 4. Is This reCAPTCHA Useful for an Air-Gapped Production Server?

**Yes—with one critical qualification about what role it plays.**

In an air-gapped server that **cannot reach Google servers** (so Google reCAPTCHA v3/Enterprise, Cloudflare Turnstile, and hCaptcha are impossible), this stack is genuinely useful and outperforms basic open-source PoW-only alternatives (like plain ALTCHA) **as a multi-layered anti-automation & abuse-friction layer**, specifically when deployed with `edge-proxy/` + Redis + your application's own authorization:

| Capability | Plain PoW (e.g., ALTCHA) | This Suite (with `edge-proxy/`) | Google reCAPTCHA v3 (Requires Internet) |
| :--- | :--- | :--- | :--- |
| **Works 100% Air-Gapped / Offline** | Yes | **Yes** | No |
| **Blocks simple Python/curl/Go scripts** | Partial (cost only) | **Strong** (JA4 + H2 + 64 KiB PoW + encrypted session) | Strong |
| **Blocks naive headless Playwright/Puppeteer** | No | **Moderate–Strong** (V8/SubtleCrypto probes, timeline, 3-frame visual step-up) | Strong |
| **Blocks determined residential Playwright + custom solver** | No | **No** (unless gated by FIDO2 hardware Passkeys) | Partial (global cookie/reputation graph) |
| **Hardware-backed identity gate (FIDO2)** | No | **Yes** (built-in offline `x5c` + AAGUID verification) | No |

**Bottom line:** Deploy it as **Layer 1–2 bot friction + transport/TLS gating + optional FIDO2 hardware authentication** in front of your air-gapped web apps—**not** as a magic standalone proof-of-humanity gate that replaces backend authentication, account lockouts, or business-logic rate limits.
