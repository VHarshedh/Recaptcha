# API Reference

## HTTP Endpoints (`attestation/server.js`)

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/collector.js` | Compiles and serves a single-use polymorphic collector bundle bound to an ECDH keypair and PoW challenge. |
| `POST` | `/attest` | Verifies the ECDH-encrypted telemetry envelope, PoW solution, header consistency, and optional signed `X-Edge-FP`; returns `{ status: "passed", score, token, claims, ... }` or `{ status: "step_up_pow" \| "step_up_visual", challengeToken, ... }`. |
| `POST` | `/attest/verify-challenge` | Verifies step-up PoW / temporal visual CAPTCHA response and modal kinematics before minting an attestation token. |
| `POST` | `/passkeys/register/options` | Starts WebAuthn registration for a single-use `{ ticket }` created server-side via `passkeys.enrollmentTicket()`. |
| `POST` | `/passkeys/register/verify` | Verifies registration assertion (and optional hardware-bound `singleDevice`, `allowedAaguids`, and `x5c` root chain) and stores the credential. |
| `POST` | `/passkeys/authenticate/options` | Issues a WebAuthn authentication challenge for `{ action }`. |
| `POST` | `/passkeys/authenticate/verify` | Verifies the FIDO2 assertion, atomically increments counter, and mints a non-demo `ATT.*` Ed25519 token (`score: 0.70`). |
| `GET` | `/pubkey` | Returns the Ed25519 public key in SPKI PEM format. |
| `GET` | `/health` | Returns `{ status: "ok", uptime }`. |

## Signed Edge Header Contract (`X-Edge-FP`)

Produced by `edge-proxy/` and verified by [edge_fingerprint.js](../attestation/edge_fingerprint.js):

- Wire format: `<base64url(json)>.<base64url(hmac_sha256)>` (unpadded base64url segments).
- JSON claims:
  ```json
  {
    "ts": 1796557064000,
    "ja4Mismatch": false,
    "http2Mismatch": false,
    "asnRisk": 0,
    "fpHash": "9f2a4c..."
  }
  ```
- Node enforcement rules (when `TRUST_PROXY=1` and `edgeFpSecret` / `EDGE_FP_SECRET` is configured):
  - Rejects missing, malformed, non-canonical base64url, tampered HMAC (`timingSafeEqual`), or stale (`> 30s` / `> 5s` future skew) headers.
  - Clamps `computeScore()` to `<= 0.10` (`step_up_visual`) and logs an `"edge_fingerprint_mismatch"` warning via [security_log.js](../attestation/security_log.js) whenever `valid === false` (missing, invalid signature, expired, `ja4Mismatch`, or `http2Mismatch`).

## Node.js APIs

### `Passkeys` ([passkeys.js](../attestation/passkeys.js), [passkey_attestation.js](../attestation/passkey_attestation.js))

```js
const { Passkeys } = require("./attestation");

const passkeys = new Passkeys({
  store,
  rpID: "app.example.com",
  origin: "https://app.example.com",
  actions: ["login"],
  // Opt-in hardware-only FIDO2 enforcement:
  requireHardwareBound: true,
  allowedAaguids: ["7a98c250-6808-11cf-b73b-00aa00b677a7"],
  trustedAttestationRootsPem: [vendorRootPem],
});
```

- `requireHardwareBound` (`boolean`, default `false`): requests `attestationType: "direct"`, rejects `multiDevice` or backed-up passkeys, rejects `fmt === "none"` and self-attested credentials lacking `x5c`, and validates the `x5c` certificate chain offline via `node:crypto.X509Certificate`.
- `allowedAaguids` (`string[] | Set<string> | null`): lowercase-normalized WebAuthn AAGUID UUID allowlist.
- `trustedAttestationRootsPem` (`string[] | null`): pinned vendor/FIDO root or intermediate CA certificates (`BasicConstraints CA:TRUE`) verified offline without CRL network calls.

### `createServer` & `createRedisDeployment` ([server.js](../attestation/server.js), [deployment.js](../attestation/deployment.js))

- `createServer({ sessionStore, adaptive, rateLimiter, passkeys, allowedOrigins, logger, monitor, tokenIssuanceAlertPerMinute, edgeFpSecret, allowInsecureDemo })`
- `createRedisDeployment({ url, encryptionKey, challengeSecret, rpID, origin, allowedOrigins, authorize, authBypass, logger, requireHardwareBound, allowedAaguids, trustedAttestationRootsPem, edgeFpSecret })`
- Guardrail: if `edgeFpSecret` / `EDGE_FP_SECRET` is configured while `TRUST_PROXY !== "1"`, `createServer()` throws in `NODE_ENV=production` and logs `"edge_fp_trust_proxy_disabled"` in non-production.

### Relying-Party Token Verification ([verifier.js](../attestation/verifier.js), [token_verify.js](../attestation/token_verify.js))

- `verifyToken(token, { action, origin, host, clientIP, minScore = 0.70 })` — synchronous single-process replay check (`ATTESTATION_STATE_MODE=single-process` required in production).
- `verifyTokenAsync(token, { action, origin, host, clientIP, minScore = 0.70, nonceStore })` — distributed single-use consumption across instances.
- `attestationMiddleware({ action, origin, host, minScore = 0.70, header, nonceStore })` — Express/Connect middleware setting `req.attestation`.
