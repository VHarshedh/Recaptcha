# recaptcha-attestation

A modular client/edge/server browser-attestation and FIDO2 passkey risk-scoring suite featuring polymorphic ECDH-encrypted telemetry, scratchpad proof-of-work, a zero-dependency Go TLS/JA4 edge proxy (`edge-proxy/`), hardware-bound WebAuthn support, and single-use Ed25519 attestation tokens.

> [!IMPORTANT]
> Browser telemetry, `vmState`, ECDH/AES-GCM, PoW, and the temporal visual CAPTCHA provide transport confidentiality, single-use session binding, and bot friction—not standalone human authentication. Under the OWASP/W3C "never trust the client" model and IETF Privacy Pass / Private Access Tokens (RFC 9576–9578), open browser runtimes lack universal hardware client attesters (Web Environment Integrity did not ship). Production authorization must enforce an independent `authorize(req, action)` policy or WebAuthn Passkeys.

Serve `/collector.js` through your application's same-origin proxy, or use `crossorigin="anonymous"` with `ALLOWED_ORIGINS` for cross-site embeds:

```html
<script src="/collector.js"></script>
<!-- Cross-site embed: <script src="https://attest.example.com/collector.js" crossorigin="anonymous"></script> -->
<script>
  async function getAttestation() {
    return window.__attestation.execute('login');
  }
</script>
```

Deploy host pages with a strict nonce- or hash-based `Content-Security-Policy` (`script-src`) and pinned SRI hashes for static scripts (polymorphic `/collector.js` bundles change per request) to reduce pre-collector script hooking of `SubtleCrypto` or `window.fetch`.

## Requirements

- **Node.js 20+** and `npm`
- **Go 1.22+** *(for `edge-proxy/` sidecar builds and tests)*
- **Python 3** *(for PoW cross-language verification and `sim/` harness)*
- **Redis 6.2+** with `maxmemory-policy noeviction` for multi-instance production state
- **HTTPS** for WebAuthn / edge TLS termination

## Quickstart & Test Suites

```powershell
npm ci
npm test                        # 18 Node unit, crypto, compiler, security & edge-FP suites
node test_defensive_regressions.js
npm run test:passkeys           # WebAuthn, RP isolation, policy & offline hardware x5c tests
npm run test:report             # Policy, proxy trust, Unicode compiler & JS/Python PoW parity
cd edge-proxy; go test -v ./... # Go TLS ClientHello peeker, JA4 parser, X-Edge-FP & Node parity
```

Development demo mode (`ALLOW_INSECURE_DEMO=1` only when `NODE_ENV !== "production"`) listens on port `3100` (`node attestation/server.js 3200`). It exposes `GET /collector.js`, `POST /attest`, `POST /attest/verify-challenge`, `POST /passkeys/*`, `GET /pubkey`, and `GET /health` (token verification happens inside the relying-party backend via `verifyToken` / `verifyTokenAsync` / `attestationMiddleware`).

## Architecture Overview

- **[client/](client/index.js)**: Runtime integrity (`SubtleCrypto`, native prototypes, `window.fetch`), hardware probes (WebGL, audio, monospace+serif font matrices, screen geometry), kinematics biometrics, inline worker PoW, and WebAuthn helpers (`passkeys.mjs`).
- **[compiler/](compiler/index.js)**: Worker-pooled AST identifier randomization, XOR string table, opaque dead-code injection, runtime VM-state key derivation, ECDH/AES-GCM middleware, and temporal step-up widget.
- **[edge-proxy/](edge-proxy/README.md)**: Zero-dependency Go stdlib TLS 1.2+ (`h2`/`http/1.1`) reverse proxy peeking raw `ClientHello` frames, computing deterministic JA4 `fpHash` + GREASE/HTTP2 checks, sanitizing forwarded headers, and signing `X-Edge-FP`.
- **[attestation/](attestation/index.js)**: Risk scorer (`scoring/*`), signed `X-Edge-FP` verifier (`edge_fingerprint.js`), opt-in hardware-bound FIDO2 (`passkeys.js`, `passkey_attestation.js`), adaptive challenges, Ed25519 token issuance/verification, Redis Cluster adapters, and structured security logging.
- **[pow/](pow/index.js)**: Cache64 scratchpad PoW verifier (`pow_verifier.js`, `pow_verifier.py`).
- **[sim/](sim/README.md)**: Modular Python loopback simulation harness (`bundle_parser.py`, `session_crypto.py`, `telemetry_builder.py`) targeting demo mode only.

## Production Snippet (`createRedisDeployment`)

```js
const { createRedisDeployment, verifyTokenAsync } = require('./index');

async function main() {
  const deployment = await createRedisDeployment({
    url: process.env.REDIS_URL,
    encryptionKey: Buffer.from(process.env.STATE_ENCRYPTION_KEY || '', 'base64'),
    challengeSecret: Buffer.from(process.env.CHALLENGE_SECRET || '', 'base64'),
    edgeFpSecret: process.env.EDGE_FP_SECRET,
    rpID: 'app.example.com',
    origin: 'https://app.example.com',
    requireHardwareBound: true,
    trustedAttestationRootsPem: [vendorRootCaPem],
  });
  deployment.server.listen(3100);
}
main().catch((err) => { console.error(err.message); process.exitCode = 1; });
```

## Documentation

- [Architecture & Pipeline](docs/architecture.md)
- [HTTP & Node API Reference](docs/api.md)
- [Production Deployment & Docker Guide](docs/deployment.md)
- [Security Policy](SECURITY.md) & [Audit Remediation](SECURITY_REMEDIATION.md)
- [Security Migrations & Upgrade Notes](docs/migrations.md)
- [Go Edge Proxy Sidecar](edge-proxy/README.md) & [Local Simulation Harness](sim/README.md)
