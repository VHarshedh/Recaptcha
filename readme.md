# recaptcha-attestation

A Node.js browser-signal scoring service with encrypted telemetry, proof of work, short-lived Ed25519 tokens, and a passkey verification path.

Browser telemetry, `vmState`, ECDH/AES-GCM, PoW, and the visual CAPTCHA provide transport confidentiality, single-use session binding, and bot friction—not standalone human authentication. A capable or instrumented client can inspect and reproduce browser-side signals. Under the OWASP/W3C threat model and IETF Privacy Pass / Private Access Tokens (RFC 9576–9578) architecture, cryptographic client attestation requires external platform/OS hardware Attesters rather than open JavaScript telemetry alone (and browser-wide Web Environment Integrity never shipped across open browsers). Production authorization must rely on an independent `authorize(req, action)` policy or WebAuthn Passkeys (which verify possession of an enrolled credential with user verification, including synced passkeys).

Deploy first-party host pages with a strict nonce- or hash-based `Content-Security-Policy` (`script-src` disallowing unauthenticated inline script injection) and pinned Subresource Integrity (SRI) for static assets (note per-request `/collector.js` bundles are polymorphic and cannot use fixed SRI hashes) so untrusted scripts cannot hook `SubtleCrypto` or `window.fetch` prior to collector execution.

## Requirements

- Node.js 20 or later and npm.
- Python for the cross-language report regression tests.
- HTTPS for deployed WebAuthn; a configured relying-party hostname and exact origin.
- Redis 6.2 or later for shared state, with `maxmemory-policy noeviction`. Use a dedicated protected instance, capacity monitoring, TLS for remote connections, and persistence appropriate to your credential/replay requirements.

## Local development

```powershell
npm ci
npm test
npm run test:report
npm run test:passkeys
npm start
```

The development service listens on port 3100. Override it with `node attestation/server.js 3200`. It exposes `GET /collector.js`, `POST /attest`, `POST /attest/verify-challenge`, `GET /pubkey`, and `GET /health`. It does not serve an application page. `/verify` is intentionally absent: verify tokens inside the relying server.

Serve the collector through your application's same-origin proxy, or add `crossorigin="anonymous"` (with the embedding origin in `ALLOWED_ORIGINS`) when loading `<script src="...">` from a cross-site origin:

```html
<script src="/collector.js"></script>
<!-- Cross-site embed example: -->
<!-- <script src="https://attest.example.com/collector.js" crossorigin="anonymous"></script> -->
<script>
  async function getAttestation() {
    return window.__attestation.execute('login');
  }
</script>
```

Development telemetry below the score threshold invokes PoW or a static PNG visual challenge. Visual typing checks have no audio alternative. Use the passkey path for an accessible production verification flow.

## Production passkeys and shared state

Provision one Ed25519 signing key file outside the repository. Its JSON schema is `{ "privateKeyDer": "<base64 PKCS8 DER>" }`. Set `ATTESTATION_KEY_PATH` to that file before loading this package, and `NODE_ENV=production`. Share the signing identity across the issuer/verifier processes. Never commit keys.

Generate two independent random 32-byte secrets, store them in your secret manager, and supply identical values to every instance as `STATE_ENCRYPTION_KEY` and `CHALLENGE_SECRET`, encoded as base64. State values are encrypted before entering Redis. Do not rotate these secrets while requests are in flight without planning for invalidation.

Create an application entry point:

```js
const { createRedisDeployment, verifyTokenAsync } = require('./index');

async function main() {
  const deployment = await createRedisDeployment({
    url: process.env.REDIS_URL,
    encryptionKey: Buffer.from(process.env.STATE_ENCRYPTION_KEY || '', 'base64'),
    challengeSecret: Buffer.from(process.env.CHALLENGE_SECRET || '', 'base64'),
    rpID: 'app.example.com',
    origin: 'https://app.example.com',
  });
  deployment.server.listen(3100);

  // Inside your trusted account-provisioning process only:
  // const ticket = await deployment.passkeys.enrollmentTicket(user.id, user.name);
  // Deliver it to that user through an authenticated channel. It expires in 5 minutes.

  // In your protected application route, using the same shared nonce store:
  // const result = await verifyTokenAsync(token, {
  //   action: 'login', origin: 'https://app.example.com',
  //   host: 'https://app.example.com', clientIP: trustedClientIP,
  //   minScore: 0.70, nonceStore: deployment.nonceStore,
  // });
  // Reject the request unless result.valid is true.
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
```

The Redis configuration check requires permission to read `CONFIG GET maxmemory-policy`. Startup fails if that policy permits eviction. Memory exhaustion and Redis outages reject operations; there is no local replay-cache fallback. Multi-key rate-limit and session Lua scripts use per-subnet Cluster hash tags (`{<hash>}`) so Redis Cluster deployments avoid `CROSSSLOT` errors; still validate your Redis/Cluster deployment with live `TEST_REDIS_URL` integration tests before rollout.

Production telemetry alone is denied by this deployment factory. Obtain tokens through the passkey flow. Each instance shares encrypted sessions, challenges, credentials, request limits, and atomic nonce claims. Authentication counter updates use atomic compare-and-set to reject conflicting updates.

The passkey endpoints are:

| POST endpoint | Request |
| --- | --- |
| `/passkeys/register/options` | `{ ticket }` |
| `/passkeys/register/verify` | `{ id, response }` |
| `/passkeys/authenticate/options` | `{ action: "login" }` |
| `/passkeys/authenticate/verify` | `{ id, response }` |

Import `enrollPasskey` and `authenticatePasskey` from `client/passkeys.mjs` in your browser application bundle. Call them from labeled buttons so users can activate their authenticator. Enrollment accepts a trusted provisioning ticket; authentication returns `{ status, score, token, claims }`. Errors should be displayed with retry controls. The browser uses the platform authenticator UI, avoiding visual transcription and typing-cadence requirements. Additional action names require configuring `Passkeys.actions`; the deployment factory currently enables `login`.

Registration tickets and challenges are single-use. Credentials currently expire after one year; account recovery, credential renewal/revocation UI, and trusted user provisioning remain application responsibilities. Never expose `enrollmentTicket()` as an unauthenticated HTTP API. Self-enrolling an arbitrary key does not establish a trusted account.

## Token policy and proxies

`verifyToken` is synchronous and uses a process-local nonce cache. In production it requires an explicit `ATTESTATION_STATE_MODE=single-process`; issuance and consumption must then occur in that same process. Signed tokens carry a random per-process `instance` identity. Restarting invalidates outstanding local tokens, so a lost in-memory nonce cache cannot admit them again. For multiple instances, use `verifyTokenAsync` with shared `nonceStore`, or pass `nonceStore` to `attestationMiddleware`.

Middleware requires explicit canonical `origin` and `host` configuration, for example `attestationMiddleware({ action: "login", origin: "https://example.com", host: "https://example.com" })`. These must come from trusted application configuration, never request headers. Local replay storage rejects new claims at 100,000 live entries without evicting used nonces. Tokens larger than 8 KiB are rejected before parsing. Run `node test_boundary_security.js` for these regression checks.

Every verification requires the expected `action`, `origin`, `host`, and a valid `clientIP`. `host` is the full issuer request origin, including scheme, not a bare hostname. Minimum score defaults to 0.70 and cannot be lower. A token is single-use and lasts 45 seconds by default. Failed policy checks do not consume its nonce.

Set `TRUST_PROXY=1` only behind a trusted proxy that overwrites forwarded headers and prevents direct access to the origin. HTTPS termination uses `X-Forwarded-Proto`; malformed or multiple scheme values are rejected. Set `ALLOWED_ORIGINS` to a comma-separated allowlist for cross-origin or subdomain embeds; cross-site script tags without a `Referer` header require `<script crossorigin="anonymous">` so the browser sends `Origin` consistently on both `GET /collector.js` and `POST /attest`. Passkey routes require the configured exact same origin.

## Security changes and validation

See [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md) for all 15 report findings and [security_report.md](security_report.md) for the original audit.

Validated locally: eight existing suites, report regressions including Python/JavaScript PoW parity, and real WebAuthn registration/signature/replay tests using a software authenticator fixture. The Redis adapters have not yet been exercised against a live Redis instance in this workspace. Run `npm run test:redis` with `TEST_REDIS_URL` pointing to a dedicated Redis instance to exercise cross-client atomic consumption, replay races, TTL and concurrent counter updates. Real browser/platform-authenticator accessibility testing and multi-instance Redis integration testing are required before production rollout. Passing these tests does not certify resistance to all bots or autonomous agents.

Compilation runs in at most two worker threads per process with a ten-second timeout; excess jobs receive 503. Storage and request limits reduce resource abuse, but an upstream proxy/CDN still needs capacity controls. Session eviction can invalidate in-flight development requests. Individual public IP limits can still affect users sharing a NAT.

WebAuthn implementation follows the [SimpleWebAuthn server API](https://simplewebauthn.dev/docs/packages/server); browser helpers use its matching browser package.

## Security migration: explicit demo mode

Adaptive issuance now requires an independent `authorize(req, action)` callback in every environment. For local demonstrations only, pass `{ allowInsecureDemo: true }` to `AdaptiveChallenge` or `createServer`. Production still requires independent authorization; do not expose demo mode publicly. The standalone server intentionally fails without an authorization configuration.

Local rate limits evict expired or clean entries first via an O(1) index while preserving active bans/cooldowns, and session stores reserve subnet slots atomically before compilation (`reserve`/`release`). Both local and Redis session stores (`RedisSessions.reserve`/`release`/`set`) enforce per-subnet quotas atomically across Cluster-tagged Lua keys. Always size capacity for expected traffic and monitor `429` responses.

Encrypted submissions require canonical base64, P-256 keys and 12-byte IVs. Missing hardware evidence earns no hardware credit, malformed telemetry fails scoring, and client timing earns no PoW bonus. Passkey-issued CAPTCHA tokens establish a verification event, not the application account identity or permission to access it.

Validation: `npm test`, `npm run test:passkeys`, and `npm run test:report`. Run `npm run test:redis` with `TEST_REDIS_URL` pointing to a dedicated instance before deploying Redis changes.

## Redis state security migration

Encrypted Redis records are now authenticated against their full storage key
(including namespace). Copying ciphertext between keys or namespaces is rejected.
This closes a record-substitution weakness for an attacker with Redis write
access; it does not protect against deletion, rollback at the same key, or a
compromised Redis server. Keep Redis isolated and access-controlled.

Credential counter updates now preserve the original expiration instead of
renewing enrollment for another year on every authentication. Explicit TTLs
passed to `RedisState.update` still replace the expiration.

Existing encrypted records are incompatible with this change. Do not mix old
and new instances against the same state. Before deployment, stop issuers and
verifiers and drain outstanding tokens and challenges. Plan an offline migration
of trusted credentials to the new authenticated format while preserving their
remaining TTL, or require trusted re-enrollment. Never add a fallback that accepts
unbound ciphertext. Keep replay state until all previously issued tokens expire;
do not flush a live Redis database. Back up state before migration.

Run `TEST_REDIS_URL=<dedicated-test-instance> npm run test:redis` to exercise
cross-client atomic operations, record substitution rejection, and expiration
preservation against a real Redis server.

## Passkey relying-party isolation migration

Passkey tickets, challenges and credentials now use a `passkeys:v2:` namespace
scoped to both the configured relying-party ID and exact origin. Replicas with
identical configuration share state; different origins (including ports) do not.
Previously, a software authenticator enrolled on one site could authenticate on
another site sharing the same store, and enrollment tickets could cross sites.
The server now enforces isolation independently of browser/authenticator behavior.

Existing passkey records are not automatically adopted. Before deploying, stop
old issuers, drain pending challenges and tokens, and either require trusted
re-enrollment or migrate records offline using independently verified ownership
of each credential. Legacy records do not contain sufficient relying-party
metadata to infer ownership safely. Do not copy every credential into every new
namespace or fall back to the old global keys. Coordinate this with the encrypted
Redis state migration above and preserve remaining credential TTLs.

`npm run test:passkeys` checks a real signed cross-relying-party authentication
attempt, enrollment-ticket isolation, exact-origin separation, and same-site
replica interoperability, in addition to the normal WebAuthn flow.

## Explicit passkey ceremony policy

The passkey service accepts same-origin ceremonies only. Registration and
assertion client data with `crossOrigin: true`, a non-boolean cross-origin value,
or a `topOrigin` field are rejected. Missing `crossOrigin` remains supported for
older clients; explicit `false` is accepted. This intentionally excludes
cross-origin iframe integrations. Client data is still verified cryptographically
by SimpleWebAuthn; these checks add policy and do not replace signature checks.

Actions must be a nonempty array of nonempty strings (at most 128 characters).
Authentication checks the current allowed-action set when verifying a pending
challenge and again before issuing a token. Removing an action blocks outstanding
challenges on that instance; deploy policy changes consistently across replicas.
Previously issued tokens remain valid until expiry unless the relying application
rejects that action itself.

Configured origins require HTTPS. Non-production development may use HTTP on
`localhost`, `127.0.0.1`, or `[::1]`. Configure a trusted TLS-terminating proxy using
the proxy guidance above. The tests cover insecure-origin rejection, valid local
development, signed cross-origin responses, and removal of an in-flight action.

These controls do not prove humanity or prevent an enrolled account from using
automation. Trusted enrollment, account authorization/revocation, application
session security, and distributed abuse limits remain deployment responsibilities.

## Puzzle work gate and demo-token isolation

`POST /attest` now requires a valid, fresh solution to its own server-issued
initial PoW before invoking scoring or generating a visual/PoW step-up. Missing,
wrong, expired, or unrelated work receives HTTP 403 and consumes the session.
Client-reported difficulty and `serverVerified` flags cannot satisfy this gate.
This adds a work cost; it does not make the public puzzle impossible for bots.

All newly issued tokens carry a signed boolean `demo` claim. Adaptive issuance
without an independent authorization callback marks tokens `demo: true`, including
high-telemetry scores and successful visual/PoW challenges. Normal verification,
shared-store verification and relying-party middleware reject these tokens.
Explicit `allowInsecureDemo: true` on the direct verifier permits local testing
only; production verification always rejects demo tokens. Do not use that test
option for protected application routes. Demo mode must be enabled with the
boolean `true`, not a truthy configuration string.

Tokens missing the new claim are rejected, since old tokens cannot distinguish
puzzle-only issuance from independent authorization. Coordinate issuer/verifier
upgrades: stop old issuance, drain outstanding tokens (maximum 60-second TTL plus
5 seconds of verifier skew), then switch all replicas together. Clients with
outstanding tokens must obtain new ones. Custom issuers calling `issueToken`
remain trusted server code and must only issue `demo: false` after independent
verification; never expose issuance options to request bodies.

The static glyph font can still be learned by OCR, and the public PoW algorithm
can be optimized. Encryption delivers the image to the client and does not hide
it from that client. Typing timings, `isTrusted` summaries, and telemetry are
client-controlled evidence. Successful puzzle solving therefore cannot replace
trusted enrollment, passkey verification, or application authorization. This
change deliberately avoids increasing visual distortion or CPU cost without
measured human usability and bot-resistance evidence.

## Token parser and mapped-address hardening

Malformed token headers are rejected without coercing untrusted algorithm values
to strings. This prevents an object-valued `alg` from throwing through the
verification API or middleware. All three token segments must use canonical,
unpadded base64url. Tokens with whitespace, ignored punctuation, padding, or
noncanonical trailing bits are rejected; tokens produced by `issueToken` already
use the required encoding.

Hexadecimal IPv4-mapped IPv6 addresses (for example `::ffff:c000:201`) now map to
the corresponding IPv4 /24 (`192.0.2.0/24`), matching dotted mapped addresses.
Previously these hex addresses all shared the IPv6 zero-prefix /48, allowing
cross-network token acceptance when that address format reached the issuer and
verifier. Existing tokens bound to that incorrect subnet are rejected and clients
must obtain fresh tokens. Native IPv6 retains its /48 policy.

## Restart and IP-identity migration

Production synchronous verification now accepts only tokens issued by the same
process. Separate issuer/verifier processes must use `verifyTokenAsync` with one
retained shared nonce store (or middleware configured with that store), including
when `ATTESTATION_STATE_MODE=single-process` was previously used. Shared replay
storage must retain its contents for the complete token validity period; deleting
or restoring an older replay database can still permit replay. Do not mix local
and shared verification for the same protected operation.

During upgrade, tokens without a matching process identity are rejected by local
production verification. Clients must obtain new tokens. Restarted instances must
not restore a previous process identity from configuration or disk. Shared-store
verification continues to accept tokens from other issuer processes.

`getClientIP` now canonicalizes both socket and trusted forwarded addresses:
IPv4-mapped IPv6 becomes dotted IPv4, and native IPv6 becomes eight lowercase
hexadecimal groups. Valid mixed IPv4/IPv6 notation is supported. Present malformed
trusted forwarding headers yield `unknown` instead of the proxy's IP. Token
verification rejects that identity; fix proxy formatting rather than relying on
fallback. Pending challenges may need restarting during a rolling upgrade because
stored request identities use the old format. Rate-limit and session-quota keys
also change for previously noncanonical addresses; deploy consistently across
replicas. IP parsing rejects ambiguous leading-zero IPv4 and invalid scoped forms.

Run `node test_restart_binding.js` for independent production verifier-process
checks, and `node test_ip_identity.js` for canonical rate/quota identities and
forwarded-address handling. Both suites also run under `npm test`.
