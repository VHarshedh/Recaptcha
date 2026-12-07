# Security Migrations & Upgrade Notes

Historical hardening upgrades that alter token wire claims, Redis storage encoding, proxy behavior, or default authorization policies.

## 1. Explicit Demo Mode & Independent Authorization
- `AdaptiveChallenge` and `createServer()` require an independent `authorize(req, action)` or `authBypass(req, action)` callback in every environment unless `{ allowInsecureDemo: true }` is explicitly enabled in non-production.
- Production standalone startup (`node attestation/server.js`) refuses to boot without an authorization policy.

## 2. Puzzle Work Gate & Demo-Token Isolation (`demo` claim)
- `POST /attest` enforces single-use session consumption and a server-verified scratchpad PoW solution before scoring telemetry.
- All tokens carry a signed `demo` boolean claim. `verifyToken`, `verifyTokenAsync`, and `attestationMiddleware` reject `demo: true` tokens unless direct `verifyToken(..., { allowInsecureDemo: true })` is used strictly in tests.
- Coordinated upgrade: drain active tokens (max `60s` TTL + `5s` skew) when upgrading from pre-`demo` token formats.

## 3. Signed `X-Edge-FP` & Production `TRUST_PROXY=1` Guardrail
- Enabling `edgeFpSecret` / `EDGE_FP_SECRET` with `TRUST_PROXY !== "1"` throws on startup when `NODE_ENV=production` and logs `"edge_fp_trust_proxy_disabled"` in non-production.
- Deploy `edge-proxy/` (or an equivalent edge TLS proxy signing `X-Edge-FP`) before enabling `EDGE_FP_SECRET` in production.

## 4. Hardware-Bound FIDO2 Passkeys (`attestation/passkeys.js`)
- `requireHardwareBound` defaults to `false` so existing `fmt: "none"` / synced-passkey flows continue working.
- Enabling `requireHardwareBound: true` rejects `multiDevice`, `credentialBackedUp: true`, `fmt: "none"`, self-attested keys without `x5c`, unlisted AAGUIDs, and untrusted certificate chains using offline `crypto.X509Certificate` validation.

## 5. Passkey Relying-Party Isolation & Same-Origin Ceremony Policy
- Credentials, tickets, and challenges use a `passkeys:v2:<sha256([rpID, origin])>:` key namespace so credentials cannot cross relying parties or ports sharing one store.
- Client data with `crossOrigin: true`, non-boolean `crossOrigin`, or `topOrigin` is rejected; `Passkeys.actions` validates both challenge creation and token issuance.
- Legacy passkeys enrolled prior to `passkeys:v2:` are not automatically migrated; require re-enrollment or offline verified ownership migration.

## 6. Redis AEAD Key-Binding & Cluster Hash Tags
- Redis values are authenticated with the full storage key as AAD, preventing ciphertext substitution between keys/namespaces; credential counter updates preserve original expiration TTLs.
- Redis rate-limit and session Lua scripts use `{<hash>}` tags for Redis Cluster compatibility.
- Old ciphertext written without key binding is rejected after upgrade; drain active tokens/challenges and plan re-enrollment or offline re-encryption.

## 7. Process-Local Restart Binding, Mapped-IP & Token Parsing Hardening
- Production synchronous `verifyToken` rejects tokens from other processes or prior restarts (require `ATTESTATION_STATE_MODE=single-process`); multi-instance setups must use `verifyTokenAsync` with shared `nonceStore`.
- All three JWS segments require canonical unpadded base64url; non-string `alg` headers fail closed.
- Hex IPv4-mapped IPv6 addresses (`::ffff:c000:201`) normalize to dotted IPv4 `/24` subnets consistent with `getClientIP`.
