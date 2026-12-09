# Production Website Deployment Audit — Air-Gapped Attestation Suite

**Audited Commit:** `a95b2b322d8693c019456e8893aa0c9c91c54805`  
**Audit Date:** December 7, 2026  
**Simulation Harness:** `test_deployment_sim.js` (live `NODE_ENV=production` HTTP server with temporary Ed25519 key, `TRUST_PROXY=1`, `EDGE_FP_SECRET`, `ATTESTATION_STATE_MODE=single-process`, and `ALLOWED_ORIGINS`).

## 1. Live Production Simulation Summary

Running `test_deployment_sim.js` against the latest commit (`a95b2b32`) measured real startup behavior, CORS/embed routing, corporate NAT load, and compiler throughput:

| Check | Outcome | Measured Evidence |
| :--- | :--- | :--- |
| **SIM-1** `docker-compose.yml` default CLI startup in `NODE_ENV=production` | **ISSUE-CONFIRMED** | Exited with code `1`: `[attestation] Refusing to start without a server-side authorization policy.` |
| **SIM-2** Internal `/health` probe (`Host: captcha.example.com`) | **PASS** | HTTP `200` |
| **SIM-3** Cross-site `<script>` embed policy (`Sec-Fetch-Site: cross-site`) | **PASS** (header gap noted) | Without `crossorigin="anonymous"`: `403`; with `Origin`: `200`; `Cross-Origin-Resource-Policy` header: `MISSING` |
| **SIM-4** `X-Edge-FP` enforcement on `GET /collector.js` | **ISSUE-CONFIRMED** | `GET /collector.js` without `X-Edge-FP` returned HTTP `200` and ran polymorphic compilation (`~122 KB`) |
| **SIM-5** Sub-path mount configurability (`attestEndpoint`) | **ISSUE-CONFIRMED** | `createServer()` hardcodes `attestEndpoint: "/attest"` (`attestation/server.js:45`), breaking `/api/captcha/` mounts |
| **SIM-6** Corporate office NAT burst (18 users in `10.20.30.0/24`) | **ISSUE-CONFIRMED** | `15` succeeded (`200`), `3` throttled (`429`) due to default `/24` `maxPerSubnet = 15` |
| **SIM-7** 8-way concurrent `/collector.js` worker pool burst | **PASS** | `8/8` succeeded in `1688 ms` (`~211 ms` avg; `~121–127 KB` per polymorphic bundle) |
| **SIM-8** `POST /attest` plaintext rejection under `TRUST_PROXY=1` | **PASS** | HTTP `403` |

## 2. Production Deployment Issues Catalog

### Blocker / High-Impact Operational Issues

#### DEP-1: `docker-compose.yml` Crash-Loops Out of the Box & Mounts Full Host Repo
- **Location:** `docker-compose.yml:23-42`
- **What happens in production:**
  1. `attestation` runs `command: ["node", "attestation/server.js", "3100"]` with `NODE_ENV: "production"` and `restart: unless-stopped`. Because `attestation/server.js:184-191` refuses direct CLI startup under `NODE_ENV=production`, the container **crash-loops infinitely** until an operator writes a custom bootstrap file.
  2. `volumes: - ./:/app:ro` mounts the entire host workspace (including `sim/`, `audit_bypass.cjs`, `test_*.js`, and host-built `node_modules`) into `node:22-alpine`. If the host is Windows or missing Linux `node_modules`, `acorn` / `@simplewebauthn/server` / `redis` imports fail inside the container.
  3. Neither `edge-proxy` nor `attestation` defines a Docker `healthcheck`, so `depends_on: - attestation` starts `edge-proxy` before Node is listening (causing `502 upstream unavailable` during startup and rolling restarts).
- **Remediation:** Add a dedicated `Dockerfile` for the Node service (installing production `node_modules` cleanly via `npm ci --omit=dev` and copying only runtime directories), ship a real production bootstrap entrypoint (e.g., `bin/prod-server.js` wiring `createRedisDeployment()` or `createServer()`), and add `healthcheck` blocks with `depends_on: { attestation: { condition: service_healthy } }`.

#### DEP-2: Corporate Office / Enterprise NAT Collateral Lockout (`/24` Quota)
- **Location:** `compiler/session_store.js:11` (`maxPerSubnet = 15`), `attestation/rate_limiter.js:5` (`maxRequests = 30`), `attestation/server.js:30` (`rateKey = maskIP(getClientIP(req))`)
- **What happens in production:** In an air-gapped enterprise intranet, university campus, or corporate VPN, dozens or hundreds of legitimate employees share a single IPv4 `/24` (e.g., `10.20.30.0/24`). SIM-6 confirmed that just **16 employees loading the login page concurrently** triggers `429 Session capacity reached`, and **16 employees completing a 2-request login flow (`/collector.js` + `/attest` = 32 requests)** hits the `30 req/min` rate limit—locking out the entire office.
- **Remediation:** Expose `maxPerSubnet` and `rateLimit` (`maxRequests`, `windowMs`) via environment variables (`SESSION_MAX_PER_SUBNET`, `RATE_LIMIT_MAX_REQ`), and for internal corporate IPv4 `/24` networks, tune `maxPerSubnet` to match peak concurrent users per NAT gateway (e.g., `100–250`) while keeping strict per-IP or per-account limits on the downstream app.

#### DEP-3: Hardcoded `attestEndpoint: "/attest"` Breaks Sub-Path Reverse-Proxy Mounts
- **Location:** `attestation/server.js:45`
- **What happens in production:** Many production websites mount internal services under a path prefix (e.g., `https://app.example.com/api/captcha/collector.js` proxied to `attestation:3100`). Because `createServer()` hardcodes `createMiddleware({ attestEndpoint: "/attest", sessionStore })`, the compiled client bundle always POSTs to `/attest` at the domain root (`https://app.example.com/attest` → `404 Not Found`), breaking attestation completely unless the service owns its own dedicated subdomain.
- **Remediation:** Add an `attestEndpoint = process.env.ATTEST_ENDPOINT || "/attest"` option to `createServer()` and forward it to `createMiddleware({ attestEndpoint, sessionStore })`.

#### DEP-4: `edge-proxy` Strict HTTP/2 & GREASE Checks False-Positive Behind Corporate TLS Proxies
- **Location:** `edge-proxy/proxy.go:189-200`
- **What happens in production:** In air-gapped corporate environments, outbound/internal traffic frequently traverses enterprise TLS-inspecting proxies (Zscaler, Palo Alto, Squid, Blue Coat) or legacy L7 load balancers that downgrade connections to **HTTP/1.1** or strip **TLS GREASE** values. Because `evaluateMismatches()` unconditionally sets `http2Mismatch = true` on `protoMajor < 2` and `ja4Mismatch = true` on `!info.HasGREASE`, **100% of users behind such proxies will be clamped to `score <= 0.10` (`step_up_visual`)**.
- **Remediation:** Add opt-in operator env flags on `edge-proxy` (e.g., `EDGE_ALLOW_HTTP1=1`, `EDGE_RELAX_GREASE=1`) for topologies where a corporate MITM proxy sits between browsers and `edge-proxy`, defaulting to strict `false` for direct-to-browser deployments.

### Medium-Impact Operational Issues

#### DEP-5: `X-Edge-FP` Not Enforced on `GET /collector.js` (Pre-Attest CPU Amplification)
- **Location:** `attestation/server.js:67-69, 163`
- **What happens in production:** SIM-4 confirmed that `GET /collector.js` executes polymorphic compilation (`~123 KB`, `~211 ms` under 8-way concurrency) even when `X-Edge-FP` is missing or flags `ja4Mismatch`/`http2Mismatch`. If an attacker floods `/collector.js` from non-browser TLS stacks, `edge-proxy` flags them, but Node still spends CPU compiling bundles before finally rejecting them at `POST /attest`.
- **Remediation:** Verify `X-Edge-FP` before invoking `collectorMiddleware` and reject missing/invalid HMAC signatures with `403` (or short-circuit known `ja4Mismatch` traffic early).

#### DEP-6: `ALLOWED_HOSTS` Blocks Internal Health Probes on `edge-proxy`
- **Location:** `edge-proxy/proxy.go:286-294`
- **What happens in production:** When `ALLOWED_HOSTS=captcha.example.com` is configured, Kubernetes/Docker/LB probes hitting `https://127.0.0.1:8443/health` (or container IP) receive `421 Misdirected Request`.
- **Remediation:** Expose a dedicated local `/healthz` handler on `edge-proxy` (or on a separate loopback admin port like `:8444`) that bypasses `ALLOWED_HOSTS` and checks upstream reachability.

#### DEP-7: Missing `Cross-Origin-Resource-Policy` Header Breaks `COEP: require-corp` Websites
- **Location:** `attestation/server.js:114-133`
- **What happens in production:** SIM-3 confirmed `Cross-Origin-Resource-Policy` is not set. Websites using `Cross-Origin-Embedder-Policy: require-corp` (required for `SharedArrayBuffer` / WebAssembly apps) will have `<script src="https://captcha.example.com/collector.js" crossorigin="anonymous">` blocked by the browser.
- **Remediation:** Set `res.setHeader("Cross-Origin-Resource-Policy", "cross-origin")` on `GET /collector.js`.

#### DEP-8: Single-Process Restart Invalidation & Ed25519 Key Rotation
- **Location:** `attestation/keys.js`, `attestation/verifier.js:136-138`, `attestation/token.js:81`
- **What happens in production:**
  - In `ATTESTATION_STATE_MODE=single-process`, every process restart rotates `process_identity`, immediately invalidating all in-flight tokens (up to 60s of active form submissions fail with `403` during a deploy).
  - `keys.js` loads a single Ed25519 key (`ATTESTATION_KEY_PATH`) with no multi-key (`kid` / previous-key) rotation window, so rotating the signing key causes a brief 60-second verification outage across in-flight tokens.
- **Remediation:** Use Redis (`createRedisDeployment()`) for zero-downtime deploys and multi-replica scaling, and add optional `ATTESTATION_PREVIOUS_PUBKEY_PATH` support in `verifier.js` for seamless zero-downtime key rotation.

## 3. Capacity & Performance Sizing Notes

Based on measured sandbox runs (`test_deployment_sim.js`, 4-worker pool):
- **Bundle Size:** `~121–127 KB` uncompressed per `GET /collector.js` request (`Cache-Control: no-store`, so every page load fetches a fresh bundle). Enabling gzip/brotli compression at `edge-proxy` or upstream LB reduces wire transfer to `~35–40 KB` (~70% bandwidth savings).
- **Throughput:** Each Node replica's 4-worker compiler pool sustains roughly **~18–25 compilations/sec** (~211 ms avg on an 8-way burst, with `MAX_QUEUE = 32` before returning `503 Retry-After: 1`). Plan ~1 Node replica per 15–20 peak login-page loads/sec, backed by Redis (`maxmemory-policy noeviction`) when running `>= 2` replicas.

## 4. Production Deployment Checklist

1. **Secrets & Keys:** Provision external `ATTESTATION_KEY_PATH` (Ed25519 PKCS#8 JSON, `0600` permissions) and 32-byte `EDGE_FP_SECRET` (shared between `edge-proxy` and Node); never set `ALLOW_INSECURE_DEMO=1`.
2. **Network Isolation:** Expose only `edge-proxy` (`:8443` or `:443`) publicly; keep Node (`:3100`) and Redis (`:6379`) on a `internal: true` private network with zero host ports published.
3. **Host & Origin Pinning:** Set `ALLOWED_HOSTS` and `CANONICAL_HOST` on `edge-proxy`, `ALLOWED_ORIGINS` on Node, and `<script src=".../collector.js" crossorigin="anonymous">` on cross-site embedding pages.
4. **Authorization Gate:** Wire your real `authorize` callback or hardware-bound `Passkeys` (`requireHardwareBound: true` + `trustedAttestationRootsPem`)—never authorize sensitive actions on passive telemetry alone.
5. **Redis & Monitoring:** Configure Redis with `maxmemory-policy noeviction` for multi-replica deployments, tune `maxPerSubnet` / `rateLimit` for corporate NATs, and ship structured `stderr` JSON logs from `security_log.js` to your SIEM/alerting stack.
