/**
 * server.js — Air-Gapped Attestation Microservice
 *
 * A single-file HTTP server using only `node:http` + `node:crypto`.
 * Zero external dependencies.
 *
 * Endpoints:
 *   POST /attest   – accept telemetry, compute score, return signed token
 *   GET  /pubkey   – return the Ed25519 public key (PEM)
 *   GET  /health   – liveness probe
 *
 * Run:   node attestation/server.js [port]
 */

"use strict";

const http = require("node:http");
const { normalizeOrigin, requestHostOrigin, requestOrigin, collectorEmbeddingOrigin } = require("./origin");
const { RateLimiter } = require("./rate_limiter");
const { AdaptiveChallenge } = require("./adaptive_challenge");
const { maskIP, getClientIP } = require("./ip_mask");
const { publicKeyPem } = require("./keys");
const { emitSecurityWarning } = require("./security_log");
const { TelemetryMonitor } = require("./telemetry_monitor");
const { parseEdgeFpSecret, verifyEdgeFingerprint, mergeEdgeHeaderCheck } = require("./header_check");
const { createMiddleware, createDecryptHandler, SessionStore } = require("../compiler/middleware");

const PORT = parseInt(process.argv[2], 10) || 3100;
const rateKey = (req) => maskIP(getClientIP(req));

function parsePositiveIntEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function createServer({ sessionStore = new SessionStore(), allowInsecureDemo = false, logger = null, tokenIssuanceAlertPerMinute = parsePositiveIntEnv("ATTESTATION_ISSUANCE_ALERT_PER_MIN", 100), monitor = new TelemetryMonitor({ issuanceLimitPerMinute: tokenIssuanceAlertPerMinute }), adaptive = new AdaptiveChallenge(new SessionStore(10_000, 60_000), { allowInsecureDemo, logger, monitor }), allowedOrigins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(",").map(s => s.trim()) : [], rateLimit = {}, rateLimiter = new RateLimiter(rateLimit), passkeys = null, edgeFpSecret = undefined } = {}) {
if (process.env.NODE_ENV === "production" && process.env.ATTESTATION_STATE_MODE !== "single-process" && !(sessionStore.distributed && adaptive.store.distributed && rateLimiter.distributed))
  throw new Error("Local state requires ATTESTATION_STATE_MODE=single-process; clustered deployment is unsupported");
const configuredEdgeSecret = parseEdgeFpSecret(edgeFpSecret);
if (configuredEdgeSecret && process.env.TRUST_PROXY !== "1") {
  if (process.env.NODE_ENV === "production") {
    throw new Error("edgeFpSecret / EDGE_FP_SECRET requires TRUST_PROXY=1 in production");
  }
  emitSecurityWarning(logger, "edge_fp_trust_proxy_disabled", {
    reason: "edge_fp_secret_configured_without_trust_proxy",
  });
}
const origins = new Set(allowedOrigins.map(value => { const origin = normalizeOrigin(value); if (!origin) throw new Error("invalid allowed origin"); return origin; }));
const collectorMiddleware = createMiddleware({ attestEndpoint: "/attest", sessionStore });

function noteTokenIssuance(result, req) {
  if (!result || (result.status !== "passed" && typeof result.token !== "string")) return;
  const stats = monitor.recordIssuance();
  if (stats.burst) {
    emitSecurityWarning(logger, "token_issuance_burst", {
      subnet: rateKey(req),
      count: stats.count,
      threshold: stats.threshold,
      windowMs: stats.windowMs,
    });
  }
}

/* ------------------------------------------------------------------ */
/*  Safe IP extraction (Vuln 5 fix)                                    */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/*  Request body parser (JSON, capped at 64 KB)                        */
/* ------------------------------------------------------------------ */

function readBody(req, maxBytes = 65_536, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    let timer = null;
    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("close", onClose);
    };
    const finish = (err, buf) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) reject(err);
      else resolve(buf);
    };
    const onData = (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.pause();
        finish(Object.assign(new Error("payload too large"), { status: 413 }));
      } else {
        chunks.push(chunk);
      }
    };
    const onEnd = () => finish(null, Buffer.concat(chunks));
    const onError = (err) => finish(err);
    const onClose = () => {
      if (!settled) finish(new Error("request aborted"));
    };
    timer = setTimeout(() => {
      req.pause();
      finish(Object.assign(new Error("request body timeout"), { status: 408 }));
    }, timeoutMs);
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("close", onClose);
  });
}

/* ------------------------------------------------------------------ */
/*  Route handlers                                                     */
/* ------------------------------------------------------------------ */

// POST /attest handler — mandatory ECDH decryption + server-verified PoW
const handleAttest = createDecryptHandler(sessionStore, async (telemetry, req, res, headerCheck, session) => {
  const key = rateKey(req);
  const effectiveHeaderCheck = (configuredEdgeSecret && process.env.TRUST_PROXY === "1")
    ? mergeEdgeHeaderCheck(headerCheck, verifyEdgeFingerprint(req, configuredEdgeSecret))
    : headerCheck;
  const result = await adaptive.assess(telemetry, req, effectiveHeaderCheck, session, await rateLimiter.penalty(key));
  if (result.status === "passed") await rateLimiter.success(key);
  noteTokenIssuance(result, req);
  return json(res, 200, result);
}, async (req) => {
  const key = rateKey(req);
  await rateLimiter.failure(key);
  const penalty = await rateLimiter.penalty(key);
  if (penalty > 0) emitSecurityWarning(logger, "attest_failure_penalty", { subnet: key, reputationPenalty: penalty });
});

async function handleChallenge(req, res) {
  const key = rateKey(req);
  try {
    const body = JSON.parse((await readBody(req)).toString("utf8"));
    const result = await adaptive.verify(body, req);
    await rateLimiter.success(key);
    noteTokenIssuance(result, req);
    return json(res, 200, result);
  } catch (err) {
    await rateLimiter.failure(key);
    if (res.writableEnded) return;
    if (err && (err.status === 413 || err.status === 408)) {
      res.setHeader("Connection", "close");
      res.once("finish", () => req.destroy());
      return json(res, err.status, { status: "failed", error: err.status === 413 ? "Payload too large" : "Request body timeout" });
    }
    return json(res, 403, { status: "failed", error: "Challenge failed or expired. Start again." });
  }
}

function handlePubkey(_req, res) {
  res.writeHead(200, {
    "Content-Type": "application/x-pem-file",
    "Cache-Control": "public, max-age=86400",
  });
  res.end(publicKeyPem);
}

function handleHealth(_req, res) {
  json(res, 200, { status: "ok", uptime: process.uptime() });
}

/* ------------------------------------------------------------------ */
/*  Router                                                             */
/* ------------------------------------------------------------------ */

const server = http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");

  const url = req.url?.split("?")[0];
  const isCollectorScript = req.method === "GET" && url === "/collector.js";
  const origin = isCollectorScript ? collectorEmbeddingOrigin(req) : requestOrigin(req);
  const host = requestHostOrigin(req);
  const crossSiteWithoutOrigin = req.headers.origin === undefined && req.headers["sec-fetch-site"] === "cross-site";
  if (isCollectorScript && crossSiteWithoutOrigin && !req.headers.referer) {
    return json(res, 403, { error: 'Cross-site script requires crossorigin="anonymous" or Referer' });
  }
  if (!host || !origin || (!isCollectorScript && crossSiteWithoutOrigin) || (origin !== host && !origins.has(origin))) {
    return json(res, 403, { error: "Origin not allowed" });
  }
  res.setHeader("Vary", "Origin");
  if (req.headers.origin !== undefined) res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Attestation-Token");

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  try {
  if (["/collector.js", "/attest", "/attest/verify-challenge"].includes(url) || url?.startsWith("/passkeys/")) {
    const key = rateKey(req);
    const limit = await rateLimiter.check(key);
    if (!limit.allowed) {
      emitSecurityWarning(logger, "rate_limit_blocked", { subnet: key, retryAfter: limit.retryAfter, status: 429 });
      res.setHeader("Retry-After", String(limit.retryAfter));
      return json(res, 429, { error: "Too many requests" });
    }
  }

    if (passkeys && url?.startsWith("/passkeys/") && req.method === "POST") {
      try {
        const pkOut = await passkeys.handle(url.slice(10), JSON.parse((await readBody(req)).toString("utf8")), req);
        noteTokenIssuance(pkOut, req);
        return json(res, 200, pkOut);
      }
      catch (err) {
        await rateLimiter.failure(rateKey(req));
        if (res.writableEnded) return;
        if (err && (err.status === 413 || err.status === 408)) {
          res.setHeader("Connection", "close");
          res.once("finish", () => req.destroy());
          return json(res, err.status, { error: err.status === 413 ? "Payload too large" : "Request body timeout" });
        }
        return json(res,403,{error:"Passkey request failed"});
      }
    }
    if (url === "/collector.js" && req.method === "GET") return await collectorMiddleware(req, res);
    if (url === "/attest/verify-challenge" && req.method === "POST") return await handleChallenge(req, res);
    if (url === "/attest" && req.method === "POST") return await handleAttest(req, res);

    if (url === "/pubkey" && req.method === "GET")  return handlePubkey(req, res);
    if (url === "/health" && req.method === "GET")  return handleHealth(req, res);

    json(res, 404, { error: "not found" });
  } catch (err) {
    console.error("[attestation] unhandled error:", err);
    if (!res.writableEnded) json(res, 500, { error: "internal server error" });
  }
});

server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;

return server;
}
if (require.main === module) {
  const allowInsecureDemo = process.env.ALLOW_INSECURE_DEMO === "1" && process.env.NODE_ENV !== "production";
  if (!allowInsecureDemo) {
    console.error(
      "[attestation] Refusing to start without a server-side authorization policy. " +
      "Configure createRedisDeployment() / createServer({ adaptive }) for production, " +
      "or set ALLOW_INSECURE_DEMO=1 (with NODE_ENV !== 'production') for local demo mode."
    );
    process.exit(1);
  }
  console.warn("[attestation] Starting in ALLOW_INSECURE_DEMO=1 mode (do not expose in production)");
  createServer({ allowInsecureDemo: true }).listen(PORT, () => console.log(`[attestation] listening on :${PORT}`));
}
module.exports = { createServer };

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

function json(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}
