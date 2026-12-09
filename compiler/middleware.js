/**
 * middleware.js — HTTP Middleware for Serving Polymorphic Bundles
 */

"use strict";

const { extractHeaderProfile, verifyHeaderConsistency } = require("../attestation/header_check");
const { collectorEmbeddingOrigin } = require("../attestation/origin");
const { compileAsync } = require("./compile_async");
const { decryptTelemetry, validateEnvelope } = require("./ecdh_session");
const { generateChallenge, verifyPoW } = require("../pow_verifier");
const { getPowDomain } = require("../pow/scratchpad");
const { maskIP, getClientIP } = require("../attestation/ip_mask");
const { SessionStore } = require("./session_store");

function parsePowDifficultyEnv() {
  const raw = process.env.POW_DIFFICULTY;
  if (raw === undefined || raw === "") return 16;
  if (!/^\d+$/.test(raw)) {
    throw new Error("Invalid POW_DIFFICULTY: expected integer in [12, 24]");
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 12 || parsed > 24) {
    throw new Error("Invalid POW_DIFFICULTY: expected integer in [12, 24]");
  }
  return parsed;
}

/**
 * Create an HTTP handler that serves a unique polymorphic bundle on every request.
 */
function createMiddleware(opts = {}) {
  const {
    attestEndpoint = "/attest",
    deadCodeBlocks = 8,
    sessionStore   = new SessionStore(),
    powDifficulty  = parsePowDifficultyEnv(),
    powDomain      = getPowDomain(),
  } = opts;
  if (!Number.isInteger(powDifficulty) || powDifficulty < 12 || powDifficulty > 24) {
    throw new Error("Invalid powDifficulty: expected integer in [12, 24]");
  }

  async function handler(req, res, next) {
    let reservationId = null;
    try {
      const subnet = maskIP(getClientIP(req));
      if (typeof sessionStore.reserve === "function") {
        reservationId = await sessionStore.reserve(subnet);
        if (!reservationId) {
          res.writeHead(429, { "Retry-After": "60" });
          return res.end("Session capacity reached");
        }
      } else if (!await sessionStore.canAccept(subnet)) {
        res.writeHead(429, { "Retry-After": "60" });
        return res.end("Session capacity reached");
      }
      const { challenge, issuedAt } = generateChallenge();
      const difficulty = powDifficulty;

      const { bundle, buildId, ecdhKeyPair, stats, expectedVmState } = await compileAsync({
        attestEndpoint,
        deadCodeBlocks,
        powChallenge: challenge,
        powDifficulty: difficulty,
        powDomain,
      });

      if (ecdhKeyPair) {
        const headerProfile = extractHeaderProfile(req);
        const embeddedOrigin = collectorEmbeddingOrigin(req);
        if (embeddedOrigin) headerProfile.origin = embeddedOrigin;
        const stored = await sessionStore.set(ecdhKeyPair.id, {
          keyPair: ecdhKeyPair,
          expectedVmState,
          ipSubnet: subnet,
          headerProfile,
          createdAt: Date.now(),
          pow: { challenge, difficulty, domain: powDomain, issuedAt },
        }, reservationId);
        reservationId = null;
        if (!stored) {
          res.writeHead(429, { "Retry-After": "60" });
          return res.end("Session capacity reached");
        }
      } else if (reservationId && typeof sessionStore.release === "function") {
        await sessionStore.release(reservationId);
        reservationId = null;
      }

      res.writeHead(200, {
        "Content-Type":  "application/javascript; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma":        "no-cache",
        "Expires":       "0",
        "X-Build-Id":    buildId,
        "X-Content-Length": String(Buffer.byteLength(bundle)),
        "Content-Length":   String(Buffer.byteLength(bundle)),
      });
      res.end(bundle);

      console.log(
        `[compiler] build=${buildId} strings=${stats.strings} ` +
        `ids=${stats.identifiers} dead=${stats.deadBlocks} ` +
        `bytes=${stats.bytes}`
      );
    } catch (err) {
      if (reservationId && typeof sessionStore.release === "function") {
        try { await sessionStore.release(reservationId); } catch {}
      }
      console.error("[compiler] compilation failed:", err);
      if (typeof next === "function") return next(err);
      const headers = { "Content-Type": "application/json" };
      if (err.retryAfter) headers["Retry-After"] = String(err.retryAfter);
      res.writeHead(err.status || 500, headers);
      res.end(JSON.stringify({ error: err.status === 503 ? "compiler busy" : "compilation failed" }));
    }
  }

  handler.sessionStore = sessionStore;
  return handler;
}

/**
 * Create a handler for POST /attest that decrypts the ECDH-encrypted
 * telemetry and forwards the plaintext to the scoring pipeline.
 */
function readEncryptedBody(req, maxBytes = 65_536, timeoutMs = 10_000) {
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

function createDecryptHandler(sessionStore, onTelemetry, onFailure = () => {}) {
  return async function decryptHandler(req, res) {
    try {
      let rawBody;
      try {
        rawBody = await readEncryptedBody(req);
      } catch (readErr) {
        if (readErr && (readErr.status === 413 || readErr.status === 408)) {
          await onFailure(req);
          if (!res.writableEnded) {
            res.setHeader("Connection", "close");
            res.once("finish", () => req.destroy());
            res.writeHead(readErr.status, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: readErr.status === 413 ? "payload too large" : "request body timeout" }));
          }
          return;
        }
        throw readErr;
      }

      let body;
      try {
        body = JSON.parse(rawBody.toString("utf-8"));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "invalid JSON" }));
      }

      if (!body || !body.cpk || !body.iv || !body.ct || !body.sid) {
        res.writeHead(403, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "missing or invalid encrypted payload envelope" }));
      }

      validateEnvelope(body);
      const session = await sessionStore.consume(body.sid);
      if (!session) {
        res.writeHead(403, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "unknown or expired session" }));
      }

      const keyPair = session.keyPair || session;
      const currentProfile = extractHeaderProfile(req);
      if (session.headerProfile && ["origin", "host"].some(field =>
          session.headerProfile[field] !== currentProfile[field])) {
        await onFailure(req);
        res.writeHead(403, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "Session origin mismatch" }));
      }
      const plaintext = decryptTelemetry(body, keyPair.privateKey, session.expectedVmState);

      const clientPoW = plaintext.pow || {};
      const expectedChallenge = session.pow?.challenge;
      const expectedDifficulty = session.pow?.difficulty || 16;
      const issuedAt = session.pow?.issuedAt ||
        (expectedChallenge ? parseInt(expectedChallenge.split(".")[0], 10) : Date.now());

      let powVerification = { valid: false, reason: "challenge mismatch" };
      if (expectedChallenge && clientPoW.challenge === expectedChallenge) {
        powVerification = verifyPoW({
          challenge: expectedChallenge,
          nonce: clientPoW.nonce,
          difficulty: expectedDifficulty,
          issuedAt,
          domain: session.pow?.domain || getPowDomain(),
        });
      }

      // Overwrite client-reported PoW with server's verification
      if (!powVerification.valid) {
        await onFailure(req);
        res.writeHead(403, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: "Invalid or expired proof of work" }));
      }
      plaintext.pow = {
        serverVerified: powVerification.valid,
        difficulty: expectedDifficulty,
        durationMs: clientPoW.durationMs,
        hash: powVerification.hash,
        reason: powVerification.reason,
      };

      const sessionAgeMs = Number.isFinite(session.createdAt) ? Math.max(0, Date.now() - session.createdAt) : undefined;
      return await onTelemetry(plaintext, req, res,
        verifyHeaderConsistency(session.headerProfile, extractHeaderProfile(req), plaintext),
        { ...session, sessionId: body.sid, clientPublicKey: body.cpk, sessionAgeMs });
    } catch (err) {
      try { await onFailure(req); } catch {}
      console.error("[attest] decrypt error:", err.message);
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "invalid payload" }));
    }
  };
}

if (require.main === module) {
  const allowInsecureDemo = process.env.ALLOW_INSECURE_DEMO === "1" && process.env.NODE_ENV !== "production";
  if (!allowInsecureDemo) {
    console.error(
      "[compiler] Refusing to start without a server-side authorization policy. " +
      "Configure createServer({ adaptive }) for production, " +
      "or set ALLOW_INSECURE_DEMO=1 (with NODE_ENV !== 'production') for local demo mode."
    );
    process.exit(1);
  }
  const port = parseInt(process.argv[2], 10) || 3200;
  console.warn("[compiler] Starting in ALLOW_INSECURE_DEMO=1 mode (do not expose in production)");
  require("../attestation/server").createServer({ allowInsecureDemo: true }).listen(port, () => {
    console.log(`[compiler] listening on :${port}`);
  });
}

module.exports = {
  createMiddleware,
  createDecryptHandler,
  SessionStore,
};
