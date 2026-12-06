/**
 * middleware.js — HTTP Middleware for Serving Polymorphic Bundles
 */

"use strict";

const { extractHeaderProfile, verifyHeaderConsistency } = require("../attestation/header_check");
const { compileAsync } = require("./compile_async");
const { decryptTelemetry, validateEnvelope } = require("./ecdh_session");
const { generateChallenge, verifyPoW } = require("../pow_verifier");
const { maskIP, getClientIP } = require("../attestation/ip_mask");
const { SessionStore } = require("./session_store");

/**
 * Create an HTTP handler that serves a unique polymorphic bundle on every request.
 */
function createMiddleware(opts = {}) {
  const {
    attestEndpoint = "/attest",
    deadCodeBlocks = 8,
    sessionStore   = new SessionStore(),
  } = opts;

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
      const difficulty = 16;

      const { bundle, buildId, ecdhKeyPair, stats, expectedVmState } = await compileAsync({
        attestEndpoint,
        deadCodeBlocks,
        powChallenge: challenge,
        powDifficulty: difficulty,
      });

      if (ecdhKeyPair) {
        const stored = await sessionStore.set(ecdhKeyPair.id, {
          keyPair: ecdhKeyPair,
          expectedVmState,
          ipSubnet: subnet,
          headerProfile: extractHeaderProfile(req),
          pow: { challenge, difficulty, issuedAt },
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
function createDecryptHandler(sessionStore, onTelemetry, onFailure = () => {}) {
  return async function decryptHandler(req, res) {
    try {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 65_536) {
          res.writeHead(413);
          return res.end();
        }
        chunks.push(chunk);
      }

      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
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

      return await onTelemetry(plaintext, req, res,
        verifyHeaderConsistency(session.headerProfile, extractHeaderProfile(req), plaintext),
        { ...session, sessionId: body.sid, clientPublicKey: body.cpk });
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
