/**
 * verifier.js — Attestation Token Verifier & Express-compatible Middleware
 */

"use strict";

const { getClientIP } = require("./ip_mask");
const { normalizeOrigin } = require("./origin");
const { verifyToken, verifyTokenAsync, _verifyDemoTokenForTest, nonceCache, CLOCK_SKEW_S } = require("./token_verify");

function sendJSON(res, status, body) {
  if (typeof res.status === "function") {
    return res.status(status).json(body);
  }
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

function attestationMiddleware(opts = {}) {
  // Trust application configuration, never caller-controlled request headers.
  for (const field of ["origin", "host"]) {
    if (!opts[field] || normalizeOrigin(opts[field]) !== opts[field])
      throw new TypeError("Explicit canonical " + field + " required");
  }
  if (typeof opts.action !== "string" || !opts.action || opts.action.length > 128) {
    throw new TypeError("Explicit action required (non-empty string, <= 128 chars)");
  }
  const {
    action,
    minScore = 0.70,
    header: customHeader = "x-attestation-token",
  } = opts;

  return function _attestationMiddleware(req, res, next) {
    let token;
    const authHeader = req.headers?.authorization;
    if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
      token = authHeader.slice(7).trim();
    } else {
      token = req.headers?.[customHeader.toLowerCase()];
    }

    if (!token) {
      return sendJSON(res, 403, { error: "missing attestation token" });
    }

    const clientIP = getClientIP(req);
    const verify = opts.nonceStore ? verifyTokenAsync : verifyToken;
    const checked = verify(token, { clientIP, action, minScore, nonceStore: opts.nonceStore, origin: opts.origin, host: opts.host });

    const finish = (result) => {
      if (!result.valid) {
        return sendJSON(res, 403, {
          error: "attestation failed",
          reason: result.reason,
        });
      }
      req.attestation = result.claims;
      next();
    };
    return checked && typeof checked.then === "function" ? checked.then(finish) : finish(checked);
  };
}

module.exports = {
  verifyToken,
  verifyTokenAsync,
  _verifyDemoTokenForTest,
  attestationMiddleware,
  nonceCache,
  CLOCK_SKEW_S,
};
