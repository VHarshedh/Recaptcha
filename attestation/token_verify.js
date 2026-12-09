"use strict";

const crypto = require("node:crypto");
const { publicKey, previousPublicKey } = require("./keys");
const { maskIP } = require("./ip_mask");
const { NonceCache } = require("./nonce_cache");

// Window = 2 minutes covers the max token TTL (60s) with generous margin.
const nonceCache = new NonceCache(120_000);
const CLOCK_SKEW_S = 5;
const SHARED_CHECK = Symbol("shared replay verification");
const DEMO_TEST_GUARD = Symbol("demo test verification");

function fail(reason) {
  return { valid: false, reason };
}

function fromBase64URL(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(padded, "base64").toString("utf-8");
}

function base64URLToBuffer(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(padded, "base64");
}

/**
 * Verify an Ed25519 attestation token.
 */
function verifyToken(token, opts = {}) {
  if (process.env.NODE_ENV === "production" && process.env.ATTESTATION_STATE_MODE !== "single-process" && opts[SHARED_CHECK] !== true)
    return fail("Local replay cache requires explicit single-process deployment");
  for (const field of ["action", "origin", "host", "clientIP"]) {
    if (typeof opts[field] !== "string" || !opts[field]) return fail("expected " + field + " required");
  }
  opts = { ...opts, minScore: opts.minScore === undefined ? 0.70 : opts.minScore };
  if (!Number.isFinite(opts.minScore) || opts.minScore < 0.70 || opts.minScore > 1) return fail("invalid minimum score");
  if (typeof token !== "string") return fail("token must be a string");
  if (token.length > 8192) return fail("token too large");

  if (opts.nowMs !== undefined && (!Number.isSafeInteger(opts.nowMs) || opts.nowMs < 0)) return fail("invalid clock");
  const parts = token.split(".");
  if (parts.length !== 3) return fail("malformed token: expected 3 dot-separated parts");

  // Require the canonical unpadded base64url wire format. Buffer's decoder
  // otherwise silently ignores punctuation, whitespace and padding aliases.
  for (const part of parts) {
    if (!/^[A-Za-z0-9_-]+$/.test(part) || Buffer.from(part, "base64url").toString("base64url") !== part)
      return fail("malformed token encoding");
  }
  const [headerB64, claimsB64, sigB64] = parts;

  let header;
  try {
    header = JSON.parse(fromBase64URL(headerB64));
  } catch {
    return fail("malformed header");
  }
  if (!header || typeof header !== "object" || Array.isArray(header) || header.alg !== "EdDSA" ||
      (header.typ !== "ATT+JWT" && header.typ !== "ATT-DEMO+JWT")) {
    return fail("unsupported token header");
  }
  const isDemoHeader = header.typ === "ATT-DEMO+JWT";

  const signingInput = Buffer.from(`${headerB64}.${claimsB64}`);
  const signature = base64URLToBuffer(sigB64);

  let sigValid;
  try {
    sigValid = crypto.verify(null, signingInput, publicKey, signature);
    if (!sigValid && previousPublicKey) {
      sigValid = crypto.verify(null, signingInput, previousPublicKey, signature);
    }
  } catch {
    return fail("signature verification threw");
  }
  if (!sigValid) return fail("invalid signature");

  let claims;
  try {
    claims = JSON.parse(fromBase64URL(claimsB64));
  } catch {
    return fail("malformed claims");
  }

  // Puzzle/telemetry demo results are not independent verification. Never
  // permit them at a production or staging relying party, and require an
  // explicit test-only guard (NODE_ENV === "test" or _verifyDemoTokenForTest).
  if (typeof claims?.demo !== "boolean") return fail("invalid demo marker");
  if (isDemoHeader !== claims.demo) return fail("token header/demo mismatch");
  const demoAuthorized = opts.allowInsecureDemo === true &&
    process.env.NODE_ENV !== "production" &&
    process.env.NODE_ENV !== "staging" &&
    (process.env.NODE_ENV === "test" || opts[DEMO_TEST_GUARD] === true);
  if ((isDemoHeader || claims.demo === true) && !demoAuthorized)
    return fail("Demo puzzle token cannot authorize access");

  if (process.env.NODE_ENV === "production" && opts[SHARED_CHECK] !== true &&
      claims?.instance !== require("./process_identity"))
    return fail("Token requires shared replay verification or its issuing process");

  if (!claims || typeof claims.score !== "number" || !Number.isFinite(claims.score) || claims.score < 0 || claims.score > 1) {
    return fail("missing or invalid score");
  }
  if (typeof claims.exp !== "number" || !Number.isSafeInteger(claims.exp)) return fail("missing or invalid exp");
  if (typeof claims.iat !== "number" || !Number.isSafeInteger(claims.iat)) return fail("missing or invalid iat");
  if (typeof claims.nonce !== "string" || !/^[a-f0-9]{32}$/.test(claims.nonce)) return fail("missing or invalid nonce");
  if (typeof claims.action !== "string") return fail("missing or invalid action");

  const nowS = typeof opts.nowMs === "number"
    ? Math.floor(opts.nowMs / 1000)
    : Math.floor(Date.now() / 1000);

  if (nowS > claims.exp + CLOCK_SKEW_S) {
    return fail(`token expired (exp=${claims.exp}, now=${nowS}, skew=${CLOCK_SKEW_S}s)`);
  }
  if (claims.iat > nowS + CLOCK_SKEW_S) {
    return fail(`token issued in the future (iat=${claims.iat}, now=${nowS})`);
  }
  if (claims.exp <= claims.iat) return fail("exp must be after iat");

  const ttl = claims.exp - claims.iat;
  if (ttl < 30 || ttl > 60) return fail(`TTL out of range: ${ttl}s (must be 30–60)`);

  if (claims.origin && typeof opts.origin !== "string") return fail("expected origin required");
  if (typeof opts.origin === "string" && claims.origin !== opts.origin) return fail("origin mismatch");
  if (claims.host && typeof opts.host !== "string") return fail("expected host required");
  if (typeof opts.host === "string" && claims.host !== opts.host) return fail("host mismatch");

  if (typeof opts.action === "string" && claims.action !== opts.action) {
    return fail(`action mismatch: expected "${opts.action}", got "${claims.action}"`);
  }

  if (typeof opts.clientIP === "string") {
    const expectedSubnet = maskIP(opts.clientIP);
    if (
      claims.ip_subnet === "unknown" ||
      expectedSubnet === "unknown" ||
      claims.ip_subnet !== expectedSubnet
    ) {
      return fail(`IP subnet mismatch: token="${claims.ip_subnet}", client="${expectedSubnet}"`);
    }
  }

  if (typeof opts.minScore === "number" && claims.score < opts.minScore) {
    return fail(`score ${claims.score} below threshold ${opts.minScore}`);
  }

  if (opts.skipNonce === true && process.env.NODE_ENV === "production" && opts[SHARED_CHECK] !== true) {
    return fail("Cannot skip production replay protection");
  }
  if (opts.skipNonce !== true) {
    if (!nonceCache.claim(claims.nonce)) {
      return fail("nonce already used (replay detected)");
    }
  }

  return { valid: true, claims };
}

async function verifyTokenAsync(token, opts = {}) {
  if (!opts.nonceStore || typeof opts.nonceStore.claim !== "function") return fail("Shared nonce store required");
  const result = verifyToken(token, { ...opts, skipNonce: true, [SHARED_CHECK]: true });
  if (!result.valid) return result;
  try {
    if (!await opts.nonceStore.claim(result.claims.nonce, 120000)) return fail("nonce already used (replay detected)");
    return result;
  } catch {
    return fail("Replay store unavailable");
  }
}

function _verifyDemoTokenForTest(token, opts = {}) {
  if (process.env.NODE_ENV === "production" || process.env.NODE_ENV === "staging") {
    return fail("Demo puzzle token cannot authorize access");
  }
  return verifyToken(token, { ...opts, allowInsecureDemo: true, [DEMO_TEST_GUARD]: true });
}

module.exports = {
  verifyToken,
  verifyTokenAsync,
  _verifyDemoTokenForTest,
  nonceCache,
  CLOCK_SKEW_S,
};
