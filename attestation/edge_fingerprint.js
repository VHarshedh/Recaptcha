/**
 * edge_fingerprint.js — HMAC-Signed Proxy Edge Fingerprint Verification
 *
 * Verifies proxy-injected `X-Edge-FP` headers (`base64url(json).base64url(hmac)`)
 * using HMAC-SHA256 (`crypto.timingSafeEqual`) and <= 30s freshness bounds.
 */

"use strict";

const crypto = require("node:crypto");
const { getClientIP, normalizeIP } = require("./ip_mask");

const MAX_EDGE_FP_HEADER_LEN = 2048;
const DEFAULT_EDGE_FP_MAX_AGE_MS = 30_000;
const DEFAULT_EDGE_FP_CLOCK_SKEW_MS = 5_000;

function canonicalHost(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 512 || /[\s\x00-\x1f\x7f]/.test(trimmed)) return "";
  return trimmed;
}

function normalizedRequestPath(req) {
  if (typeof req?.url !== "string" || !req.url) return "";
  const rawPath = req.url.split("?")[0];
  return rawPath || "/";
}

function isOptionalBindingString(value) {
  if (value === undefined) return true;
  return typeof value === "string" && value.length > 0 && value.length <= 512 && !/[\x00-\x1f\x7f]/.test(value);
}

function isCanonicalBase64Url(segment) {
  if (typeof segment !== "string" || segment.length === 0 || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    return false;
  }
  return Buffer.from(segment, "base64url").toString("base64url") === segment;
}

/**
 * Parse and validate a 32-byte edge-fingerprint HMAC secret from an explicit
 * option (`Buffer` / encoded string / `null`) or `process.env.EDGE_FP_SECRET`.
 */
function parseEdgeFpSecret(secretOption = undefined) {
  if (secretOption === null || secretOption === false) return null;
  const raw = secretOption === undefined ? process.env.EDGE_FP_SECRET : secretOption;
  if (raw === undefined || raw === null || raw === "") return null;
  if (Buffer.isBuffer(raw)) {
    if (raw.length !== 32) {
      throw new Error("edgeFpSecret must be a 32-byte Buffer");
    }
    return Buffer.from(raw);
  }
  if (raw instanceof Uint8Array) {
    if (raw.byteLength !== 32) {
      throw new Error("edgeFpSecret must be 32 bytes");
    }
    return Buffer.from(raw);
  }
  if (typeof raw !== "string") {
    throw new Error("Invalid edgeFpSecret: expected 32-byte Buffer or encoded string");
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  if (/^[A-Za-z0-9_-]{43}$/.test(raw)) {
    const buf = Buffer.from(raw, "base64url");
    if (buf.length === 32 && buf.toString("base64url") === raw) {
      return buf;
    }
  }
  if (/^[A-Za-z0-9+/]{43}=$/.test(raw)) {
    const buf = Buffer.from(raw, "base64");
    if (buf.length === 32 && buf.toString("base64") === raw) {
      return buf;
    }
  }
  throw new Error("EDGE_FP_SECRET must be a 64-char hex or base64/base64url encoding of 32 bytes");
}

function normalizeEdgeClaims(claims, now = Date.now()) {
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) {
    throw new Error("Invalid edge fingerprint claims");
  }
  const ts = claims.ts === undefined ? now : claims.ts;
  const ja4Mismatch = Boolean(claims.ja4Mismatch);
  const http2Mismatch = Boolean(claims.http2Mismatch);
  const asnRisk = claims.asnRisk === undefined ? 0 : claims.asnRisk;
  const fpHash = claims.fpHash;
  if (typeof ts !== "number" || !Number.isFinite(ts)) {
    throw new Error("Invalid edge fingerprint timestamp");
  }
  if (typeof asnRisk !== "number" || !Number.isFinite(asnRisk) || asnRisk < 0 || asnRisk > 1) {
    throw new Error("Invalid edge fingerprint asnRisk");
  }
  if (typeof fpHash !== "string" || !/^[\x20-\x7e]{1,128}$/.test(fpHash)) {
    throw new Error("Invalid edge fingerprint fpHash");
  }
  const normalized = { ts, ja4Mismatch, http2Mismatch, asnRisk, fpHash };
  if (claims.method !== undefined) {
    if (typeof claims.method !== "string" || !claims.method.trim()) {
      throw new Error("Invalid edge fingerprint method");
    }
    normalized.method = claims.method.trim().toUpperCase();
  }
  if (claims.path !== undefined) {
    if (!isOptionalBindingString(claims.path)) {
      throw new Error("Invalid edge fingerprint path");
    }
    normalized.path = claims.path;
  }
  if (claims.host !== undefined) {
    const h = canonicalHost(claims.host);
    if (!h) {
      throw new Error("Invalid edge fingerprint host");
    }
    normalized.host = h;
  }
  if (claims.ip !== undefined) {
    const ip = normalizeIP(claims.ip);
    if (ip === "unknown") {
      throw new Error("Invalid edge fingerprint ip");
    }
    normalized.ip = ip;
  }
  return normalized;
}

/**
 * Sign an `X-Edge-FP` payload (`base64url(json).base64url(hmac)`) with HMAC-SHA256.
 */
function signEdgeFingerprint(claims, secret, { now = Date.now() } = {}) {
  const secretBuf = parseEdgeFpSecret(secret);
  if (!secretBuf) throw new Error("edgeFpSecret is required for signing");
  const normalized = normalizeEdgeClaims(claims, now);
  const encodedPayload = Buffer.from(JSON.stringify(normalized), "utf8").toString("base64url");
  const encodedSig = crypto.createHmac("sha256", secretBuf).update(encodedPayload).digest("base64url");
  return `${encodedPayload}.${encodedSig}`;
}

function failedEdgeResult({
  reason,
  anomaly,
  penalty,
  signatureValid = false,
  fresh = false,
  fpHash = null,
  asnRisk = 0,
  ts = null,
  ja4Mismatch = false,
  http2Mismatch = false,
}) {
  return {
    checked: true,
    valid: false,
    signatureValid,
    fresh,
    reason,
    ja4Mismatch,
    http2Mismatch,
    asnRisk,
    fpHash,
    ts,
    penalty,
    anomalies: [anomaly],
  };
}

/**
 * Verify the proxy-injected `X-Edge-FP` header using HMAC-SHA256 (`timingSafeEqual`)
 * and strict timestamp freshness (`<= 30s`).
 */
function verifyEdgeFingerprint(
  req,
  secret,
  {
    now = Date.now(),
    maxAgeMs = DEFAULT_EDGE_FP_MAX_AGE_MS,
    clockSkewMs = DEFAULT_EDGE_FP_CLOCK_SKEW_MS,
    requireRequestBinding = false,
  } = {}
) {
  const secretBuf = parseEdgeFpSecret(secret);
  if (!secretBuf) throw new Error("edgeFpSecret is required for verification");

  const raw = req?.headers?.["x-edge-fp"];
  if (raw === undefined || raw === "") {
    return failedEdgeResult({ reason: "missing_edge_fp", anomaly: "edge_fp_missing", penalty: 0.9 });
  }
  if (typeof raw !== "string" || raw.length > MAX_EDGE_FP_HEADER_LEN) {
    return failedEdgeResult({ reason: "malformed_edge_fp", anomaly: "edge_fp_malformed", penalty: 0.9 });
  }

  const parts = raw.split(".");
  if (parts.length !== 2 || !isCanonicalBase64Url(parts[0]) || !isCanonicalBase64Url(parts[1])) {
    return failedEdgeResult({ reason: "malformed_edge_fp", anomaly: "edge_fp_malformed", penalty: 0.9 });
  }
  const [encodedPayload, encodedSig] = parts;
  const actualMac = Buffer.from(encodedSig, "base64url");
  const expectedMac = crypto.createHmac("sha256", secretBuf).update(encodedPayload).digest();
  if (actualMac.length !== expectedMac.length || !crypto.timingSafeEqual(actualMac, expectedMac)) {
    return failedEdgeResult({
      reason: "invalid_edge_fp_signature",
      anomaly: "edge_fp_invalid_signature",
      penalty: 0.95,
    });
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
  } catch {
    return failedEdgeResult({
      reason: "malformed_edge_fp_claims",
      anomaly: "edge_fp_malformed_claims",
      penalty: 0.9,
    });
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    typeof payload.ts !== "number" ||
    !Number.isFinite(payload.ts) ||
    typeof payload.ja4Mismatch !== "boolean" ||
    typeof payload.http2Mismatch !== "boolean" ||
    typeof payload.asnRisk !== "number" ||
    !Number.isFinite(payload.asnRisk) ||
    payload.asnRisk < 0 ||
    payload.asnRisk > 1 ||
    typeof payload.fpHash !== "string" ||
    !/^[\x20-\x7e]{1,128}$/.test(payload.fpHash) ||
    !isOptionalBindingString(payload.method) ||
    !isOptionalBindingString(payload.path) ||
    !isOptionalBindingString(payload.host) ||
    !isOptionalBindingString(payload.ip)
  ) {
    return failedEdgeResult({
      reason: "malformed_edge_fp_claims",
      anomaly: "edge_fp_malformed_claims",
      penalty: 0.9,
    });
  }

  if (now - payload.ts > maxAgeMs || payload.ts - now > clockSkewMs) {
    return failedEdgeResult({
      reason: "expired_edge_fp",
      anomaly: "edge_fp_expired",
      penalty: 0.85,
      signatureValid: true,
      fresh: false,
      fpHash: payload.fpHash,
      asnRisk: payload.asnRisk,
      ts: payload.ts,
      ja4Mismatch: payload.ja4Mismatch,
      http2Mismatch: payload.http2Mismatch,
    });
  }

  if (requireRequestBinding) {
    const reqMethod = typeof req?.method === "string" ? req.method.trim().toUpperCase() : "";
    const reqPath = normalizedRequestPath(req);
    const reqHost = canonicalHost(req?.headers?.host);
    const reqIP = getClientIP(req);
    const claimMethod = typeof payload.method === "string" ? payload.method.trim().toUpperCase() : "";
    const claimPath = typeof payload.path === "string" ? payload.path : "";
    const claimHost = canonicalHost(payload.host);
    const claimIP = typeof payload.ip === "string" ? normalizeIP(payload.ip) : "unknown";

    if (
      !reqMethod ||
      !reqPath ||
      !reqHost ||
      reqIP === "unknown" ||
      claimMethod !== reqMethod ||
      claimPath !== reqPath ||
      claimHost !== reqHost ||
      claimIP !== reqIP
    ) {
      return failedEdgeResult({
        reason: "edge_fp_request_mismatch",
        anomaly: "edge_fp_request_mismatch",
        penalty: 0.95,
        signatureValid: true,
        fresh: true,
        fpHash: payload.fpHash,
        asnRisk: payload.asnRisk,
        ts: payload.ts,
        ja4Mismatch: payload.ja4Mismatch,
        http2Mismatch: payload.http2Mismatch,
      });
    }
  }

  const anomalies = [];
  let penalty = 0;
  if (payload.ja4Mismatch) {
    anomalies.push("edge_ja4_mismatch");
    penalty += 0.8;
  }
  if (payload.http2Mismatch) {
    anomalies.push("edge_http2_mismatch");
    penalty += 0.8;
  }
  if (payload.asnRisk >= 0.7) {
    anomalies.push("edge_high_asn_risk");
    penalty += 0.35;
  } else if (payload.asnRisk > 0) {
    penalty += Math.round(payload.asnRisk * 0.25 * 10_000) / 10_000;
  }

  let reason = "ok";
  if (payload.ja4Mismatch && payload.http2Mismatch) reason = "ja4_and_http2_mismatch";
  else if (payload.ja4Mismatch) reason = "ja4_mismatch";
  else if (payload.http2Mismatch) reason = "http2_mismatch";

  return {
    checked: true,
    valid: !(payload.ja4Mismatch || payload.http2Mismatch),
    signatureValid: true,
    fresh: true,
    reason,
    ja4Mismatch: payload.ja4Mismatch,
    http2Mismatch: payload.http2Mismatch,
    asnRisk: payload.asnRisk,
    fpHash: payload.fpHash,
    ts: payload.ts,
    penalty: Math.min(1, penalty),
    anomalies,
  };
}

/**
 * Merge a verified edge-fingerprint result onto a header consistency check object.
 */
function mergeEdgeHeaderCheck(headerCheck, edgeCheck) {
  const base = headerCheck || { penalty: 0, anomalies: [] };
  if (!edgeCheck || !edgeCheck.checked) return base;
  const basePenalty = Number.isFinite(base.penalty) ? Math.max(0, Math.min(1, base.penalty)) : 0;
  const edgePenalty = Number.isFinite(edgeCheck.penalty) ? Math.max(0, Math.min(1, edgeCheck.penalty)) : 0;
  return {
    ...base,
    penalty: Math.min(1, basePenalty + edgePenalty),
    anomalies: [...(Array.isArray(base.anomalies) ? base.anomalies : []), ...edgeCheck.anomalies],
    edge: {
      valid: edgeCheck.valid,
      signatureValid: edgeCheck.signatureValid,
      fresh: edgeCheck.fresh,
      reason: edgeCheck.reason,
      ja4Mismatch: edgeCheck.ja4Mismatch,
      http2Mismatch: edgeCheck.http2Mismatch,
      asnRisk: edgeCheck.asnRisk,
      fpHash: edgeCheck.fpHash,
    },
  };
}

module.exports = {
  parseEdgeFpSecret,
  signEdgeFingerprint,
  verifyEdgeFingerprint,
  mergeEdgeHeaderCheck,
};
