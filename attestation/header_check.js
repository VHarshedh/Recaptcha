"use strict";

const crypto = require("node:crypto");
const { requestOrigin, requestHostOrigin } = require("./origin");
const { getClientIP } = require("./ip_mask");

function extractHeaderProfile(req) {
  const h = req.headers || {};
  const read = name => typeof h[name] === "string" ? h[name] : "";
  return {
    origin: requestOrigin(req), host: requestHostOrigin(req),
    ua: read("user-agent"), acceptLanguage: read("accept-language"),
    secChUa: read("sec-ch-ua"), secChUaMobile: read("sec-ch-ua-mobile"),
    secChUaPlatform: read("sec-ch-ua-platform"),
    secFetchSite: read("sec-fetch-site"), secFetchMode: read("sec-fetch-mode"),
    clientIP: getClientIP(req),
  };
}

function isClientHintsContext(profile) {
  for (const raw of [profile?.origin, profile?.host]) {
    if (!raw || typeof raw !== "string") continue;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === "https:") return true;
      const host = parsed.hostname.toLowerCase();
      if (host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "[::1]") {
        return true;
      }
    } catch {}
  }
  return false;
}

// Consistency evidence, not browser authentication: all client claims can be forged.
function verifyHeaderConsistency(initial, current, telemetry, opts = null) {
  const anomalies = [];
  let penalty = 0;
  const note = (code, weight) => { anomalies.push(code); penalty += weight; };
  if (!initial) note("missing_initial_header_profile", 1);
  else {
    for (const field of ["origin", "host", "ua", "acceptLanguage", "secChUa", "secChUaMobile", "secChUaPlatform", "clientIP"]) {
      if (initial[field] !== current[field]) note(field + "_changed_mid_session", 0.6);
    }
  }
  if (!current.ua || telemetry?.hardware?.profile?.userAgent !== current.ua)
    note("http_ua_vs_js_ua_mismatch", 0.9);

  // Fetch metadata absence is weak evidence. Chrome hint/engine mismatches below
  // deliberately trigger step-up under this deployment's stricter policy.
  if (!current.secFetchSite || !current.secFetchMode) note("missing_sec_fetch_headers", 0.05);
  if (!current.acceptLanguage) note("missing_accept_language", 0.05);
  const chromium = /Chrome\/\d+/.test(current.ua);
  const strictChromiumHints = chromium && !/\b(?:Edg|OPR)\/\d+/.test(current.ua);
  const firefox = /Firefox\/\d+/.test(current.ua);
  const receiver = telemetry?.runtime?.receiverErrorText;
  const error = typeof receiver === "string" ? receiver : "";
  if (!error) note("missing_receiver_error", 0.1);
  if (chromium) {
    if (strictChromiumHints && isClientHintsContext(current)) {
      if (!current.secChUa || !current.secChUaPlatform || !current.secChUaMobile)
        note("chrome_ua_missing_client_hints", 0.25);
    }
    if (error !== "TypeError: Illegal invocation")
      note("chrome_ua_non_v8_receiver_error", 0.8);
  }
const PLATFORM_ALIASES = Object.freeze({
  windows: "windows",
  win32: "windows",
  win64: "windows",
  macos: "macos",
  macintosh: "macos",
  mac: "macos",
  linux: "linux",
  android: "android",
  chromeos: "chromeos",
  "chrome os": "chromeos",
  cros: "chromeos",
  ios: "ios",
});

function normalizePlatformName(value) {
  if (typeof value !== "string") return "";
  const cleaned = value.trim().replace(/^["']+|["']+$/g, "").trim().toLowerCase();
  if (!cleaned || cleaned === "unknown") return "";
  return Object.prototype.hasOwnProperty.call(PLATFORM_ALIASES, cleaned) ? PLATFORM_ALIASES[cleaned] : "";
}

function compatiblePlatformOS(secPlatform, platformOS) {
  if (!platformOS || platformOS === secPlatform) return true;
  if (secPlatform === "android" && platformOS === "linux") return true;
  if (secPlatform === "chromeos" && platformOS === "linux") return true;
  if (secPlatform === "ios" && platformOS === "macos") return true;
  return false;
}

  if (firefox) {
    if (current.secChUa || current.secChUaPlatform || current.secChUaMobile)
      note("firefox_ua_sent_chrome_client_hints", 0.8);
    if (/Illegal invocation/.test(error)) note("firefox_ua_with_v8_engine_error", 0.8);
  }
  const secPlatform = normalizePlatformName(current.secChUaPlatform);
  if (secPlatform) {
    const uaOS = normalizePlatformName(telemetry?.hardware?.profile?.uaOS);
    const platOS = normalizePlatformName(telemetry?.hardware?.profile?.platformOS);
    if ((uaOS && uaOS !== secPlatform) || !compatiblePlatformOS(secPlatform, platOS)) {
      note("sec_ch_ua_platform_mismatch", 0.6);
    }
  }
  const baseResult = { penalty: Math.min(1, penalty), anomalies };
  if (opts?.edgeCheck) return mergeEdgeHeaderCheck(baseResult, opts.edgeCheck);
  if (opts?.edgeFpSecret && opts?.req && process.env.TRUST_PROXY === "1") {
    return mergeEdgeHeaderCheck(baseResult, verifyEdgeFingerprint(opts.req, opts.edgeFpSecret));
  }
  return baseResult;
}

const MAX_EDGE_FP_HEADER_LEN = 2048;
const DEFAULT_EDGE_FP_MAX_AGE_MS = 30_000;
const DEFAULT_EDGE_FP_CLOCK_SKEW_MS = 5_000;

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
  return { ts, ja4Mismatch, http2Mismatch, asnRisk, fpHash };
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

function failedEdgeResult({ reason, anomaly, penalty, signatureValid = false, fresh = false, fpHash = null, asnRisk = 0, ts = null, ja4Mismatch = false, http2Mismatch = false }) {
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
function verifyEdgeFingerprint(req, secret, { now = Date.now(), maxAgeMs = DEFAULT_EDGE_FP_MAX_AGE_MS, clockSkewMs = DEFAULT_EDGE_FP_CLOCK_SKEW_MS } = {}) {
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
    return failedEdgeResult({ reason: "invalid_edge_fp_signature", anomaly: "edge_fp_invalid_signature", penalty: 0.95 });
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
  } catch {
    return failedEdgeResult({ reason: "malformed_edge_fp_claims", anomaly: "edge_fp_malformed_claims", penalty: 0.9 });
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
      typeof payload.ts !== "number" || !Number.isFinite(payload.ts) ||
      typeof payload.ja4Mismatch !== "boolean" ||
      typeof payload.http2Mismatch !== "boolean" ||
      typeof payload.asnRisk !== "number" || !Number.isFinite(payload.asnRisk) || payload.asnRisk < 0 || payload.asnRisk > 1 ||
      typeof payload.fpHash !== "string" || !/^[\x20-\x7e]{1,128}$/.test(payload.fpHash)) {
    return failedEdgeResult({ reason: "malformed_edge_fp_claims", anomaly: "edge_fp_malformed_claims", penalty: 0.9 });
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
  extractHeaderProfile,
  verifyHeaderConsistency,
  parseEdgeFpSecret,
  signEdgeFingerprint,
  verifyEdgeFingerprint,
  mergeEdgeHeaderCheck,
};
