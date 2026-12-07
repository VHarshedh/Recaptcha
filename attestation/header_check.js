"use strict";

const { requestOrigin, requestHostOrigin } = require("./origin");
const { getClientIP } = require("./ip_mask");
const {
  parseEdgeFpSecret,
  signEdgeFingerprint,
  verifyEdgeFingerprint,
  mergeEdgeHeaderCheck,
} = require("./edge_fingerprint");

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
    return mergeEdgeHeaderCheck(
      baseResult,
      verifyEdgeFingerprint(opts.req, opts.edgeFpSecret, {
        requireRequestBinding: Boolean(opts.requireRequestBinding),
      })
    );
  }
  return baseResult;
}

module.exports = {
  extractHeaderProfile,
  verifyHeaderConsistency,
  parseEdgeFpSecret,
  signEdgeFingerprint,
  verifyEdgeFingerprint,
  mergeEdgeHeaderCheck,
};
