"use strict";

const ALLOWED_DETAIL_KEYS = new Set([
  "subnet",
  "reason",
  "reasons",
  "action",
  "score",
  "rawScore",
  "clamped",
  "sessionAgeMs",
  "totalInteractions",
  "powDurationMs",
  "typingSpanMs",
  "reputationPenalty",
  "failureCount",
  "retryAfter",
  "status",
  "fingerprint",
  "uniqueSubnets",
  "count",
  "windowMs",
  "threshold",
  "fpHash",
  "ja4Mismatch",
  "http2Mismatch",
  "asnRisk",
]);

function sanitizeDetails(details) {
  const safe = {};
  if (!details || typeof details !== "object" || Array.isArray(details)) return safe;
  for (const [key, val] of Object.entries(details)) {
    if (!ALLOWED_DETAIL_KEYS.has(key) || val === undefined) continue;
    if (typeof val === "number" || typeof val === "boolean") {
      if (typeof val !== "number" || Number.isFinite(val)) safe[key] = val;
    } else if (typeof val === "string") {
      safe[key] = val.slice(0, 128);
    } else if (Array.isArray(val)) {
      safe[key] = val.slice(0, 16).filter((item) => typeof item === "string").map((s) => s.slice(0, 128));
    }
  }
  return safe;
}

function defaultSecurityLogger(entry) {
  process.stderr.write(JSON.stringify(entry) + "\n");
}

function emitSecurityWarning(logger, event, details = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level: "warn",
    event: typeof event === "string" ? event.slice(0, 64) : "security_warning",
    ...sanitizeDetails(details),
  };
  try {
    if (typeof logger === "function") logger(entry);
    else defaultSecurityLogger(entry);
  } catch {
    // Logging hooks must never interrupt security enforcement or request handling.
  }
  return entry;
}

module.exports = { emitSecurityWarning, sanitizeDetails };
