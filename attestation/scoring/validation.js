"use strict";

const MAX_TELEMETRY_NODES = 2000;

function validTelemetry(value, depth = 0, state = { count: 0 }) {
  if (depth > 32) return false;
  if (++state.count > MAX_TELEMETRY_NODES) return false;
  if (typeof value === "number") return Number.isFinite(value);
  if (!value || typeof value !== "object") return true;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (!validTelemetry(value[i], depth + 1, state)) return false;
    }
    return true;
  }
  for (const [key, child] of Object.entries(value)) {
    if ((/Count$|^pointCount$/.test(key)) && (!Number.isSafeInteger(child) || child < 0)) return false;
    if (key === "eventCounts" && (!child || typeof child !== "object" || Array.isArray(child) || Object.values(child).some(n => !Number.isSafeInteger(n) || n < 0))) return false;
    if (key === "anomalies" && (!Array.isArray(child) || child.some(a => !a || !["string", "object"].includes(typeof a)))) return false;
    if (!validTelemetry(child, depth + 1, state)) return false;
  }
  return true;
}

module.exports = { MAX_TELEMETRY_NODES, validTelemetry };
