"use strict";

const crypto = require("node:crypto");
const { getPolicy } = require("./policy");

function cleanStr(v) {
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : null;
}

function cleanNum(v) {
  return Number.isFinite(v) ? Number(v.toFixed(6)) : null;
}

/**
 * Compute a short non-PII SHA-256 digest of structural hardware + kinematic
 * summary features. Returns "" for sparse minimal payloads (<2 dimensions)
 * so unit fixtures without rich hardware/kinematic shapes aren't misclassified.
 */
function computeTelemetryFingerprint(payload) {
  if (!payload || typeof payload !== "object") return "";
  const hw = payload.hardware || {};
  const kin = payload.kinematics || {};
  const renderer = cleanStr(hw.webgl?.unmaskedRenderer) || cleanStr(hw.webgl?.renderer);
  const vendor = cleanStr(hw.webgl?.unmaskedVendor) || cleanStr(hw.webgl?.vendor);
  const audioHex = cleanStr(hw.audio?.sumFloat64Hex);
  const concurrency = Number.isSafeInteger(hw.profile?.hardwareConcurrency) ? hw.profile.hardwareConcurrency : null;
  const mouseEntropy = cleanNum(kin.mouse?.entropyRatio);
  const dwellCv = cleanNum(kin.typing?.dwell?.coefficientOfVariation);
  const intervalCv = cleanNum(kin.typing?.interval?.coefficientOfVariation);

  const richSignalCount =
    (renderer ? 1 : 0) +
    (audioHex ? 1 : 0) +
    (mouseEntropy !== null ? 1 : 0) +
    (dwellCv !== null ? 1 : 0) +
    (intervalCv !== null ? 1 : 0);
  if (richSignalCount < 2) return "";

  const summary = { concurrency, renderer, vendor, audioHex, mouseEntropy, dwellCv, intervalCv };
  return crypto.createHash("sha256").update(JSON.stringify(summary)).digest("hex").slice(0, 16);
}

class TelemetryMonitor {
  constructor({
    maxEntries = 2000,
    windowMs = getPolicy().monitor.windowMs,
    repeatThreshold = getPolicy().monitor.repeatThreshold,
    minSubnets = getPolicy().monitor.minSubnets,
    issuanceLimitPerMinute = 100,
    now = () => Date.now(),
  } = {}) {
    this.maxEntries = maxEntries;
    this.windowMs = windowMs;
    this.repeatThreshold = repeatThreshold;
    this.minSubnets = minSubnets;
    this.maxTrackedSubnets = Math.max(minSubnets, 32);
    this.issuanceLimitPerMinute = issuanceLimitPerMinute;
    this.now = now;
    this._fingerprints = new Map();
    this._issuanceTimestamps = [];
  }

  _pruneFingerprints(nowMs) {
    for (const [digest, entry] of this._fingerprints) {
      if (nowMs - entry.firstSeenAt < this.windowMs) break;
      this._fingerprints.delete(digest);
    }
  }

  recordFingerprint(payload, subnet = "unknown") {
    const digest = computeTelemetryFingerprint(payload);
    if (!digest) return { digest: "", repeated: false, count: 0, uniqueSubnets: 0 };

    const nowMs = this.now();
    this._pruneFingerprints(nowMs);
    let entry = this._fingerprints.get(digest);
    if (entry && nowMs - entry.firstSeenAt >= this.windowMs) {
      this._fingerprints.delete(digest);
      entry = undefined;
    }
    if (!entry) {
      while (this._fingerprints.size >= this.maxEntries) {
        const oldestKey = this._fingerprints.keys().next().value;
        this._fingerprints.delete(oldestKey);
      }
      entry = { firstSeenAt: nowMs, count: 0, subnets: new Set() };
      this._fingerprints.set(digest, entry);
    }
    entry.count += 1;
    if (typeof subnet === "string" && subnet && entry.subnets.size < this.maxTrackedSubnets) {
      entry.subnets.add(subnet);
    }
    const repeated = entry.count >= this.repeatThreshold && entry.subnets.size >= this.minSubnets;
    return {
      digest,
      repeated,
      count: entry.count,
      uniqueSubnets: entry.subnets.size,
    };
  }

  recordIssuance() {
    const nowMs = this.now();
    const cutoff = nowMs - 60_000;
    while (this._issuanceTimestamps.length > 0 && this._issuanceTimestamps[0] <= cutoff) {
      this._issuanceTimestamps.shift();
    }
    this._issuanceTimestamps.push(nowMs);
    if (this._issuanceTimestamps.length > this.maxEntries) {
      this._issuanceTimestamps.splice(0, this._issuanceTimestamps.length - this.maxEntries);
    }
    const count = this._issuanceTimestamps.length;
    return {
      burst: Number.isSafeInteger(this.issuanceLimitPerMinute) && this.issuanceLimitPerMinute > 0 && count > this.issuanceLimitPerMinute,
      count,
      threshold: this.issuanceLimitPerMinute,
      windowMs: 60_000,
    };
  }
}

module.exports = { TelemetryMonitor, computeTelemetryFingerprint };
