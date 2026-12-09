/**
 * policy.js — Externalized Private Policy Thresholds & Weights
 *
 * Loads optional JSON policy from ATTESTATION_POLICY_PATH at startup.
 * Fails closed if ATTESTATION_POLICY_PATH is configured but invalid.
 * Uses identical built-in defaults when unset.
 */

"use strict";

const fs = require("node:fs");

const DEFAULT_POLICY = Object.freeze({
  weights: Object.freeze({
    runtime: 0.30,
    hardware: 0.20,
    kinematics: 0.25,
    pow: 0.25,
  }),
  thresholds: Object.freeze({
    passScore: 0.70,
    visualStepUpScore: 0.35,
  }),
  timeline: Object.freeze({
    slackMs: 50,
    burstUnder100MsGt: 50,
    burstUnder200MsGte: 10,
    burstUnder250MsGte: 20,
  }),
  monitor: Object.freeze({
    windowMs: 300_000,
    repeatThreshold: 3,
    minSubnets: 2,
  }),
});

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function assertAllowedKeys(obj, allowed, sectionName) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new Error(`Invalid policy ${sectionName}: unexpected key "${key}"`);
    }
  }
}

function validatePolicy(raw) {
  if (!isPlainObject(raw)) {
    throw new Error("Invalid attestation policy: expected top-level JSON object");
  }
  assertAllowedKeys(raw, ["weights", "thresholds", "timeline", "monitor"], "root");

  const weights = {
    ...DEFAULT_POLICY.weights,
    ...(raw.weights === undefined ? {} : (() => {
      if (!isPlainObject(raw.weights)) throw new Error("Invalid policy weights");
      assertAllowedKeys(raw.weights, ["runtime", "hardware", "kinematics", "pow"], "weights");
      return raw.weights;
    })()),
  };
  let weightSum = 0;
  for (const [k, v] of Object.entries(weights)) {
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 1) {
      throw new Error(`Invalid policy weights.${k}`);
    }
    weightSum += v;
  }
  if (Math.abs(weightSum - 1.0) > 1e-9) {
    throw new Error(`Invalid policy weights: must sum to 1.0 (got ${weightSum})`);
  }

  const thresholds = {
    ...DEFAULT_POLICY.thresholds,
    ...(raw.thresholds === undefined ? {} : (() => {
      if (!isPlainObject(raw.thresholds)) throw new Error("Invalid policy thresholds");
      assertAllowedKeys(raw.thresholds, ["passScore", "visualStepUpScore"], "thresholds");
      return raw.thresholds;
    })()),
  };
  if (
    typeof thresholds.passScore !== "number" ||
    !Number.isFinite(thresholds.passScore) ||
    thresholds.passScore <= 0 ||
    thresholds.passScore > 1 ||
    typeof thresholds.visualStepUpScore !== "number" ||
    !Number.isFinite(thresholds.visualStepUpScore) ||
    thresholds.visualStepUpScore < 0 ||
    thresholds.visualStepUpScore >= thresholds.passScore
  ) {
    throw new Error("Invalid policy thresholds: require 0 <= visualStepUpScore < passScore <= 1");
  }

  const timeline = {
    ...DEFAULT_POLICY.timeline,
    ...(raw.timeline === undefined ? {} : (() => {
      if (!isPlainObject(raw.timeline)) throw new Error("Invalid policy timeline");
      assertAllowedKeys(
        raw.timeline,
        ["slackMs", "burstUnder100MsGt", "burstUnder200MsGte", "burstUnder250MsGte"],
        "timeline"
      );
      return raw.timeline;
    })()),
  };
  if (typeof timeline.slackMs !== "number" || !Number.isFinite(timeline.slackMs) || timeline.slackMs < 0) {
    throw new Error("Invalid policy timeline.slackMs");
  }
  for (const key of ["burstUnder100MsGt", "burstUnder200MsGte", "burstUnder250MsGte"]) {
    if (!Number.isSafeInteger(timeline[key]) || timeline[key] < 1) {
      throw new Error(`Invalid policy timeline.${key}`);
    }
  }

  const monitor = {
    ...DEFAULT_POLICY.monitor,
    ...(raw.monitor === undefined ? {} : (() => {
      if (!isPlainObject(raw.monitor)) throw new Error("Invalid policy monitor");
      assertAllowedKeys(raw.monitor, ["windowMs", "repeatThreshold", "minSubnets"], "monitor");
      return raw.monitor;
    })()),
  };
  for (const key of ["windowMs", "repeatThreshold", "minSubnets"]) {
    if (!Number.isSafeInteger(monitor[key]) || monitor[key] < 1) {
      throw new Error(`Invalid policy monitor.${key}`);
    }
  }

  return Object.freeze({
    weights: Object.freeze(weights),
    thresholds: Object.freeze(thresholds),
    timeline: Object.freeze(timeline),
    monitor: Object.freeze(monitor),
  });
}

function loadPolicyFile(filePath) {
  const rawText = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(rawText);
  return validatePolicy(parsed);
}

const configuredPath = process.env.ATTESTATION_POLICY_PATH;
const ACTIVE_POLICY =
  configuredPath && configuredPath.trim()
    ? loadPolicyFile(configuredPath.trim())
    : DEFAULT_POLICY;

function getPolicy() {
  return ACTIVE_POLICY;
}

module.exports = {
  DEFAULT_POLICY,
  validatePolicy,
  loadPolicyFile,
  getPolicy,
};
