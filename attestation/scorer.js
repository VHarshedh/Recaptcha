/**
 * scorer.js — Server-Side Raw Telemetry Scoring Pipeline
 *
 * Orchestrates per-signal sub-scorers from ./scoring/ and enforces
 * server-side hard-clamp rules.
 */

"use strict";

const { clamp01, round4, countInteractions } = require("./scoring/utils");
const { computeRuntimePenalty, scoreRuntime } = require("./scoring/runtime");
const { scoreHardware } = require("./scoring/hardware");
const { scoreKinematics } = require("./scoring/kinematics");
const { scorePoW } = require("./scoring/pow");
const { validTelemetry } = require("./scoring/validation");

const WEIGHTS = Object.freeze({
  runtime:    0.30,
  hardware:   0.20,
  kinematics: 0.25,
  pow:        0.25,
});

const SUM = Object.values(WEIGHTS).reduce((a, b) => a + b, 0);
if (Math.abs(SUM - 1.0) > 1e-9) {
  throw new Error(`BUG: weights sum to ${SUM}, expected 1.0`);
}

/**
 * Compute the composite risk score from raw telemetry.
 *
 * @param {Object} payload — decrypted and server-enriched telemetry
 * @param {Object} [headerCheck] — server-computed header profile check
 * @returns {{ score: number, breakdown: Object, clamped: boolean, clampReason?: string }}
 */
function computeScore(payload, headerCheck) {
  if (!payload || Array.isArray(payload) || typeof payload !== "object" || !validTelemetry(payload)) {
    return { score: 0.0, breakdown: {}, clamped: true, clampReason: "missing payload" };
  }

  const rt  = scoreRuntime(payload.runtime);
  const hw  = scoreHardware(payload.hardware);
  const kin = scoreKinematics(payload.kinematics);
  const pw  = scorePoW(payload.pow);

  const breakdown = {
    runtime:    { raw: rt,  weighted: round4(rt  * WEIGHTS.runtime)  },
    hardware:   { raw: hw,  weighted: round4(hw  * WEIGHTS.hardware) },
    kinematics: { raw: kin, weighted: round4(kin * WEIGHTS.kinematics) },
    pow:        { raw: pw,  weighted: round4(pw  * WEIGHTS.pow)      },
  };

  let score =
    rt  * WEIGHTS.runtime +
    hw  * WEIGHTS.hardware +
    kin * WEIGHTS.kinematics +
    pw  * WEIGHTS.pow;

  let clamped = false;
  let clampReason;

  // Server-computed runtime penalty (never trust client-reported confidence_penalty alone).
  const runtimePenalty = computeRuntimePenalty(payload.runtime);
  const tampered = runtimePenalty >= 0.5;
  const powFailed = !payload.pow || payload.pow.serverVerified !== true;

  if (tampered && powFailed) {
    score = 0.0;
    clamped = true;
    clampReason = "runtime tampered AND PoW failed";
  } else if (tampered) {
    score = Math.min(score, 0.1);
    clamped = true;
    clampReason = "runtime tampered (confidence_penalty >= 0.5)";
  } else if (powFailed) {
    score = Math.min(score, 0.1);
    clamped = true;
    clampReason = "PoW server verification failed";
  }

  if (countInteractions(payload.kinematics?.eventCounts) < 5 && score > 0.30) {
    score = 0.30;
    clamped = true;
    clampReason = "fewer than five trusted interaction events reported";
  }
  const artifacts = payload.kinematics?.pointerArtifacts;
  if (artifacts && ((artifacts.screenSamples >= 8 && artifacts.zeroScreenDeltaRatio >= 0.9) ||
      (artifacts.displacementSamples >= 8 && artifacts.zeroMovementRatio >= 0.9))) {
    score = Math.min(0.30, Math.max(0, score - 0.50));
    clamped = true;
    clampReason = "sustained pointer coordinate inconsistencies";
  }
  if (headerCheck) {
    breakdown.headers = headerCheck;
    score *= 1 - clamp01(headerCheck.penalty);
    if (headerCheck.penalty >= 0.5) {
      score = Math.min(score, 0.1);
      clamped = true;
      clampReason = "HTTP/browser consistency failure";
    }
  }
  score = round4(clamp01(score));

  const result = { score, breakdown, clamped };
  if (clampReason) result.clampReason = clampReason;
  return result;
}

module.exports = {
  computeScore,
  WEIGHTS,
  computeRuntimePenalty,
  validTelemetry,
  _scoreRuntime: scoreRuntime,
  _scoreHardware: scoreHardware,
  _scoreKinematics: scoreKinematics,
  _scorePoW: scorePoW,
};
