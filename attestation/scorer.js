/**
 * scorer.js — Server-Side Raw Telemetry Scoring Pipeline
 *
 * Orchestrates per-signal sub-scorers from ./scoring/ and enforces
 * server-side hard-clamp rules.
 */

"use strict";

const { clamp01, round4, countInteractions } = require("./scoring/utils");
const { computeRuntimePenalty, scoreRuntime, hasIncompleteProbeCoverage } = require("./scoring/runtime");
const { scoreHardware, analyzeHardwareEvidence } = require("./scoring/hardware");
const { scoreKinematics } = require("./scoring/kinematics");
const { scorePoW } = require("./scoring/pow");
const { validTelemetry } = require("./scoring/validation");
const { emitSecurityWarning } = require("./security_log");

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

function estimateTypingSpanMs(kinematics) {
  let maxSpan = 0;
  if (Number.isFinite(kinematics?.totalTypingMs) && kinematics.totalTypingMs >= 0) {
    maxSpan = Math.max(maxSpan, kinematics.totalTypingMs);
  }
  const typing = kinematics?.typing;
  if (typing && typeof typing === "object") {
    for (const metric of [typing.interval, typing.dwell]) {
      const ms = metric?.milliseconds;
      if (ms && Number.isFinite(ms.count) && ms.count > 0 && Number.isFinite(ms.mean) && ms.mean >= 0) {
        maxSpan = Math.max(maxSpan, ms.count * ms.mean);
      }
    }
  }
  return maxSpan;
}

function hasContradictoryKinematicsCounts(kinematics) {
  if (!kinematics || typeof kinematics !== "object") return false;
  const counts = kinematics.eventCounts;
  if (!counts || typeof counts !== "object") return false;
  if (Number.isSafeInteger(counts.mousemove) && counts.mousemove >= 0 &&
      Number.isSafeInteger(kinematics.mouse?.pointCount) &&
      kinematics.mouse.pointCount > counts.mousemove) {
    return true;
  }
  const typing = kinematics.typing;
  if (!typing || typeof typing !== "object") return false;
  const keydown = Number.isSafeInteger(counts.keydown) && counts.keydown > 0 ? counts.keydown : 0;
  const keyup = Number.isSafeInteger(counts.keyup) && counts.keyup > 0 ? counts.keyup : 0;
  const maxKeyEvents = Math.max(keydown, keyup);
  if (maxKeyEvents === 0) return false;
  for (const field of ["dwell", "interval", "flight"]) {
    const c = typing[field]?.milliseconds?.count;
    if (Number.isSafeInteger(c) && c > maxKeyEvents) return true;
  }
  return false;
}

function analyzeTimeline(payload, sessionAgeMs) {
  if (!Number.isFinite(sessionAgeMs) || sessionAgeMs < 0) return null;
  const totalInteractions = countInteractions(payload.kinematics?.eventCounts);
  const powDurationMs = Number.isFinite(payload.pow?.durationMs) && payload.pow.durationMs >= 0
    ? payload.pow.durationMs : 0;
  const typingSpanMs = estimateTypingSpanMs(payload.kinematics);
  const slackMs = 50;
  const reasons = [];
  if (sessionAgeMs < 100 && totalInteractions > 50) reasons.push("burst_gt_50_under_100ms");
  if (sessionAgeMs < 200 && totalInteractions >= 10) reasons.push("burst_gte_10_under_200ms");
  if (sessionAgeMs < 250 && totalInteractions >= 20) reasons.push("burst_gte_20_under_250ms");
  if (powDurationMs > sessionAgeMs + slackMs) reasons.push("pow_duration_exceeds_session_age");
  if (typingSpanMs > 0 && (typingSpanMs > sessionAgeMs + slackMs || sessionAgeMs < typingSpanMs - slackMs)) {
    reasons.push("typing_duration_exceeds_session_age");
  }
  return { sessionAgeMs, totalInteractions, powDurationMs, typingSpanMs, reasons };
}

/**
 * Compute the composite risk score from raw telemetry.
 *
 * @param {Object} payload — decrypted and server-enriched telemetry
 * @param {Object} [headerCheck] — server-computed header profile check
 * @param {Object} [context] — server-owned context ({ sessionAgeMs, subnet, logger })
 * @returns {{ score: number, breakdown: Object, clamped: boolean, clampReason?: string, securityEvents?: Array }}
 */
function computeScore(payload, headerCheck, context = {}) {
  if (!payload || Array.isArray(payload) || typeof payload !== "object" || !validTelemetry(payload)) {
    return { score: 0.0, breakdown: {}, clamped: true, clampReason: "missing payload" };
  }

  const rt  = scoreRuntime(payload.runtime);
  const hwAnalysis = analyzeHardwareEvidence(payload.hardware);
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
  const edgeCheck = headerCheck?.edge && typeof headerCheck.edge === "object" ? headerCheck.edge : null;
  if (headerCheck) {
    breakdown.headers = headerCheck;
    score *= 1 - clamp01(headerCheck.penalty);
    if (headerCheck.penalty >= 0.5) {
      score = Math.min(score, 0.1);
      clamped = true;
      clampReason = edgeCheck && edgeCheck.valid === false
        ? `edge fingerprint mismatch (${edgeCheck.reason || "invalid"})`
        : "HTTP/browser consistency failure";
    }
  }
  if (edgeCheck && edgeCheck.valid === false) {
    if (score > 0.1) score = 0.1;
    clamped = true;
    if (!clampReason || clampReason === "HTTP/browser consistency failure") {
      clampReason = `edge fingerprint mismatch (${edgeCheck.reason || "invalid"})`;
    }
  }

  // Authoritative server sessionAgeMs never comes from client JSON payload.
  const serverAgeMs = context && typeof context === "object" ? context.sessionAgeMs : undefined;
  const timeline = analyzeTimeline(payload, serverAgeMs);
  if (timeline) {
    breakdown.timeline = timeline;
    if (timeline.reasons.length > 0 && score > 0.30) {
      score = 0.30;
      clamped = true;
      clampReason = "impossible telemetry timeline vs server session age";
    } else if (timeline.reasons.length > 0) {
      clamped = true;
      clampReason = clampReason || "impossible telemetry timeline vs server session age";
    }
  }

  const hwFlagReasons = hwAnalysis.reasons.filter((r) =>
    ["fonts_ok_empty_measurements", "fonts_ok_invalid_measurements", "webgl_ok_missing_renderer", "audio_ok_missing_metrics", "missing_hardware_probe"].includes(r)
  );
  if (hwFlagReasons.length > 0 && score > 0.30) {
    score = 0.30;
    clamped = true;
    clampReason = clampReason || "incomplete or fabricated hardware probe measurements";
  } else if (hwFlagReasons.length > 0) {
    clamped = true;
    clampReason = clampReason || "incomplete or fabricated hardware probe measurements";
  }

  const contradictoryKinematics = hasContradictoryKinematicsCounts(payload.kinematics);
  if (contradictoryKinematics && score > 0.30) {
    score = 0.30;
    clamped = true;
    clampReason = clampReason || "kinematics typing count exceeds keydown events";
  } else if (contradictoryKinematics) {
    clamped = true;
    clampReason = clampReason || "kinematics typing count exceeds keydown events";
  }

  score = round4(clamp01(score));

  const logger = context && typeof context === "object" ? context.logger : undefined;
  const subnet = context && typeof context === "object" ? context.subnet : undefined;
  const action = typeof payload.action === "string" ? payload.action : undefined;
  const securityEvents = [];
  if (hasIncompleteProbeCoverage(payload.runtime)) {
    securityEvents.push(emitSecurityWarning(logger, "incomplete_runtime_probes", {
      subnet, action, reason: "empty_or_incomplete_probe_groups", score,
    }));
  }
  if (hwFlagReasons.length > 0) {
    securityEvents.push(emitSecurityWarning(logger, "incomplete_hardware_evidence", {
      subnet, action, reasons: hwFlagReasons, score,
    }));
  }
  if (contradictoryKinematics) {
    securityEvents.push(emitSecurityWarning(logger, "inconsistent_kinematics_counts", {
      subnet, action, reason: "typing_count_exceeds_keydown_events", score,
    }));
  }
  if (timeline && timeline.reasons.length > 0) {
    securityEvents.push(emitSecurityWarning(logger, "impossible_timeline", {
      subnet,
      action,
      sessionAgeMs: timeline.sessionAgeMs,
      totalInteractions: timeline.totalInteractions,
      powDurationMs: timeline.powDurationMs,
      typingSpanMs: Math.round(timeline.typingSpanMs),
      reasons: timeline.reasons,
      score,
    }));
  }
  if (edgeCheck && (edgeCheck.valid === false || edgeCheck.ja4Mismatch || edgeCheck.http2Mismatch)) {
    securityEvents.push(emitSecurityWarning(logger, "edge_fingerprint_mismatch", {
      subnet,
      action,
      reason: edgeCheck.reason || "edge_fingerprint_invalid",
      ja4Mismatch: Boolean(edgeCheck.ja4Mismatch),
      http2Mismatch: Boolean(edgeCheck.http2Mismatch),
      asnRisk: Number.isFinite(edgeCheck.asnRisk) ? edgeCheck.asnRisk : undefined,
      fpHash: typeof edgeCheck.fpHash === "string" ? edgeCheck.fpHash : undefined,
      score,
    }));
  }

  const result = { score, breakdown, clamped };
  if (clampReason) result.clampReason = clampReason;
  if (securityEvents.length > 0) result.securityEvents = securityEvents;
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
