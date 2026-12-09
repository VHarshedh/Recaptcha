/**
 * scoring/timeline.js — Server Wall-Clock Timeline & Cross-Signal Plausibility
 */

"use strict";

const { countInteractions } = require("./utils");
const { getPolicy } = require("../policy");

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
  if (
    Number.isSafeInteger(counts.mousemove) &&
    counts.mousemove >= 0 &&
    Number.isSafeInteger(kinematics.mouse?.pointCount) &&
    kinematics.mouse.pointCount > counts.mousemove
  ) {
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
  const powDurationMs =
    Number.isFinite(payload.pow?.durationMs) && payload.pow.durationMs >= 0 ? payload.pow.durationMs : 0;
  const typingSpanMs = estimateTypingSpanMs(payload.kinematics);
  const policyTimeline = getPolicy().timeline;
  const slackMs = policyTimeline.slackMs;
  const reasons = [];
  if (sessionAgeMs < 100 && totalInteractions > policyTimeline.burstUnder100MsGt) reasons.push("burst_gt_50_under_100ms");
  if (sessionAgeMs < 200 && totalInteractions >= policyTimeline.burstUnder200MsGte) reasons.push("burst_gte_10_under_200ms");
  if (sessionAgeMs < 250 && totalInteractions >= policyTimeline.burstUnder250MsGte) reasons.push("burst_gte_20_under_250ms");
  if (powDurationMs > sessionAgeMs + slackMs) reasons.push("pow_duration_exceeds_session_age");
  if (typingSpanMs > 0 && typingSpanMs > sessionAgeMs + slackMs) {
    reasons.push("typing_duration_exceeds_session_age");
  }
  return { sessionAgeMs, totalInteractions, powDurationMs, typingSpanMs, reasons };
}

module.exports = {
  estimateTypingSpanMs,
  hasContradictoryKinematicsCounts,
  analyzeTimeline,
};
