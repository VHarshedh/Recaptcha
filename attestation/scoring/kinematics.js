"use strict";

const { clamp01, countInteractions } = require("./utils");

/**
 * Kinematics sub-score (0–1).
 */
function scoreKinematics(kin) {
  if (!kin || typeof kin !== "object") return 0;

  let score = 0.25; // baseline: "script loaded and captured something"

  const counts = kin.eventCounts || {};
  const totalEvents = countInteractions(counts);

  if (typeof counts.rejectedUntrusted === "number" &&
      counts.rejectedUntrusted > 0 && totalEvents > 0) {
    const untrustedRatio =
      counts.rejectedUntrusted / (totalEvents + counts.rejectedUntrusted);
    score -= 0.25 * clamp01(untrustedRatio);
  }

  if (totalEvents > 0) {
    score += 0.12 * clamp01(Math.log2(totalEvents + 1) / 8);
  } else {
    score -= 0.10;
  }

  const mouse = kin.mouse;
  if (mouse && typeof mouse === "object" && mouse.pointCount > 8) {
    if (typeof mouse.entropyRatio === "number") {
      score += 0.12 * clamp01(mouse.entropyRatio);
    }
    if (typeof mouse.zeroJerkRatio === "number" && mouse.zeroJerkRatio > 0.8) {
      score -= 0.18;
    }
    if (typeof mouse.nearConstantJerkRatio === "number" &&
        mouse.nearConstantJerkRatio > 0.9) {
      score -= 0.12;
    }
    if (mouse.tremorSpectrum && typeof mouse.tremorSpectrum === "object" &&
        typeof mouse.tremorSpectrum.band8to12HzRatio === "number") {
      score += 0.08 * clamp01(mouse.tremorSpectrum.band8to12HzRatio * 5);
    }
    if (typeof mouse.ballisticHomingScore === "number") {
      score += 0.05 * clamp01(mouse.ballisticHomingScore);
    }
    if (mouse.velocity && typeof mouse.velocity.variance === "number" &&
        mouse.velocity.count >= 10 && mouse.velocity.variance < 1e-6) {
      score -= 0.10;
    }
  }

  const touch = kin.touch;
  if (touch && typeof touch === "object" && touch.pointCount > 8) {
    if (typeof touch.entropyRatio === "number") {
      score += 0.08 * clamp01(touch.entropyRatio);
    }
    if (typeof touch.zeroJerkRatio === "number" && touch.zeroJerkRatio > 0.8) {
      score -= 0.12;
    }
  }

  if (kin.typing && typeof kin.typing === "object") {
    for (const field of ["dwell", "interval", "flight"]) {
      const data = kin.typing[field];
      if (data && data.milliseconds && data.milliseconds.count >= 8) {
        if (typeof data.coefficientOfVariation === "number" &&
            data.coefficientOfVariation > 0.1) {
          score += 0.03;
        }
        if (typeof data.coefficientOfVariation === "number" &&
            data.coefficientOfVariation < 0.02 &&
            data.milliseconds.count >= 12) {
          score -= 0.05;
        }
      }
    }
  }

  if (Array.isArray(kin.flags)) {
    score -= 0.04 * Math.min(kin.flags.length, 4);
  }

  return clamp01(score);
}

module.exports = { scoreKinematics };
