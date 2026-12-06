"use strict";

const { clamp01 } = require("./utils");

/**
 * Hardware Consistency sub-score (0–1).
 */
function scoreHardware(hw) {
  if (!hw || typeof hw !== "object") return 0;

  if (!hw.profile || !Number.isSafeInteger(hw.profile.hardwareConcurrency) || hw.profile.hardwareConcurrency < 1) return 0;
  let score = 1.0;

  if (hw.webgl && typeof hw.webgl === "object") {
    if (Array.isArray(hw.webgl.softwareRasterizers) && hw.webgl.softwareRasterizers.length > 0) {
      score -= 0.35;
    }
    if (hw.webgl.legacyDirect3D9 === true) score -= 0.10;
    if (hw.webgl.status === "unavailable") score -= 0.15;
  }

  if (hw.audio && typeof hw.audio === "object") {
    if (hw.audio.silent === true) score -= 0.15;
    if (hw.audio.status === "error") score -= 0.10;
  }

  // Canvas 2D / Fonts availability (scored signal, not cryptographic KDF)
  if ((hw.fonts && typeof hw.fonts === "object" && hw.fonts.status === "unavailable") ||
      hw.canvas2d === false) {
    score -= 0.15;
  }

  if (hw.geometry && typeof hw.geometry === "object" && hw.geometry.checks) {
    const checks = hw.geometry.checks;
    if (checks.outerAtLeastInner === false)     score -= 0.05;
    if (checks.availableWithinScreen === false) score -= 0.05;
  }

  if (Array.isArray(hw.anomalies)) {
    const moderate = hw.anomalies.filter(a => a && a.strength === "moderate").length;
    const weak     = hw.anomalies.filter(a => a && a.strength === "weak").length;
    score -= moderate * 0.15;
    score -= weak * 0.03;
  }

  if (hw.consistency === "discrepancies_observed") {
    score -= 0.10;
  }

  return clamp01(score);
}

module.exports = { scoreHardware };
