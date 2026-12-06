"use strict";

const { clamp01 } = require("./utils");

const NON_EMPTY_STR = (v) => typeof v === "string" && v.trim().length > 0;

function hasFiniteFontMetrics(m) {
  return m && typeof m === "object" && Number.isFinite(m.width) && Number.isFinite(m.inkWidth);
}

function hasValidAudioMetrics(audio) {
  return audio && typeof audio === "object" &&
    Number.isSafeInteger(audio.sampleCount) && audio.sampleCount > 0 &&
    Number.isFinite(audio.rms) && audio.rms >= 0 &&
    typeof audio.sumFloat64Hex === "string" && /^[0-9a-f]{16}$/i.test(audio.sumFloat64Hex);
}

function hasValidFontSample(sample) {
  if (!sample || typeof sample !== "object") return false;
  if (hasFiniteFontMetrics(sample.baseline) && hasFiniteFontMetrics(sample.target)) return true;
  return hasFiniteFontMetrics(sample);
}

function hasValidFontMeasurements(measurements) {
  if (!Array.isArray(measurements) || measurements.length === 0) return false;
  return measurements.some((entry) => {
    if (!entry || typeof entry !== "object" || !NON_EMPTY_STR(entry.family) || !Array.isArray(entry.samples)) {
      return false;
    }
    let validCount = 0;
    const fallbacks = new Set();
    for (const sample of entry.samples) {
      if (!hasValidFontSample(sample)) continue;
      validCount++;
      if (typeof sample.fallback === "string" && sample.fallback.trim()) {
        fallbacks.add(sample.fallback.trim().toLowerCase());
      }
    }
    return validCount >= 4 && fallbacks.has("monospace") && fallbacks.has("serif");
  });
}

/**
 * Inspect hardware probe completeness and consistency without reading
 * or trusting client-claimed confidence scores.
 */
function analyzeHardwareEvidence(hw) {
  if (!hw || typeof hw !== "object") return { validProfile: false, penalty: 1, reasons: ["missing_hardware"] };
  if (!hw.profile || !Number.isSafeInteger(hw.profile.hardwareConcurrency) || hw.profile.hardwareConcurrency < 1) {
    return { validProfile: false, penalty: 1, reasons: ["missing_hardware_profile"] };
  }

  let penalty = 0;
  const reasons = [];
  const fullCollectorSchema = hw.version !== undefined || hw.geometry !== undefined || hw.timing !== undefined;

  if (hw.webgl && typeof hw.webgl === "object") {
    if (Array.isArray(hw.webgl.softwareRasterizers) && hw.webgl.softwareRasterizers.length > 0) {
      penalty += 0.35;
      reasons.push("software_rasterizer");
    }
    if (hw.webgl.legacyDirect3D9 === true) penalty += 0.10;
    if (hw.webgl.status === "unavailable") {
      penalty += 0.15;
    } else if (hw.webgl.status === "ok") {
      const hasVendor = NON_EMPTY_STR(hw.webgl.unmaskedVendor) || NON_EMPTY_STR(hw.webgl.vendor);
      const hasRenderer = NON_EMPTY_STR(hw.webgl.unmaskedRenderer) || NON_EMPTY_STR(hw.webgl.renderer);
      if (!hasVendor || !hasRenderer) {
        penalty += 0.25;
        reasons.push("webgl_ok_missing_renderer");
      }
    } else {
      penalty += 0.15;
      reasons.push("webgl_not_ok");
    }
  } else if (fullCollectorSchema) {
    penalty += 0.15;
    reasons.push("missing_hardware_probe");
  }

  if (hw.audio && typeof hw.audio === "object") {
    if (hw.audio.silent === true) penalty += 0.15;
    if (hw.audio.status === "error") {
      penalty += 0.10;
    } else if (hw.audio.status !== "ok") {
      penalty += 0.15;
      reasons.push("audio_not_ok");
    } else if (!hasValidAudioMetrics(hw.audio)) {
      penalty += 0.25;
      reasons.push("audio_ok_missing_metrics");
    }
  } else if (fullCollectorSchema) {
    penalty += 0.15;
    reasons.push("missing_hardware_probe");
  }

  // Canvas 2D / Fonts availability (scored signal, not cryptographic KDF)
  const hasFonts = hw.fonts && typeof hw.fonts === "object";
  if ((hasFonts && hw.fonts.status === "unavailable") || hw.canvas2d === false) {
    penalty += 0.15;
  } else if (hasFonts) {
    const measures = Array.isArray(hw.fonts.measurements) ? hw.fonts.measurements : [];
    if (hw.fonts.status === "ok" && measures.length === 0) {
      penalty += 0.30;
      reasons.push("fonts_ok_empty_measurements");
    } else if (hw.fonts.status === "ok" && !hasValidFontMeasurements(measures)) {
      penalty += 0.30;
      reasons.push("fonts_ok_invalid_measurements");
    } else if (hw.fonts.status !== "ok") {
      penalty += 0.15;
      reasons.push("fonts_not_ok");
    }
  } else if (fullCollectorSchema) {
    penalty += 0.15;
    reasons.push("missing_hardware_probe");
  }

  if (hw.geometry && typeof hw.geometry === "object" && hw.geometry.checks) {
    const checks = hw.geometry.checks;
    if (checks.outerAtLeastInner === false)     penalty += 0.05;
    if (checks.availableWithinScreen === false) penalty += 0.05;
  }

  if (Array.isArray(hw.anomalies)) {
    const moderate = hw.anomalies.filter(a => a && a.strength === "moderate").length;
    const weak     = hw.anomalies.filter(a => a && a.strength === "weak").length;
    penalty += moderate * 0.15;
    penalty += weak * 0.03;
  }

  if (hw.consistency === "discrepancies_observed") {
    penalty += 0.10;
  }

  if (hw.timing && typeof hw.timing === "object") {
    if (!Number.isFinite(hw.timing.elapsedMs) || hw.timing.elapsedMs < 0) {
      penalty += 0.15;
      reasons.push("invalid_hardware_timing");
    }
  }

  return { validProfile: true, penalty, reasons };
}

/**
 * Hardware Consistency sub-score (0–1).
 */
function scoreHardware(hw) {
  const analysis = analyzeHardwareEvidence(hw);
  if (!analysis.validProfile) return 0;
  return clamp01(1.0 - analysis.penalty);
}

module.exports = { scoreHardware, analyzeHardwareEvidence };
