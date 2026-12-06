"use strict";

function validModalKinematics(k) {
  if (!k || typeof k !== "object") return false;
  for (const field of [
    "untrustedCount", "trustedKeydowns", "dwellCount", "ttfkMs", "totalTypingMs",
    "dwellVariance", "intervalVariance", "trustedPointerdowns", "trustedFocusChanges",
    "screenSamples", "displacementSamples", "zeroScreenDeltaRatio", "zeroMovementRatio",
  ]) {
    if (!Number.isFinite(k[field]) || k[field] < 0) return false;
  }
  if (k.zeroScreenDeltaRatio > 1 || k.zeroMovementRatio > 1 ||
      (k.screenSamples >= 8 && k.zeroScreenDeltaRatio >= 0.9) ||
      (k.displacementSamples >= 8 && k.zeroMovementRatio >= 0.9)) {
    return false;
  }
  if (!(k.trustedPointerdowns >= 1 && k.pointerBeforeTyping === true) &&
      !(k.trustedFocusChanges >= 1 && k.focusBeforeTyping === true)) {
    return false;
  }
  if (k.imeFallbackCount !== undefined &&
      (!Number.isSafeInteger(k.imeFallbackCount) || k.imeFallbackCount < 0 || k.imeFallbackCount > k.trustedKeydowns)) {
    return false;
  }
  const imeFallback = k.imeFallbackCount || 0;
  const dwellOk = imeFallback > 0
    ? (Number.isSafeInteger(k.dwellCount) && k.dwellCount >= 0 && k.dwellCount <= k.trustedKeydowns && (k.dwellCount + imeFallback) >= 6)
    : (Number.isSafeInteger(k.dwellCount) && k.dwellCount >= 6 && k.dwellCount <= k.trustedKeydowns && k.dwellVariance >= 4);
  return k.untrustedCount === 0 && Number.isSafeInteger(k.trustedKeydowns) && k.trustedKeydowns >= 6 &&
    dwellOk && k.ttfkMs >= 250 && k.totalTypingMs >= 300 && k.intervalVariance >= 8;
}

module.exports = { validModalKinematics };
