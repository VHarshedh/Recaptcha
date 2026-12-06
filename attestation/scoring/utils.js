"use strict";

function countInteractions(counts = {}) {
  return ["mousemove", "touchstart", "touchmove", "keydown", "pointerdown", "mousedown"]
    .reduce((sum, key) => sum + (Number.isSafeInteger(counts?.[key]) && counts[key] > 0 ? counts[key] : 0), 0);
}

function clamp01(v) {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(1, v));
}

function round4(v) {
  return Math.round(v * 10000) / 10000;
}

module.exports = { countInteractions, clamp01, round4 };
