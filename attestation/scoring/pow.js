"use strict";

/**
 * Proof-of-Work sub-score (0–1).
 * Credit only server-verified work, never client-reported timing.
 */
function scorePoW(pow) {
  if (!pow || typeof pow !== "object") return 0;
  if (pow.serverVerified !== true) return 0;
  return 1;
}

module.exports = { scorePoW };
