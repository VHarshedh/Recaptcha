"use strict";

const path = require("node:path");
const { hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");

const ROOT_DIR = path.join(__dirname, "..");

function solve(challenge, difficulty) {
  const pad = createScratchpad(challenge);
  for (let nonce = 0; ; nonce++) {
    if (countLeadingZeroBits(hashPoW(challenge, nonce, pad)) >= difficulty) return { nonce };
  }
}

module.exports = { ROOT_DIR, solve };
