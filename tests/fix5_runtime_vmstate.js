"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { ROOT_DIR } = require("./helpers");
const { compile } = require("../compiler/pipeline");
const { decryptTelemetry } = require("../compiler/ecdh_session");
const { computeScore, _scoreHardware } = require("../attestation/scorer");

async function testFix5RuntimeScoringNodeBudgetAndVmState() {
  // 5a. RuntimeIntegrity emits structured probeGroups & scorer ignores spoofed confidence_penalty
  const cleanCtx = vm.createContext({ console: { debug() {} } });
  vm.runInContext(fs.readFileSync(path.join(ROOT_DIR, "client/runtime_integrity.js"), "utf8"), cleanCtx);
  const cleanRt = cleanCtx.RuntimeIntegrity.collect();
  assert(cleanRt.probeGroups && Array.isArray(cleanRt.probeGroups.native));
  assert.equal(cleanRt.probeGroups.native.length, 0);

  const tamperedCtx = vm.createContext({ console: { debug() {} } });
  vm.runInContext("Function.prototype.toString = function() { return 'spoofed'; };", tamperedCtx);
  vm.runInContext(fs.readFileSync(path.join(ROOT_DIR, "client/runtime_integrity.js"), "utf8"), tamperedCtx);
  const tamperedRt = tamperedCtx.RuntimeIntegrity.collect();
  assert(tamperedRt.probeGroups.native.length > 0);

  const spoofedPayload = {
    runtime: { ...tamperedRt, confidence_penalty: 0, tampering_detected: false },
    hardware: { profile: { hardwareConcurrency: 8 } },
    kinematics: { eventCounts: { mousemove: 50 }, mouse: { pointCount: 20, entropyRatio: 0.9 } },
    pow: { serverVerified: true },
  };
  const scored = computeScore(spoofedPayload);
  assert(scored.score <= 0.1, `expected server-side hard clamp <= 0.1 despite spoofed confidence_penalty=0, got ${scored.score}`);
  assert(scored.clamped);

  // 5b. validTelemetry total node budget rejects wide/deep amplification payloads
  const widePayload = {
    runtime: { confidence_penalty: 0 },
    hardware: { profile: { hardwareConcurrency: 8 }, bloat: Array.from({ length: 2500 }, (_, i) => i) },
    kinematics: { eventCounts: { mousemove: 50 } },
    pow: { serverVerified: true },
  };
  const bloated = computeScore(widePayload);
  assert.equal(bloated.score, 0);
  assert.equal(bloated.clampReason, "missing payload");

  // 5c. Blocked 2D canvas does not break vmState AES-GCM decryption & penalizes hardware score
  assert(_scoreHardware({ profile: { hardwareConcurrency: 8 }, canvas2d: true }) === 1);
  assert(_scoreHardware({ profile: { hardwareConcurrency: 8 }, canvas2d: false }) === 0.85);
  assert(_scoreHardware({ profile: { hardwareConcurrency: 8 }, fonts: { status: "unavailable" } }) === 0.85);

  const build = compile({ sourceFiles: ["runtime_integrity.js", "hardware_consistency.js", "kinematics.js"], powDifficulty: 1 });
  let wire;
  const subtle = {};
  for (const name of ["encrypt", "decrypt", "importKey", "generateKey", "deriveBits", "exportKey", "digest"]) {
    subtle[name] = crypto.webcrypto.subtle[name].bind(crypto.webcrypto.subtle);
  }
  const vmCtx = vm.createContext({
    Uint8Array, Int32Array, Float32Array, ArrayBuffer, DataView,
    crypto: { subtle, getRandomValues: crypto.webcrypto.getRandomValues.bind(crypto.webcrypto) },
    TextEncoder, atob, btoa, performance, setTimeout, clearTimeout,
    addEventListener() {}, removeEventListener() {},
    solvePoW: async () => ({ nonce: 0, durationMs: 1 }),
    fetch: async (_u, opts) => { wire = JSON.parse(opts.body); return { ok: true, json: async () => ({ status: "passed", token: "t" }) }; },
  });
  vmCtx.window = vmCtx;
  vmCtx.navigator = { [Symbol.toStringTag]: "Navigator" };
  vmCtx.document = { createElement: () => ({ getContext: () => null }) };
  vm.runInContext(build.bundle, vmCtx);
  await vmCtx.__attestation.execute("login");
  const plain = decryptTelemetry(wire, build.ecdhKeyPair.privateKey, build.expectedVmState);
  assert.equal(plain.hardware.canvas2d, false);
}

module.exports = { testFix5RuntimeScoringNodeBudgetAndVmState };
