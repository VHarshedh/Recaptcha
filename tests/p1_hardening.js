"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { ROOT_DIR } = require("./helpers");
const { compile } = require("../compiler/pipeline");
const { SessionStore } = require("../compiler/middleware");
const { deriveSessionKey } = require("../compiler/ecdh_session");
const { generateChallenge, hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");
const { computeScore, _scoreRuntime, _scoreHardware } = require("../attestation/scorer");
const { AdaptiveChallenge, validModalKinematics } = require("../attestation/adaptive_challenge");
const { RateLimiter } = require("../attestation/rate_limiter");
const { maskIP } = require("../attestation/ip_mask");
const { createServer } = require("../attestation/server");
const { emitSecurityWarning } = require("../attestation/security_log");

function solvePoW(challenge, difficulty) {
  const pad = createScratchpad(challenge);
  for (let nonce = 0; ; nonce++) {
    if (countLeadingZeroBits(hashPoW(challenge, nonce, pad)) >= difficulty) return { nonce };
  }
}

function makeModalVm() {
  let clock = 0;
  const elements = [];
  function makeEl(tag) {
    const node = {
      tag, children: [], events: {}, value: "",
      append(...nodes) { this.children.push(...nodes); },
      appendChild(child) { this.children.push(child); return child; },
      setAttribute() {},
      checkValidity() { return true; },
      addEventListener(name, fn) { this.events[name] = fn; },
      removeEventListener() {},
      attachShadow() { return makeEl("shadow"); },
      remove() {},
      focus() {},
      getContext() {
        return { clearRect() {}, fillRect() {}, drawImage() {}, fillStyle: "", globalAlpha: 1 };
      },
    };
    elements.push(node);
    return node;
  }
  const ctx = vm.createContext({
    AbortController,
    performance: { now: () => clock },
    setTimeout, clearTimeout, setInterval, clearInterval,
    Image: class { set src(v) { if (this.onload) this.onload(); } },
    document: { body: makeEl("body"), activeElement: { focus() {} }, createElement: makeEl },
    Object, Math, Array, Promise, Error, Number, String, window: {},
  });
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(ROOT_DIR, "compiler/step_up.js"), "utf8"), ctx);
  const modal = ctx.openVisualChallenge({
    width: 310, height: 120, background: "#f1f5f9",
    palette: ["#334155"],
    frames: ["data:image/png;base64,AA=="],
    noise: { fps: 60, particles: 5, seed: 7, opacity: 0.3 },
  }, 60_000);
  return {
    modal,
    getClock: () => clock,
    advance: (ms) => { clock += ms; },
    shadow: elements.find((e) => e.tag === "shadow"),
    inputNode: elements.find((e) => e.tag === "input"),
    formNode: elements.find((e) => e.tag === "form"),
  };
}

const VALID_FONT_SAMPLES = [
  { text: "mmmmWWWWiiiIl1 0123456789", fallback: "monospace", baseline: { width: 100, inkWidth: 98 }, target: { width: 104, inkWidth: 102 } },
  { text: "mmmmWWWWiiiIl1 0123456789", fallback: "serif", baseline: { width: 96, inkWidth: 94 }, target: { width: 102, inkWidth: 100 } },
  { text: "Hamburgefontsiv AV fi ffi", fallback: "monospace", baseline: { width: 140, inkWidth: 138 }, target: { width: 144, inkWidth: 142 } },
  { text: "Hamburgefontsiv AV fi ffi", fallback: "serif", baseline: { width: 135, inkWidth: 133 }, target: { width: 141, inkWidth: 139 } },
];

async function testP1ProbeCoverageAndHardwareValidation() {
  // 1a. Empty or unknown runtime probeGroups capped <= 0.40 instead of 1.0.
  assert(_scoreRuntime({ confidence_penalty: 0, probeGroups: {} }) <= 0.40);
  assert(_scoreRuntime({ confidence_penalty: 0, probeGroups: { unknown_family: [] } }) <= 0.40);
  assert(_scoreRuntime({ confidence_penalty: 0, probeGroups: { native: [] } }) <= 0.40);
  assert.equal(_scoreRuntime({
    confidence_penalty: 0,
    probeGroups: {
      native: [], receiver: [], collections: [],
      "automation-stack": [], "automation-globals": [], stack: [], format: [], coverage: [],
    },
  }), 1.0);

  // 1b. Hardware requires actual artifacts when structured probes are provided;
  // "ok" paired with empty fonts.measurements or missing vendor/renderer is penalized.
  const emptyFontsScore = _scoreHardware({
    version: 1,
    profile: { hardwareConcurrency: 8 },
    webgl: { status: "ok", vendor: "Google", renderer: "ANGLE" },
    audio: { status: "ok", sampleCount: 500, rms: 0.25, sumFloat64Hex: "3ff0000000000000" },
    fonts: { status: "ok", measurements: [] },
  });
  assert(emptyFontsScore <= 0.70, `expected empty fonts measurements penalty, got ${emptyFontsScore}`);

  const emptyWebglScore = _scoreHardware({
    version: 1,
    profile: { hardwareConcurrency: 8 },
    webgl: { status: "ok", vendor: "", renderer: "" },
    audio: { status: "ok", sampleCount: 500, rms: 0.25, sumFloat64Hex: "3ff0000000000000" },
    fonts: { status: "ok", measurements: [{ family: "system-ui", samples: VALID_FONT_SAMPLES }] },
  });
  assert(emptyWebglScore <= 0.75, `expected empty webgl vendor/renderer penalty, got ${emptyWebglScore}`);

  const validFullHw = _scoreHardware({
    version: 1,
    profile: { hardwareConcurrency: 8 },
    webgl: { status: "ok", vendor: "Google", renderer: "ANGLE" },
    audio: { status: "ok", sampleCount: 500, rms: 0.25, sumFloat64Hex: "3ff0000000000000" },
    fonts: { status: "ok", measurements: [{ family: "system-ui", samples: VALID_FONT_SAMPLES }] },
  });
  assert.equal(validFullHw, 1.0);
}

async function testP1WallClockTimelineAndSimForgedProfile() {
  const logs = [];
  const logger = (entry) => logs.push(entry);

  // Security logger strictly strips raw IPs, tokens, and full telemetry blobs.
  const sanitized = emitSecurityWarning(logger, "test_redaction", {
    subnet: "203.0.113.0/24",
    clientIP: "203.0.113.42",
    token: "secret.jwt.token",
    telemetry: { raw: "should_never_appear" },
    reason: "check",
    score: 0.25,
  });
  assert.equal(sanitized.clientIP, undefined);
  assert.equal(sanitized.token, undefined);
  assert.equal(sanitized.telemetry, undefined);
  assert.equal(sanitized.subnet, "203.0.113.0/24");

  logs.length = 0;

  // Forged telemetry fixture matching sim/common.py human_telemetry().
  const forgedSimPayload = {
    action: "login",
    sessionAgeMs: 999999, // attacker attempt to spoof session age must be ignored
    runtime: {
      confidence_penalty: 0,
      receiverErrorText: "TypeError: Illegal invocation",
      probeGroups: {},
      anomalies: [],
    },
    hardware: {
      version: 1,
      profile: { userAgent: "Mozilla/5.0 Chrome/130.0", hardwareConcurrency: 8 },
      webgl: { status: "ok", vendor: "Google Inc. (NVIDIA)", renderer: "ANGLE (NVIDIA)" },
      audio: { status: "ok", silent: false },
      fonts: { status: "ok", measurements: [] },
    },
    kinematics: {
      eventCounts: { mousemove: 80, keydown: 20 },
      mouse: { pointCount: 45, entropyRatio: 0.92, zeroJerkRatio: 0.03, nearConstantJerkRatio: 0.10 },
      typing: {
        dwell: { milliseconds: { count: 18, mean: 96 }, coefficientOfVariation: 0.21 },
        interval: { milliseconds: { count: 17, mean: 180 }, coefficientOfVariation: 0.35 },
      },
    },
    pow: { serverVerified: true, difficulty: 16, durationMs: 250 },
  };

  const blocked = computeScore(forgedSimPayload, null, {
    sessionAgeMs: 50,
    subnet: "203.0.113.0/24",
    logger,
  });
  assert(blocked.score <= 0.30, `expected forged sim payload <= 0.30, got ${blocked.score}`);
  assert.equal(blocked.clamped, true);
  assert(blocked.breakdown.timeline.reasons.includes("burst_gt_50_under_100ms"));
  assert(blocked.breakdown.timeline.reasons.includes("burst_gte_20_under_250ms"));
  assert(blocked.breakdown.timeline.reasons.includes("typing_duration_exceeds_session_age"));

  const eventNames = logs.map((e) => e.event);
  assert(eventNames.includes("incomplete_runtime_probes"));
  assert(eventNames.includes("incomplete_hardware_evidence"));
  assert(eventNames.includes("impossible_timeline"));

  // PoW duration exceeding server sessionAgeMs + 500 is clamped even with complete clean probes.
  const validProbePayload = {
    action: "login",
    runtime: {
      confidence_penalty: 0,
      receiverErrorText: "TypeError: Illegal invocation",
      probeGroups: {
        native: [], receiver: [], collections: [],
        "automation-stack": [], "automation-globals": [], stack: [], format: [], coverage: [],
      },
    },
    hardware: {
      version: 1,
      profile: { hardwareConcurrency: 8 },
      webgl: { status: "ok", vendor: "Google", renderer: "ANGLE" },
      audio: { status: "ok", sampleCount: 500, rms: 0.25, sumFloat64Hex: "3ff0000000000000" },
      fonts: { status: "ok", measurements: [{ family: "system-ui", samples: VALID_FONT_SAMPLES }] },
    },
    kinematics: {
      eventCounts: { mousemove: 20 },
      mouse: { pointCount: 15, entropyRatio: 0.9 },
    },
    pow: { serverVerified: true, durationMs: 1200 },
  };
  const slowClaim = computeScore(validProbePayload, null, { sessionAgeMs: 300, logger });
  assert(slowClaim.score <= 0.30);
  assert(slowClaim.breakdown.timeline.reasons.includes("pow_duration_exceeds_session_age"));

  // End-to-end HTTP server verification: immediate POST /attest (<250ms) with >=20 events gets stepped up,
  // while realistic session age (>= 1500ms) passes, and penalized high-score retries log warnings.
  const serverLogs = [];
  const sessionStore = new SessionStore();
  let capturedSid = null;
  const realSet = sessionStore.set.bind(sessionStore);
  sessionStore.set = (sid, value) => {
    capturedSid = sid;
    return realSet(sid, value);
  };
  const challenges = new SessionStore(100, 60_000);
  const rl = new RateLimiter({ maxRequests: 100, failureLimit: 10 });
  const adaptive = new AdaptiveChallenge(challenges, {
    secret: crypto.randomBytes(32),
    allowInsecureDemo: true,
    powFactory: () => ({ ...generateChallenge(), difficulty: 8 }),
    logger: (e) => serverLogs.push(e),
  });
  const server = createServer({
    allowInsecureDemo: true,
    sessionStore,
    adaptive,
    rateLimiter: rl,
    logger: (e) => serverLogs.push(e),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const hdrs = {
      "user-agent": "Mozilla/5.0 Chrome/130.0",
      "accept-language": "en-US",
      "sec-ch-ua": '"Chromium";v="130"',
      "sec-ch-ua-platform": '"Windows"',
      "sec-ch-ua-mobile": "?0",
    };

    async function runSession(forcedAgeMs) {
      const col = await fetch(`${base}/collector.js`, { headers: hdrs });
      assert.equal(col.status, 200);
      const sess = sessionStore._map.get(capturedSid);
      const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
      const aesKey = deriveSessionKey(
        crypto.diffieHellman({ privateKey: client.privateKey, publicKey: sess.keyPair.publicKey }),
        sess.expectedVmState
      );
      const bodyObj = {
        ...validProbePayload,
        hardware: { ...validProbePayload.hardware, profile: { userAgent: hdrs["user-agent"], hardwareConcurrency: 8 } },
        kinematics: { eventCounts: { mousemove: 35 }, mouse: { pointCount: 25, entropyRatio: 0.9 } },
        pow: { challenge: sess.pow.challenge, ...solvePoW(sess.pow.challenge, sess.pow.difficulty), durationMs: 100 },
      };
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify(bodyObj)), cipher.final(), cipher.getAuthTag()]);
      sess.createdAt = Date.now() - forcedAgeMs;
      const res = await fetch(`${base}/attest`, {
        method: "POST",
        headers: { ...hdrs, origin: base, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json" },
        body: JSON.stringify({ sid: capturedSid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
      });
      return { status: res.status, data: await res.json() };
    }

    // Immediate submission (<250ms) with 35 events cannot pass directly.
    const fast = await runSession(40);
    assert.equal(fast.status, 200);
    assert.equal(fast.data.status, "step_up_visual");
    assert(serverLogs.some((e) => e.event === "impossible_timeline" && e.subnet === maskIP("127.0.0.1")));

    // Realistic dwell (>=1500ms) passes cleanly.
    const aged = await runSession(1500);
    assert.equal(aged.status, 200);
    assert.equal(aged.data.status, "passed");

    // Penalized subnet retrying with high-score telemetry logs repeated_high_score_failure.
    for (let i = 0; i < 3; i++) rl.failure(maskIP("127.0.0.1"));
    const penalized = await runSession(1500);
    assert.equal(penalized.status, 200);
    assert.equal(penalized.data.status, "step_up_visual");
    assert(serverLogs.some((e) => e.event === "repeated_high_score_failure"));
  } finally {
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

async function testP1MobileImeVisualCaptchaFlow() {
  // 3a. Mobile Unidentified + trusted beforeinput (with touchstart intent) passes.
  const sim = makeModalVm();
  sim.advance(320);
  sim.shadow.events.touchstart({ type: "touchstart", target: sim.inputNode, isTrusted: true });
  // Shortcut Ctrl+A should be ignored cleanly and not swallow later beforeinput.
  sim.shadow.events.keydown({ type: "keydown", target: sim.inputNode, isTrusted: true, key: "a", code: "KeyA", ctrlKey: true });
  sim.advance(20);

  const chars = ["A", "B", "C", "2", "3", "4"];
  const delays = [140, 195, 110, 230, 165, 130];
  for (let i = 0; i < chars.length; i++) {
    sim.shadow.events.keydown({ type: "keydown", target: sim.inputNode, isTrusted: true, key: "Unidentified", code: "" });
    sim.advance(12);
    sim.shadow.events.beforeinput({
      type: "beforeinput", target: sim.inputNode, isTrusted: true,
      inputType: "insertText", data: chars[i],
    });
    sim.inputNode.value += chars[i];
    sim.shadow.events.input({ type: "input", target: sim.inputNode, isTrusted: true });
    sim.shadow.events.keyup({ type: "keyup", target: sim.inputNode, isTrusted: true, key: "Unidentified", code: "" });
    sim.advance(delays[i]);
  }
  sim.formNode.events.submit({ preventDefault() {} });

  assert.equal(await sim.modal.answer, "ABC234");
  const tel = sim.modal.telemetry();
  assert.equal(tel.trustedKeydowns, 6);
  assert.equal(tel.imeFallbackCount, 6);
  assert(validModalKinematics(tel), "mobile Unidentified + trusted beforeinput should pass validModalKinematics");
  sim.modal.destroy();

  // 3b. Single multi-char paste beforeinput must NOT count as 6 keystrokes.
  const pasteSim = makeModalVm();
  pasteSim.advance(320);
  pasteSim.shadow.events.touchstart({ type: "touchstart", target: pasteSim.inputNode, isTrusted: true });
  pasteSim.shadow.events.beforeinput({
    type: "beforeinput", target: pasteSim.inputNode, isTrusted: true,
    inputType: "insertText", data: "ABC234",
  });
  pasteSim.inputNode.value = "ABC234";
  pasteSim.advance(400);
  pasteSim.formNode.events.submit({ preventDefault() {} });
  await pasteSim.modal.answer;
  const pasteTel = pasteSim.modal.telemetry();
  assert.equal(pasteTel.trustedKeydowns, 0);
  assert.equal(validModalKinematics(pasteTel), false);
  pasteSim.modal.destroy();

  // 3c. Untrusted beforeinput must still reject even with mobile IME timing.
  const untrustedSim = makeModalVm();
  untrustedSim.advance(320);
  untrustedSim.shadow.events.touchstart({ type: "touchstart", target: untrustedSim.inputNode, isTrusted: true });
  for (let i = 0; i < 6; i++) {
    untrustedSim.shadow.events.beforeinput({
      type: "beforeinput", target: untrustedSim.inputNode, isTrusted: false,
      inputType: "insertText", data: chars[i],
    });
    untrustedSim.inputNode.value += chars[i];
    untrustedSim.advance(delays[i]);
  }
  untrustedSim.formNode.events.submit({ preventDefault() {} });
  await untrustedSim.modal.answer;
  assert.equal(validModalKinematics(untrustedSim.modal.telemetry()), false);
  untrustedSim.modal.destroy();

  // 3d. Zero-variance mobile bot timing must still reject.
  assert.equal(validModalKinematics({
    untrustedCount: 0, trustedKeydowns: 6, imeFallbackCount: 6, dwellCount: 0,
    ttfkMs: 300, totalTypingMs: 600, dwellVariance: 0, intervalVariance: 0,
    trustedPointerdowns: 1, trustedFocusChanges: 0, pointerBeforeTyping: true, focusBeforeTyping: false,
    screenSamples: 0, displacementSamples: 0, zeroScreenDeltaRatio: 0, zeroMovementRatio: 0,
  }), false);

  // 3e. Verify compiled obfuscated bundle compiles and exposes __attestation with mobile step_up.js additions.
  const compiled = compile({ sourceFiles: ["runtime_integrity.js", "hardware_consistency.js", "kinematics.js"], powDifficulty: 1 });
  assert(typeof compiled.bundle === "string" && compiled.bundle.length > 0);
  const subtle = {};
  for (const name of ["encrypt", "decrypt", "importKey", "generateKey", "deriveBits", "exportKey", "digest"]) {
    subtle[name] = crypto.webcrypto.subtle[name].bind(crypto.webcrypto.subtle);
  }
  const bCtx = vm.createContext({
    Uint8Array, Int32Array, Float32Array, ArrayBuffer, DataView,
    crypto: { subtle, getRandomValues: crypto.webcrypto.getRandomValues.bind(crypto.webcrypto) },
    TextEncoder, atob, btoa, performance, setTimeout, clearTimeout,
    addEventListener() {}, removeEventListener() {},
    solvePoW: async () => ({ nonce: 0, durationMs: 1 }),
  });
  bCtx.window = bCtx;
  bCtx.navigator = { [Symbol.toStringTag]: "Navigator" };
  bCtx.document = { createElement: () => ({ getContext: () => ({ fillRect() {} }) }) };
  vm.runInContext(compiled.bundle, bCtx);
  assert.equal(typeof bCtx.__attestation.execute, "function");
}

module.exports = {
  testP1ProbeCoverageAndHardwareValidation,
  testP1WallClockTimelineAndSimForgedProfile,
  testP1MobileImeVisualCaptchaFlow,
};
