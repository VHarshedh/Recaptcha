"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const { createServer } = require("../attestation/server");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { computeScore, _scoreHardware } = require("../attestation/scorer");
const { extractHeaderProfile, verifyHeaderConsistency } = require("../attestation/header_check");
const { TelemetryMonitor } = require("../attestation/telemetry_monitor");
const { RateLimiter } = require("../attestation/rate_limiter");
const { SessionStore } = require("../compiler/middleware");
const { deriveSessionKey } = require("../compiler/ecdh_session");
const { generateChallenge, hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");

function solvePoW(challenge, difficulty) {
  const pad = createScratchpad(challenge);
  for (let nonce = 0; ; nonce++) {
    if (countLeadingZeroBits(hashPoW(challenge, nonce, pad)) >= difficulty) return { nonce };
  }
}

const VALID_FONT_SAMPLES = [
  {
    text: "mmmmWWWWiiiIl1 0123456789",
    fallback: "monospace",
    baseline: { width: 320.5, left: 1.2, right: 319.3, inkWidth: 320.5 },
    target: { width: 318.2, left: 1.1, right: 317.1, inkWidth: 318.2 },
  },
  {
    text: "mmmmWWWWiiiIl1 0123456789",
    fallback: "serif",
    baseline: { width: 310.0, left: 1.0, right: 309.0, inkWidth: 310.0 },
    target: { width: 314.0, left: 1.1, right: 312.9, inkWidth: 314.0 },
  },
  {
    text: "Hamburgefontsiv AV fi ffi",
    fallback: "monospace",
    baseline: { width: 290.5, left: 1.2, right: 289.3, inkWidth: 290.5 },
    target: { width: 295.0, left: 1.1, right: 293.9, inkWidth: 295.0 },
  },
  {
    text: "Hamburgefontsiv AV fi ffi",
    fallback: "serif",
    baseline: { width: 282.0, left: 1.0, right: 281.0, inkWidth: 282.0 },
    target: { width: 288.0, left: 1.1, right: 286.9, inkWidth: 288.0 },
  },
];

function makeAdaptedSchemaCompletePayload(ua) {
  return {
    action: "login",
    runtime: {
      confidence_penalty: 0,
      receiverErrorText: "TypeError: Illegal invocation",
      probeGroups: {
        native: [], receiver: [], collections: [],
        "automation-stack": [], "automation-globals": [],
        stack: [], format: [], coverage: [],
      },
      anomalies: [],
      serialization: { stackGetterCalls: 0 },
      tampering_detected: false,
    },
    hardware: {
      version: 1,
      profile: {
        userAgent: ua,
        platform: "Win32",
        uaOS: "Windows",
        platformOS: "Windows",
        hardwareConcurrency: 8,
        explicitAppleSiliconClaim: false,
        cpuArchitecture: "unverified",
      },
      webgl: {
        status: "ok",
        vendor: "Google Inc. (NVIDIA)",
        renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        unmaskedVendor: "Google Inc. (NVIDIA)",
        unmaskedRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
        softwareRasterizers: [],
        legacyDirect3D9: false,
      },
      audio: {
        status: "ok",
        silent: false,
        sampleCount: 500,
        rms: 0.25,
        architecture: "indeterminate",
        sumFloat64Hex: "3ff0000000000000",
      },
      fonts: {
        status: "ok",
        measurements: [{
          family: '"Segoe UI"',
          distinguishableFromFallback: true,
          samples: VALID_FONT_SAMPLES,
        }],
      },
      geometry: {
        status: "ok",
        checks: { outerAtLeastInner: true, availableWithinScreen: true, requestedColorDepth: true },
      },
      anomalies: [],
      timing: { elapsedMs: 42, withinTarget: true },
      consistency: "inconclusive",
    },
    kinematics: {
      version: 1,
      running: true,
      eventCounts: { mousemove: 12, keydown: 4, keyup: 4, rejectedUntrusted: 0 },
      mouse: { pointCount: 12, entropyRatio: 0.92, zeroJerkRatio: 0.03, nearConstantJerkRatio: 0.10 },
      typing: {
        dwell: { milliseconds: { count: 4, mean: 60 }, coefficientOfVariation: 0.21 },
        interval: { milliseconds: { count: 4, mean: 100 }, coefficientOfVariation: 0.35 },
      },
      totalTypingMs: 400,
    },
    pow: { serverVerified: true, difficulty: 16, durationMs: 34 },
  };
}

async function testP3ProductionBoundaryRejectsAdaptedPayload() {
  const sessionStore = new SessionStore();
  let capturedSid = null;
  const origSet = sessionStore.set.bind(sessionStore);
  sessionStore.set = (sid, value, resId) => {
    capturedSid = sid;
    return origSet(sid, value, resId);
  };
  const challenges = new SessionStore(100, 60_000);
  const adaptive = new AdaptiveChallenge(challenges, {
    secret: crypto.randomBytes(32),
    authorize: () => false,
  });
  const server = createServer({
    sessionStore,
    adaptive,
    rateLimiter: new RateLimiter({ maxRequests: 100, failureLimit: 20 }),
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
    const col = await fetch(`${base}/collector.js`, { headers: hdrs });
    assert.equal(col.status, 200);
    const sess = sessionStore._map.get(capturedSid);
    sess.createdAt = Date.now() - 2000;

    const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const aesKey = deriveSessionKey(
      crypto.diffieHellman({ privateKey: client.privateKey, publicKey: sess.keyPair.publicKey }),
      sess.expectedVmState
    );
    const payload = makeAdaptedSchemaCompletePayload(hdrs["user-agent"]);
    payload.pow = { challenge: sess.pow.challenge, ...solvePoW(sess.pow.challenge, sess.pow.difficulty), durationMs: 100 };

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final(), cipher.getAuthTag()]);

    const res = await fetch(`${base}/attest`, {
      method: "POST",
      headers: { ...hdrs, origin: base, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "content-type": "application/json" },
      body: JSON.stringify({ sid: capturedSid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.status, "failed");
    assert.equal(json.error, "Independent verification required");
    assert.equal(json.token, undefined);
  } finally {
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

function testP3TimelinePlatformAndStubFonts() {
  const ua = "Mozilla/5.0 Chrome/130.0";
  const logs = [];
  const logger = (entry) => logs.push(entry);
  const adapted = makeAdaptedSchemaCompletePayload(ua);

  // Exact adapted headless timeline (sessionAgeMs: 125, totalInteractions: 16, typingSpanMs: 400, powDurationMs: 34)
  // is clamped <= 0.30 and emits "impossible_timeline".
  const headless = computeScore(adapted, null, { sessionAgeMs: 125, subnet: "127.0.0.0/24", logger });
  assert(headless.score <= 0.30, `expected headless adapted timeline <= 0.30, got ${headless.score}`);
  assert.equal(headless.clamped, true);
  assert(headless.breakdown.timeline.reasons.includes("burst_gte_10_under_200ms"));
  assert(headless.breakdown.timeline.reasons.includes("typing_duration_exceeds_session_age"));
  assert(logs.some((e) => e.event === "impossible_timeline"));

  // Realistic human session passes cleanly without timeline penalties.
  logs.length = 0;
  const human = computeScore(adapted, null, { sessionAgeMs: 1500, subnet: "127.0.0.0/24", logger });
  assert(human.score >= 0.70, `expected realistic human session >= 0.70, got ${human.score}`);
  assert.equal(human.clamped, false);
  assert.equal(human.breakdown.timeline.reasons.length, 0);
  assert.equal(logs.some((e) => e.event === "impossible_timeline"), false);

  // Sec-CH-UA-Platform vs uaOS / platformOS mismatch.
  const winReq = {
    headers: {
      host: "app.example",
      origin: "https://app.example",
      "user-agent": ua,
      "accept-language": "en-US",
      "sec-ch-ua": '"Chromium";v="130"',
      "sec-ch-ua-platform": '"Windows"',
      "sec-ch-ua-mobile": "?0",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    socket: { encrypted: true, remoteAddress: "192.0.2.10" },
  };
  const winProfile = extractHeaderProfile(winReq);
  const spoofedLinuxTelemetry = makeAdaptedSchemaCompletePayload(ua);
  spoofedLinuxTelemetry.hardware.profile.uaOS = "Linux";
  spoofedLinuxTelemetry.hardware.profile.platformOS = "Linux";
  const mismatch = verifyHeaderConsistency(winProfile, winProfile, spoofedLinuxTelemetry);
  assert(mismatch.anomalies.includes("sec_ch_ua_platform_mismatch"));
  assert(mismatch.penalty >= 0.6);

  // Android compatibility pair (Sec-CH-UA-Platform: "Android", uaOS: "Android", platformOS: "Linux") is allowed.
  const androidReq = {
    ...winReq,
    headers: { ...winReq.headers, "sec-ch-ua-platform": '"Android"' },
  };
  const androidProfile = extractHeaderProfile(androidReq);
  const androidTelemetry = makeAdaptedSchemaCompletePayload(ua);
  androidTelemetry.hardware.profile.uaOS = "Android";
  androidTelemetry.hardware.profile.platformOS = "Linux";
  const androidOk = verifyHeaderConsistency(androidProfile, androidProfile, androidTelemetry);
  assert.equal(androidOk.anomalies.includes("sec_ch_ua_platform_mismatch"), false);

  // Stub font measurements (samples: [] or missing width/inkWidth) and unmeasured audio/typing count lies clamp <= 0.30.
  const stubFontsPayload = structuredClone(adapted);
  stubFontsPayload.hardware.fonts.measurements = [{ family: '"Segoe UI"', distinguishableFromFallback: true, samples: [] }];
  assert(_scoreHardware(stubFontsPayload.hardware) <= 0.70);
  const stubFontsScored = computeScore(stubFontsPayload, null, { sessionAgeMs: 1500, subnet: "127.0.0.0/24", logger });
  assert(stubFontsScored.score <= 0.30, `expected stub fonts clamp <= 0.30, got ${stubFontsScored.score}`);

  const stubAudioPayload = structuredClone(adapted);
  stubAudioPayload.hardware.audio = { status: "ok", silent: false, architecture: "indeterminate" };
  const stubAudioScored = computeScore(stubAudioPayload, null, { sessionAgeMs: 1500, subnet: "127.0.0.0/24", logger });
  assert(stubAudioScored.score <= 0.30, `expected stub audio clamp <= 0.30, got ${stubAudioScored.score}`);

  const countMismatchPayload = structuredClone(adapted);
  countMismatchPayload.kinematics.typing.dwell.milliseconds.count = 10;
  countMismatchPayload.kinematics.typing.interval.milliseconds.count = 10;
  const countMismatchScored = computeScore(countMismatchPayload, null, { sessionAgeMs: 1500, subnet: "127.0.0.0/24", logger });
  assert(countMismatchScored.score <= 0.30, `expected typing count mismatch clamp <= 0.30, got ${countMismatchScored.score}`);
  assert(logs.some((e) => e.event === "inconsistent_kinematics_counts"));

  // mouse.pointCount exceeding eventCounts.mousemove is clamped <= 0.30.
  const mouseMismatchPayload = structuredClone(adapted);
  mouseMismatchPayload.kinematics.mouse.pointCount = 50;
  mouseMismatchPayload.kinematics.eventCounts.mousemove = 12;
  const mouseMismatchScored = computeScore(mouseMismatchPayload, null, { sessionAgeMs: 1500, subnet: "127.0.0.0/24", logger });
  assert(mouseMismatchScored.score <= 0.30, `expected mouse pointCount mismatch clamp <= 0.30, got ${mouseMismatchScored.score}`);

  // Single-sample font stub missing the 4-sample monospace+serif matrix fails font matrix validation.
  const oneSamplePayload = structuredClone(adapted);
  oneSamplePayload.hardware.fonts.measurements[0].samples = [VALID_FONT_SAMPLES[0]];
  assert(_scoreHardware(oneSamplePayload.hardware) <= 0.70);

  // Browser runtime integrity: SubtleCrypto override triggers >=0.65 tampering (clamp <= 0.10),
  // whereas wrapping window.fetch triggers soft 0.25 "network" deduction without hard clamp.
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const { ROOT_DIR } = require("./helpers");
  const rtSrc = fs.readFileSync(path.join(ROOT_DIR, "client/runtime_integrity.js"), "utf8");
  function makeBrowserCtx(fetchFn, subtleDigestFn) {
    const ctx = vm.createContext({
      console: { debug() {} },
    });
    vm.runInContext(`
      var innerNative = Array.prototype.join;
      var nativeGetter = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get;
      function Navigator() {}
      Navigator.prototype = Object.create(Object.prototype);
      Object.defineProperty(Navigator.prototype, "languages", {
        configurable: true,
        get: nativeGetter
      });
      function SubtleCrypto() {}
      SubtleCrypto.prototype.digest = innerNative;
      SubtleCrypto.prototype.encrypt = innerNative;
      SubtleCrypto.prototype.deriveBits = innerNative;
      SubtleCrypto.prototype.importKey = innerNative;
      SubtleCrypto.prototype.generateKey = innerNative;
      var navigator = Object.create(Navigator.prototype);
      navigator.permissions = { query: innerNative };
      var crypto = { subtle: Object.create(SubtleCrypto.prototype) };
      var document = {};
      var fetch = innerNative;
      var window = this;
    `, ctx, { filename: "host.js" });
    if (fetchFn) ctx.fetch = fetchFn;
    if (subtleDigestFn) ctx.SubtleCrypto.prototype.digest = subtleDigestFn;
    return ctx;
  }
  const collectOpts = {
    expectedLanguagesError: "TypeError: Method get ArrayBuffer.prototype.byteLength called on incompatible receiver #<Object>",
  };
  const wrappedFetchCtx = makeBrowserCtx(function wrappedFetch() {}, null);
  vm.runInContext(rtSrc, wrappedFetchCtx, { filename: "collector.js" });
  const fetchRt = wrappedFetchCtx.RuntimeIntegrity.collect(collectOpts);
  assert(fetchRt.probeGroups.network.includes("wrapped_fetch"), "expected wrapped_fetch finding");
  assert.equal(fetchRt.probeGroups.native.length, 0);
  assert(fetchRt.confidence_penalty >= 0.25 && fetchRt.confidence_penalty <= 0.35);
  assert.equal(fetchRt.tampering_detected, false);
  const fetchScored = computeScore({ ...adapted, runtime: fetchRt }, null, { sessionAgeMs: 1500 });
  assert(fetchScored.score >= 0.70, `soft fetch wrapper should not hard-clamp legitimate APM users (${fetchScored.score})`);

  const tamperedSubtleCtx = makeBrowserCtx(null, function fakeDigest() {});
  vm.runInContext(rtSrc, tamperedSubtleCtx, { filename: "collector.js" });
  const subtleRt = tamperedSubtleCtx.RuntimeIntegrity.collect(collectOpts);
  assert(subtleRt.confidence_penalty >= 0.65);
  assert.equal(subtleRt.tampering_detected, true);
  const subtleScored = computeScore({ ...adapted, runtime: subtleRt }, null, { sessionAgeMs: 1500 });
  assert(subtleScored.score <= 0.10, `expected SubtleCrypto hook hard clamp <= 0.10, got ${subtleScored.score}`);

  // Throwing toString overrides must still emit network/native anomalies instead of probe_interrupted.
  const throwingToStringFetch = function nativeMaskedFetch() {};
  Object.defineProperty(throwingToStringFetch, "toString", {
    get() { throw new Error("blocked toString"); },
  });
  const throwingFetchCtx = makeBrowserCtx(throwingToStringFetch, null);
  vm.runInContext(rtSrc, throwingFetchCtx, { filename: "collector.js" });
  const throwingFetchRt = throwingFetchCtx.RuntimeIntegrity.collect(collectOpts);
  assert(throwingFetchRt.probeGroups.network.includes("wrapped_fetch"), "expected wrapped_fetch even with throwing toString");
  assert(!throwingFetchRt.probeGroups.coverage.includes("probe_interrupted"), "window.fetch probe must not abort to coverage");

  const nonCallableDigest = function maskedDigest() {};
  Object.defineProperty(nonCallableDigest, "toString", { value: null });
  const nonCallableSubtleCtx = makeBrowserCtx(null, nonCallableDigest);
  vm.runInContext(rtSrc, nonCallableSubtleCtx, { filename: "collector.js" });
  const nonCallableSubtleRt = nonCallableSubtleCtx.RuntimeIntegrity.collect(collectOpts);
  assert(nonCallableSubtleRt.probeGroups.native.includes("tostring_mismatch"), "expected tostring_mismatch when toString is non-callable");
  assert(nonCallableSubtleRt.tampering_detected, "non-callable SubtleCrypto method toString must flag tampering");

  assert.equal(_scoreHardware(adapted.hardware), 1.0);
}

async function testP3RepeatedFingerprintAndIssuanceBurst() {
  // 1. TelemetryMonitor per-entry subnet Set is bounded cleanly (Guardrail).
  const mon = new TelemetryMonitor({ repeatThreshold: 3, minSubnets: 2, issuanceLimitPerMinute: 2 });
  const fpPayload = makeAdaptedSchemaCompletePayload("Mozilla/5.0 Chrome/130.0");
  for (let i = 0; i < 60; i++) {
    const r = mon.recordFingerprint(fpPayload, `198.51.${i}.0/24`);
    assert(r.uniqueSubnets <= 32, `expected capped uniqueSubnets <= 32, got ${r.uniqueSubnets}`);
  }

  // 2. Repeated identical fingerprint across >=2 subnets emits warning and forces step-up.
  const prevProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = "1";

  // AdaptiveChallenge test across >= 2 subnets for repeated_telemetry_fingerprint.
  const fpLogs = [];
  const store = new SessionStore(100, 60_000);
  const adaptive = new AdaptiveChallenge(store, {
    secret: crypto.randomBytes(32),
    allowInsecureDemo: true,
    powFactory: () => ({ ...generateChallenge(), difficulty: 8 }),
    logger: (e) => fpLogs.push(e),
  });
  const baseHeaders = {
    host: "app.example",
    origin: "https://app.example",
    "user-agent": "Mozilla/5.0 Chrome/130.0",
    "accept-language": "en-US",
    "sec-ch-ua": '"Chromium";v="130"',
    "sec-ch-ua-platform": '"Windows"',
    "sec-ch-ua-mobile": "?0",
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
  };
  const payload = makeAdaptedSchemaCompletePayload(baseHeaders["user-agent"]);
  const ips = ["203.0.113.10", "198.51.100.10", "203.0.113.11"];
  const statuses = [];
  for (let i = 0; i < ips.length; i++) {
    const req = { headers: baseHeaders, socket: { encrypted: true, remoteAddress: ips[i] } };
    const res = await adaptive.assess(payload, req, { penalty: 0, anomalies: [] }, { sessionId: `fp-${i}`, createdAt: Date.now() - 2000 });
    statuses.push(res.status);
  }
  assert.deepEqual(statuses, ["passed", "passed", "step_up_pow"]);
  const fpEvent = fpLogs.find((e) => e.event === "repeated_telemetry_fingerprint");
  assert(fpEvent, "expected repeated_telemetry_fingerprint warning");
  assert.equal(fpEvent.subnet, "203.0.113.0/24");
  assert(/^[a-f0-9]{16}$/.test(fpEvent.fingerprint));
  assert.equal(JSON.stringify(fpEvent).includes("203.0.113.11"), false);
  assert.equal(JSON.stringify(fpEvent).includes("ANGLE"), false);

  // HTTP server test for token_issuance_burst when exceeding tokenIssuanceAlertPerMinute = 2.
  let lastSid = null;
  const sharedBurstLogs = [];
  const sharedStore = new SessionStore(100, 300_000, 50);
  const realSharedSet = sharedStore.set.bind(sharedStore);
  sharedStore.set = (k, v, r) => { lastSid = k; return realSharedSet(k, v, r); };
  const sharedServer = createServer({
    allowInsecureDemo: true,
    sessionStore: sharedStore,
    tokenIssuanceAlertPerMinute: 2,
    logger: (e) => sharedBurstLogs.push(e),
    rateLimiter: new RateLimiter({ maxRequests: 100, failureLimit: 50 }),
  });
  await new Promise((resolve) => sharedServer.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${sharedServer.address().port}`;
    for (let i = 0; i < 3; i++) {
      // Unique mouse entropy per request so fingerprint monitor doesn't step up #3
      const hdrs = {
        ...baseHeaders,
        origin: base,
        host: `127.0.0.1:${sharedServer.address().port}`,
        "x-forwarded-for": `203.0.114.${i + 1}`,
      };
      const col = await fetch(`${base}/collector.js`, { headers: hdrs });
      assert.equal(col.status, 200);
      const sess = sharedStore._map.get(lastSid);
      sess.createdAt = Date.now() - 2000;
      const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
      const aesKey = deriveSessionKey(
        crypto.diffieHellman({ privateKey: client.privateKey, publicKey: sess.keyPair.publicKey }),
        sess.expectedVmState
      );
      const bodyObj = makeAdaptedSchemaCompletePayload(hdrs["user-agent"]);
      bodyObj.kinematics.mouse.entropyRatio = 0.8 + i * 0.05;
      bodyObj.pow = { challenge: sess.pow.challenge, ...solvePoW(sess.pow.challenge, sess.pow.difficulty), durationMs: 100 };
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify(bodyObj)), cipher.final(), cipher.getAuthTag()]);
      const res = await fetch(`${base}/attest`, {
        method: "POST",
        headers: { ...hdrs, "content-type": "application/json" },
        body: JSON.stringify({ sid: lastSid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
      });
      const data = await res.json();
      assert.equal(data.status, "passed");
    }
    const burstEvent = sharedBurstLogs.find((e) => e.event === "token_issuance_burst");
    assert(burstEvent, "expected token_issuance_burst warning when >2 tokens issued in 1 minute");
    assert.equal(burstEvent.threshold, 2);
    assert(burstEvent.count >= 3);
  } finally {
    if (prevProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = prevProxy;
    if (typeof sharedServer.closeAllConnections === "function") sharedServer.closeAllConnections();
    await new Promise((resolve) => sharedServer.close(resolve));
  }
}

module.exports = {
  testP3ProductionBoundaryRejectsAdaptedPayload,
  testP3TimelinePlatformAndStubFonts,
  testP3RepeatedFingerprintAndIssuanceBurst,
};
