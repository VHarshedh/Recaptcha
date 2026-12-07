"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const { createServer } = require("../attestation/server");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { computeScore } = require("../attestation/scorer");
const {
  parseEdgeFpSecret,
  signEdgeFingerprint,
  verifyEdgeFingerprint,
  mergeEdgeHeaderCheck,
} = require("../attestation/header_check");
const { verifyToken } = require("../attestation/verifier");
const { RateLimiter } = require("../attestation/rate_limiter");
const { SessionStore } = require("../compiler/middleware");
const { deriveSessionKey } = require("../compiler/ecdh_session");
const { hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");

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

function makeValidTelemetry(ua) {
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
    pow: { serverVerified: true, difficulty: 16, durationMs: 120 },
  };
}

async function sendEncryptedAttest(base, sessionStore, getCapturedSid, hdrs, ua, extra = {}) {
  const col = await fetch(`${base}/collector.js`, { headers: hdrs });
  assert.equal(col.status, 200);
  const sid = getCapturedSid();
  const sess = sessionStore._map.get(sid);
  sess.createdAt = Date.now() - 2500;

  const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const aesKey = deriveSessionKey(
    crypto.diffieHellman({ privateKey: client.privateKey, publicKey: sess.keyPair.publicKey }),
    sess.expectedVmState
  );
  const payload = makeValidTelemetry(ua);
  payload.kinematics.mouse.entropyRatio = 0.8 + Math.random() * 0.15;
  payload.pow = { challenge: sess.pow.challenge, ...solvePoW(sess.pow.challenge, sess.pow.difficulty), durationMs: 120 };

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final(), cipher.getAuthTag()]);

  const headers = {
    ...hdrs,
    origin: base,
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "content-type": "application/json",
    ...extra,
  };
  const res = await fetch(`${base}/attest`, {
    method: "POST",
    headers,
    body: JSON.stringify({ sid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
  });
  return { status: res.status, json: await res.json() };
}

async function testEdgeFingerprintHardening() {
  const secret = crypto.randomBytes(32);

  // 1. Secret parsing validation (Buffer, hex, base64url, base64, invalid lengths)
  assert.deepEqual(parseEdgeFpSecret(secret), secret);
  assert.deepEqual(parseEdgeFpSecret(secret.toString("hex")), secret);
  assert.deepEqual(parseEdgeFpSecret(secret.toString("base64url")), secret);
  assert.deepEqual(parseEdgeFpSecret(secret.toString("base64")), secret);
  assert.equal(parseEdgeFpSecret(null), null);
  assert.throws(() => parseEdgeFpSecret(Buffer.alloc(16)), /32-byte/);
  assert.throws(() => parseEdgeFpSecret("not-a-valid-secret"), /EDGE_FP_SECRET/);

  // 2. Direct header verification: valid, missing, malformed, wrong signature, expired, future skew, flags
  const now = Date.now();
  const baseClaims = {
    ts: now,
    ja4Mismatch: false,
    http2Mismatch: false,
    asnRisk: 0,
    fpHash: "ja4:t13d1516h2_8daaf6152771_e5627efa2ab1",
  };
  const validHeader = signEdgeFingerprint(baseClaims, secret);
  const ok = verifyEdgeFingerprint({ headers: { "x-edge-fp": validHeader } }, secret, { now });
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureValid, true);
  assert.equal(ok.fresh, true);
  assert.equal(ok.penalty, 0);
  assert.deepEqual(ok.anomalies, []);

  const missing = verifyEdgeFingerprint({ headers: {} }, secret, { now });
  assert.equal(missing.valid, false);
  assert.equal(missing.reason, "missing_edge_fp");
  assert(missing.penalty >= 0.8);

  const [payloadPart, sigPart] = validHeader.split(".");
  const tamperedSig = `${payloadPart}.${sigPart.slice(0, -1)}${sigPart.endsWith("A") ? "B" : "A"}`;
  const badSig = verifyEdgeFingerprint({ headers: { "x-edge-fp": tamperedSig } }, secret, { now });
  assert.equal(badSig.valid, false);
  assert.equal(badSig.reason, "invalid_edge_fp_signature");

  const expiredHeader = signEdgeFingerprint({ ...baseClaims, ts: now - 31_000 }, secret);
  const expired = verifyEdgeFingerprint({ headers: { "x-edge-fp": expiredHeader } }, secret, { now });
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, "expired_edge_fp");
  assert.equal(expired.fresh, false);

  const futureHeader = signEdgeFingerprint({ ...baseClaims, ts: now + 6_000 }, secret);
  const futureSkew = verifyEdgeFingerprint({ headers: { "x-edge-fp": futureHeader } }, secret, { now });
  assert.equal(futureSkew.valid, false);
  assert.equal(futureSkew.reason, "expired_edge_fp");

  const boundaryHeader = signEdgeFingerprint({ ...baseClaims, ts: now - 30_000 }, secret);
  assert.equal(verifyEdgeFingerprint({ headers: { "x-edge-fp": boundaryHeader } }, secret, { now }).valid, true);

  const ja4Bad = verifyEdgeFingerprint({
    headers: { "x-edge-fp": signEdgeFingerprint({ ...baseClaims, ja4Mismatch: true }, secret) },
  }, secret, { now });
  assert.equal(ja4Bad.valid, false);
  assert.equal(ja4Bad.reason, "ja4_mismatch");
  assert(ja4Bad.anomalies.includes("edge_ja4_mismatch"));

  const h2Bad = verifyEdgeFingerprint({
    headers: { "x-edge-fp": signEdgeFingerprint({ ...baseClaims, http2Mismatch: true }, secret) },
  }, secret, { now });
  assert.equal(h2Bad.valid, false);
  assert.equal(h2Bad.reason, "http2_mismatch");
  assert(h2Bad.anomalies.includes("edge_http2_mismatch"));

  // 3. Scorer integration: mismatch clamps <= 0.10 and emits structured edge_fingerprint_mismatch warning
  const scorerLogs = [];
  const scoredMismatch = computeScore(
    makeValidTelemetry("Mozilla/5.0 Chrome/130.0"),
    mergeEdgeHeaderCheck({ penalty: 0, anomalies: [] }, ja4Bad),
    { sessionAgeMs: 2000, subnet: "203.0.113.0/24", logger: (entry) => scorerLogs.push(entry) }
  );
  assert(scoredMismatch.score <= 0.10, `expected <= 0.10, got ${scoredMismatch.score}`);
  assert.equal(scoredMismatch.clamped, true);
  assert(scoredMismatch.clampReason.includes("ja4_mismatch"));
  const mismatchEvent = scorerLogs.find((e) => e.event === "edge_fingerprint_mismatch");
  assert(mismatchEvent, "expected edge_fingerprint_mismatch warning");
  assert.equal(mismatchEvent.ja4Mismatch, true);
  assert.equal(mismatchEvent.fpHash, baseClaims.fpHash);
  assert.equal(mismatchEvent.subnet, "203.0.113.0/24");

  const cleanLogs = [];
  const scoredClean = computeScore(
    makeValidTelemetry("Mozilla/5.0 Chrome/130.0"),
    mergeEdgeHeaderCheck({ penalty: 0, anomalies: [] }, ok),
    { sessionAgeMs: 2000, subnet: "203.0.113.0/24", logger: (entry) => cleanLogs.push(entry) }
  );
  assert(scoredClean.score >= 0.70);
  assert.equal(cleanLogs.some((e) => e.event === "edge_fingerprint_mismatch"), false);

  // 4. Server guardrail: edgeFpSecret without TRUST_PROXY=1 throws in production & warns otherwise
  const oldEnv = process.env.NODE_ENV;
  const oldMode = process.env.ATTESTATION_STATE_MODE;
  const oldTrustProxy = process.env.TRUST_PROXY;
  const oldEdgeEnv = process.env.EDGE_FP_SECRET;
  try {
    delete process.env.TRUST_PROXY;
    delete process.env.EDGE_FP_SECRET;
    process.env.NODE_ENV = "production";
    process.env.ATTESTATION_STATE_MODE = "single-process";
    const prodAdaptive = new AdaptiveChallenge(new SessionStore(100, 60_000), { authorize: () => true });
    assert.throws(
      () => createServer({ adaptive: prodAdaptive, edgeFpSecret: secret }),
      /TRUST_PROXY=1/
    );

    process.env.NODE_ENV = "development";
    const warnLogs = [];
    const warnSrv = createServer({
      allowInsecureDemo: true,
      edgeFpSecret: secret,
      logger: (entry) => warnLogs.push(entry),
    });
    warnSrv.close();
    assert(warnLogs.some((e) => e.event === "edge_fp_trust_proxy_disabled"));

    // 5. Full E2E HTTP integration with TRUST_PROXY=1 and EDGE_FP_SECRET env var
    process.env.TRUST_PROXY = "1";
    process.env.EDGE_FP_SECRET = secret.toString("base64url");

    const sessionStore = new SessionStore(100, 300_000, 100);
    let capturedSid = null;
    const realSet = sessionStore.set.bind(sessionStore);
    sessionStore.set = (sid, val, resId) => {
      capturedSid = sid;
      return realSet(sid, val, resId);
    };
    const e2eLogs = [];
    const e2eAdaptive = new AdaptiveChallenge(new SessionStore(100, 60_000), {
      secret: crypto.randomBytes(32),
      authorize: () => true,
      logger: (entry) => e2eLogs.push(entry),
    });
    const server = createServer({
      sessionStore,
      adaptive: e2eAdaptive,
      logger: (entry) => e2eLogs.push(entry),
      rateLimiter: new RateLimiter({ maxRequests: 100, failureLimit: 50 }),
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const base = `http://127.0.0.1:${server.address().port}`;
      const ua = "Mozilla/5.0 Chrome/130.0";
      const hdrs = {
        "user-agent": ua,
        "accept-language": "en-US",
        "sec-ch-ua": '"Chromium";v="130"',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-mobile": "?0",
        "x-forwarded-for": "198.51.100.42",
      };

      const targetHost = new URL(base).host.toLowerCase();
      const boundClaims = {
        ...baseClaims,
        method: "POST",
        path: "/attest",
        host: targetHost,
        ip: "198.51.100.42",
      };

      // Valid request-bound header passes and issues signed token
      const validEdgeHdr = signEdgeFingerprint(boundClaims, secret, { now: Date.now() });
      const passRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": validEdgeHdr });
      assert.equal(passRes.status, 200);
      assert.equal(passRes.json.status, "passed");
      assert(passRes.json.score >= 0.70);
      assert(verifyToken(passRes.json.token, { action: "login", origin: base, host: base, clientIP: "198.51.100.42" }).valid);

      // Unbound X-Edge-FP (missing method/path/host/ip) fails closed when server requires request binding
      const unboundHdr = signEdgeFingerprint(baseClaims, secret, { now: Date.now() });
      const unboundRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": unboundHdr });
      assert.equal(unboundRes.json.status, "step_up_visual");
      assert(unboundRes.json.score <= 0.10);
      assert.equal(unboundRes.json.token, undefined);

      // Replaying X-Edge-FP minted for GET /collector.js onto POST /attest fails with edge_fp_request_mismatch
      const collectorHdr = signEdgeFingerprint({
        ...boundClaims,
        method: "GET",
        path: "/collector.js",
      }, secret, { now: Date.now() });
      const wrongEndpointRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": collectorHdr });
      assert.equal(wrongEndpointRes.json.status, "step_up_visual");
      assert(wrongEndpointRes.json.score <= 0.10);
      assert.equal(wrongEndpointRes.json.token, undefined);

      // Replaying X-Edge-FP from another Host fails with edge_fp_request_mismatch
      const wrongHostHdr = signEdgeFingerprint({
        ...boundClaims,
        host: "other.example",
      }, secret, { now: Date.now() });
      const wrongHostRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": wrongHostHdr });
      assert.equal(wrongHostRes.json.status, "step_up_visual");
      assert(wrongHostRes.json.score <= 0.10);
      assert.equal(wrongHostRes.json.token, undefined);

      // Replaying X-Edge-FP from another client IP fails with edge_fp_request_mismatch
      const wrongIpHdr = signEdgeFingerprint({
        ...boundClaims,
        ip: "203.0.113.99",
      }, secret, { now: Date.now() });
      const wrongIpRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": wrongIpHdr });
      assert.equal(wrongIpRes.json.status, "step_up_visual");
      assert(wrongIpRes.json.score <= 0.10);
      assert.equal(wrongIpRes.json.token, undefined);
      assert(e2eLogs.some((e) => e.event === "edge_fingerprint_mismatch" && e.reason === "edge_fp_request_mismatch"));

      // Missing header fails closed to step_up_visual and logs edge_fingerprint_mismatch
      const missingRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua);
      assert.equal(missingRes.json.status, "step_up_visual");
      assert(missingRes.json.score <= 0.10);
      assert.equal(missingRes.json.token, undefined);

      // Tampered HMAC header fails closed
      const tamperedRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": tamperedSig });
      assert.equal(tamperedRes.json.status, "step_up_visual");
      assert(tamperedRes.json.score <= 0.10);
      assert.equal(tamperedRes.json.token, undefined);

      // Expired header fails closed
      const staleHdr = signEdgeFingerprint({ ...boundClaims, ts: Date.now() - 35_000 }, secret);
      const staleRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": staleHdr });
      assert.equal(staleRes.json.status, "step_up_visual");
      assert(staleRes.json.score <= 0.10);
      assert.equal(staleRes.json.token, undefined);

      // Mismatched JA4 / HTTP2 flags fail closed and emit structured warning
      const mismatchHdr = signEdgeFingerprint({
        ...boundClaims,
        ts: Date.now(),
        ja4Mismatch: true,
        http2Mismatch: true,
      }, secret);
      const mismatchRes = await sendEncryptedAttest(base, sessionStore, () => capturedSid, hdrs, ua, { "x-edge-fp": mismatchHdr });
      assert.equal(mismatchRes.json.status, "step_up_visual");
      assert(mismatchRes.json.score <= 0.10);
      assert.equal(mismatchRes.json.token, undefined);

      const mismatchLogs = e2eLogs.filter((e) => e.event === "edge_fingerprint_mismatch");
      assert(mismatchLogs.length >= 4);
      const latestMismatch = mismatchLogs[mismatchLogs.length - 1];
      assert.equal(latestMismatch.ja4Mismatch, true);
      assert.equal(latestMismatch.http2Mismatch, true);
      assert.equal(latestMismatch.fpHash, baseClaims.fpHash);
    } finally {
      if (typeof server.closeAllConnections === "function") server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    if (oldEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = oldEnv;
    if (oldMode === undefined) delete process.env.ATTESTATION_STATE_MODE; else process.env.ATTESTATION_STATE_MODE = oldMode;
    if (oldTrustProxy === undefined) delete process.env.TRUST_PROXY; else process.env.TRUST_PROXY = oldTrustProxy;
    if (oldEdgeEnv === undefined) delete process.env.EDGE_FP_SECRET; else process.env.EDGE_FP_SECRET = oldEdgeEnv;
  }

  console.log("Signed edge-fingerprint verification (X-Edge-FP) tests passed");
}

if (require.main === module) {
  testEdgeFingerprintHardening().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}

module.exports = { testEdgeFingerprintHardening };
