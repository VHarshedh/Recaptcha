"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const { ROOT_DIR } = require("./helpers");
const { validatePolicy, loadPolicyFile, DEFAULT_POLICY } = require("../attestation/policy");
const { ALPHABET, parseGlyphFont, loadGlyphFont, renderAnswer } = require("../attestation/visual_captcha");
const { normalizePowDomain, getPowDomain, scratchSuffix, createScratchpad } = require("../pow/scratchpad");
const { verifyPoW, generateChallenge } = require("../pow_verifier");
const { createMiddleware, SessionStore } = require("../compiler/middleware");
const { compile } = require("../compiler/pipeline");
const { generateEphemeralKeyPair, deriveSessionKey } = require("../compiler/ecdh_session");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");

function makeBlobWorkerEnv() {
  class Worker {
    constructor(url) {
      assert.equal(url, "blob:test");
      this.events = {};
      this.stopped = false;
      this.ready = this._blob.text().then((text) => {
        const self = {
          addEventListener: (_type, fn) => {
            this.onWork = fn;
          },
          postMessage: (data) => {
            if (!this.stopped) this.events.message?.({ data });
          },
        };
        vm.runInNewContext(text, { self, TextEncoder, performance });
      });
    }
    addEventListener(type, fn) {
      this.events[type] = fn;
    }
    terminate() {
      this.stopped = true;
    }
    postMessage(data) {
      this.ready.then(() => {
        if (!this.stopped) this.onWork({ data });
      });
    }
  }
  let latestBlob = null;
  class TrackingWorker extends Worker {
    constructor(url) {
      super(url);
    }
    get _blob() {
      return latestBlob;
    }
  }
  return {
    Worker: TrackingWorker,
    Blob,
    setTimeout,
    clearTimeout,
    AbortController,
    URL: {
      createObjectURL(b) {
        latestBlob = b;
        return "blob:test";
      },
      revokeObjectURL() {},
    },
  };
}

function makeCustomFontObj(cols, rows) {
  const fullRow = "1".repeat(cols);
  const edgeRow = "1" + "0".repeat(cols - 2) + "1";
  const font = {};
  for (let i = 0; i < ALPHABET.length; i++) {
    const ch = ALPHABET[i];
    const mat = [];
    for (let y = 0; y < rows; y++) {
      if (y === 0 || y === rows - 1 || y === ((i % (rows - 2)) + 1)) {
        mat.push(fullRow.split("").map(Number));
      } else {
        mat.push(edgeRow.split("").map(Number));
      }
    }
    font[ch] = mat;
  }
  return font;
}

async function testPublicConfigHardening() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pubcfg-"));
  try {
    // 1. Policy validation & external ATTESTATION_POLICY_PATH overrides (fail-closed + subprocess check)
    assert.deepEqual(validatePolicy({}), DEFAULT_POLICY);
    assert.throws(() => validatePolicy("bad"), /expected top-level/);
    assert.throws(() => validatePolicy({ unknownKey: 1 }), /unexpected key/);
    assert.throws(() => validatePolicy({ weights: { runtime: 0.5, hardware: 0.5, kinematics: 0.5, pow: 0.5 } }), /sum to 1\.0/);
    assert.throws(() => validatePolicy({ thresholds: { passScore: 0.50, visualStepUpScore: 0.50 } }), /visualStepUpScore < passScore/);
    assert.throws(() => validatePolicy({ timeline: { slackMs: -1 } }), /slackMs/);
    assert.throws(() => loadPolicyFile(path.join(tmpDir, "missing.policy.json")), /ENOENT/);

    const customPolicyPath = path.join(tmpDir, "custom.policy.json");
    fs.writeFileSync(
      customPolicyPath,
      JSON.stringify({
        weights: { runtime: 0.40, hardware: 0.20, kinematics: 0.20, pow: 0.20 },
        thresholds: { passScore: 0.85, visualStepUpScore: 0.40 },
        timeline: { slackMs: 120, burstUnder100MsGt: 60, burstUnder200MsGte: 12, burstUnder250MsGte: 24 },
        monitor: { windowMs: 120_000, repeatThreshold: 2, minSubnets: 2 },
      })
    );

    const policyCheckScript = `
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { WEIGHTS, computeScore } = require("./attestation/scorer");
const { TelemetryMonitor } = require("./attestation/telemetry_monitor");
const { AdaptiveChallenge } = require("./attestation/adaptive_challenge");
const { SessionStore } = require("./compiler/middleware");

assert.equal(WEIGHTS.runtime, 0.40);
const payload = {
  action: "login",
  runtime: { confidence_penalty: 0, receiverErrorText: "TypeError: Illegal invocation", probeGroups: { native: [], receiver: [], collections: [] }, anomalies: [] },
  hardware: {
    version: 1,
    profile: { userAgent: "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", platform: "Win32", uaOS: "Windows", platformOS: "Windows", hardwareConcurrency: 8 },
    webgl: { status: "ok", vendor: "Google Inc. (NVIDIA)", renderer: "ANGLE (NVIDIA RTX)", softwareRasterizers: [] },
    audio: { status: "ok", silent: false, sampleCount: 500, rms: 0.2, sumFloat64Hex: "0123456789abcdef" },
    fonts: { status: "ok", measurements: [{ family: '"Segoe UI"', samples: [
      { fallback: "monospace", baseline: { width: 320, inkWidth: 320 }, target: { width: 318, inkWidth: 318 } },
      { fallback: "serif", baseline: { width: 310, inkWidth: 310 }, target: { width: 314, inkWidth: 314 } },
      { fallback: "monospace", baseline: { width: 290, inkWidth: 290 }, target: { width: 295, inkWidth: 295 } },
      { fallback: "serif", baseline: { width: 282, inkWidth: 282 }, target: { width: 288, inkWidth: 288 } },
    ] }] },
    geometry: { status: "ok", checks: { outerAtLeastInner: true, availableWithinScreen: true } },
    timing: { elapsedMs: 30 },
  },
  kinematics: {
    eventCounts: { mousemove: 12, keydown: 10, keyup: 10, rejectedUntrusted: 0 },
    mouse: { pointCount: 12, entropyRatio: 0.90, zeroJerkRatio: 0.02, nearConstantJerkRatio: 0.05 },
    typing: { dwell: { milliseconds: { count: 8, mean: 40 }, coefficientOfVariation: 0.2 }, interval: { milliseconds: { count: 8, mean: 35 }, coefficientOfVariation: 0.3 } },
    totalTypingMs: 500,
  },
  pow: { serverVerified: true, difficulty: 16, durationMs: 490 },
};
// Timeline slackMs=120 allows totalTypingMs=500 at sessionAgeMs=400 (500 <= 400+120)
const scored = computeScore(payload, { penalty: 0, anomalies: [] }, { sessionAgeMs: 400 });
assert.deepEqual(scored.breakdown.timeline.reasons, []);

const mon = new TelemetryMonitor();
assert.equal(mon.repeatThreshold, 2);
assert.equal(mon.recordFingerprint(payload, "198.51.100.0/24").repeated, false);
assert.equal(mon.recordFingerprint(payload, "203.0.113.0/24").repeated, true);
`;
    const polChild = spawnSync(process.execPath, ["-e", policyCheckScript], {
      cwd: ROOT_DIR,
      env: { ...process.env, ATTESTATION_POLICY_PATH: customPolicyPath },
      encoding: "utf8",
    });
    assert.equal(polChild.status, 0, polChild.stderr);

    // Malformed policy fails startup cleanly
    const badPolicyPath = path.join(tmpDir, "bad.policy.json");
    fs.writeFileSync(badPolicyPath, "{not valid json");
    const badPolChild = spawnSync(process.execPath, ["-e", 'require("./attestation/policy")'], {
      cwd: ROOT_DIR,
      env: { ...process.env, ATTESTATION_POLICY_PATH: badPolicyPath },
      encoding: "utf8",
    });
    assert.notEqual(badPolChild.status, 0);

    // 2. External visual CAPTCHA glyph font + proportional NxM scaling
    const badMissingChar = makeCustomFontObj(5, 7);
    delete badMissingChar.Z;
    assert.throws(() => parseGlyphFont(badMissingChar), /missing character "Z"/);
    const badInconsistent = makeCustomFontObj(5, 7);
    badInconsistent.A = "01110/100/10001/11111/10001/10001/10001";
    assert.throws(() => parseGlyphFont(badInconsistent), /Inconsistent or invalid glyph width/);
    const badEmptyGlyph = makeCustomFontObj(5, 7);
    badEmptyGlyph.A = "00000/00000/00000/00000/00000/00000/00000";
    assert.throws(() => parseGlyphFont(badEmptyGlyph), /at least one active pixel/);

    const customFontPath = path.join(tmpDir, "custom.font.json");
    fs.writeFileSync(customFontPath, JSON.stringify(makeCustomFontObj(10, 12)));
    const parsedLarge = loadGlyphFont(customFontPath);
    const renderedLarge = renderAnswer("ABCDEF", parsedLarge);
    assert.equal(renderedLarge.width, 310);
    assert.equal(renderedLarge.height, 120);
    assert(renderedLarge.paths.length > 100);

    const fontChild = spawnSync(
      process.execPath,
      ["-e", 'const assert=require("node:assert/strict");const {generateVisual}=require("./attestation/visual_captcha");const v=generateVisual(Buffer.alloc(32,1),"c1");assert(v.instructions.paths.length>50);'],
      { cwd: ROOT_DIR, env: { ...process.env, ATTESTATION_CAPTCHA_FONT_PATH: customFontPath }, encoding: "utf8" }
    );
    assert.equal(fontChild.status, 0, fontChild.stderr);

    // 3. POW_DIFFICULTY validation & 64-char ATTESTATION_POW_DOMAIN round-trip + step-up domain propagation
    const prevDiff = process.env.POW_DIFFICULTY;
    const prevDom = process.env.ATTESTATION_POW_DOMAIN;
    try {
      assert.throws(() => normalizePowDomain("bad:domain"), /Invalid ATTESTATION_POW_DOMAIN/);
      assert.throws(() => normalizePowDomain("a".repeat(65)), /Invalid ATTESTATION_POW_DOMAIN/);

      for (const badDiff of ["abc", "11", "25"]) {
        process.env.POW_DIFFICULTY = badDiff;
        assert.throws(() => createMiddleware({ sessionStore: new SessionStore() }), /Invalid POW_DIFFICULTY/);
      }
      process.env.POW_DIFFICULTY = "12";
      assert.doesNotThrow(() => createMiddleware({ sessionStore: new SessionStore() }));

      const longDomain64 = "priv.dom_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".slice(0, 64);
      assert.equal(longDomain64.length, 64);
      process.env.ATTESTATION_POW_DOMAIN = longDomain64;
      assert.equal(getPowDomain(), longDomain64);

      const challenge = generateChallenge();
      const built = compile({ powChallenge: challenge.challenge, powDifficulty: 8, powDomain: longDomain64 });
      assert.equal(built.pow.domain, longDomain64);

      // Verify inline worker solves the 64-char domain without buffer truncation & passes both JS + Python verifiers
      const workerEnv = makeBlobWorkerEnv();
      vm.runInNewContext(fs.readFileSync(path.join(ROOT_DIR, "client", "pow_inline.js"), "utf8"), workerEnv);
      const sol = await workerEnv.solvePoW({
        challenge: challenge.challenge,
        difficulty: 8,
        domain: longDomain64,
      });
      assert.equal(verifyPoW({ ...challenge, difficulty: 8, nonce: sol.nonce, domain: longDomain64 }).valid, true);
      assert.equal(verifyPoW({ ...challenge, difficulty: 8, nonce: sol.nonce, domain: "cache64-v1" }).valid, false);
      assert.equal(scratchSuffix(createScratchpad(challenge.challenge), sol.nonce, longDomain64).startsWith(`:${longDomain64}:`), true);

      // Step-up PoW domain propagation through AdaptiveChallenge + compiler/step_up.js + client/pow_inline.js
      const stepDomain = "stepup-custom-v9";
      process.env.ATTESTATION_POW_DOMAIN = stepDomain;
      const chalStore = new SessionStore(50, 60_000, 50);
      const adaptive = new AdaptiveChallenge(chalStore, {
        secret: crypto.randomBytes(32),
        authorize: () => true,
        powFactory: (difficulty) => ({ ...generateChallenge(), difficulty: 8, domain: getPowDomain() }),
      });

      const kp = generateEphemeralKeyPair();
      const cli = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const req = {
        headers: {
          host: "app.test",
          origin: "https://app.test",
          "user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
          "accept-language": "en-US",
          "sec-ch-ua": '"Chromium";v="131"',
          "sec-ch-ua-platform": '"Windows"',
          "sec-ch-ua-mobile": "?0",
        },
        socket: { encrypted: true, remoteAddress: "198.51.100.15" },
      };
      const session = {
        sessionId: kp.id,
        keyPair: kp,
        expectedVmState: 42,
        clientPublicKey: cli.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
        sessionAgeMs: 2500,
      };
      const stepResp = await adaptive.assess(
        {
          action: "login",
          runtime: { confidence_penalty: 0.25, receiverErrorText: "TypeError: Illegal invocation", probeGroups: { native: [], receiver: [], collections: [] }, anomalies: [] },
          hardware: {
            version: 1,
            profile: { userAgent: req.headers["user-agent"], platform: "Win32", uaOS: "Windows", platformOS: "Windows", hardwareConcurrency: 8 },
            webgl: { status: "ok", vendor: "Google Inc. (NVIDIA)", renderer: "ANGLE (NVIDIA RTX)", softwareRasterizers: [] },
            audio: { status: "ok", silent: false, sampleCount: 500, rms: 0.2, sumFloat64Hex: "0123456789abcdef" },
            fonts: { status: "ok", measurements: [{ family: '"Segoe UI"', samples: [
              { fallback: "monospace", baseline: { width: 320, inkWidth: 320 }, target: { width: 318, inkWidth: 318 } },
              { fallback: "serif", baseline: { width: 310, inkWidth: 310 }, target: { width: 314, inkWidth: 314 } },
              { fallback: "monospace", baseline: { width: 290, inkWidth: 290 }, target: { width: 295, inkWidth: 295 } },
              { fallback: "serif", baseline: { width: 282, inkWidth: 282 }, target: { width: 288, inkWidth: 288 } },
            ] }] },
          },
          kinematics: {
            eventCounts: { mousemove: 5, keydown: 1, keyup: 1, rejectedUntrusted: 0 },
            mouse: { pointCount: 5, entropyRatio: 0.01 },
          },
          pow: { serverVerified: true, difficulty: 16, durationMs: 80 },
        },
        req,
        { penalty: 0.45, anomalies: ["synthetic"] },
        session,
        0
      );
      assert.equal(stepResp.status, "step_up_pow");
      assert.equal(stepResp.pow.domain, stepDomain);

      // Exercise step_up.js completeAttestation forwarding result.pow.domain into solvePoW
      const stepPowCtx = { ...makeBlobWorkerEnv(), status: "step_up_pow" };
      vm.runInNewContext(
        fs.readFileSync(path.join(ROOT_DIR, "client", "pow_inline.js"), "utf8") +
          "\n" +
          fs.readFileSync(path.join(ROOT_DIR, "compiler", "step_up.js"), "utf8"),
        stepPowCtx
      );
      const token = await stepPowCtx.completeAttestation(stepResp, async (stepPayload) => {
        const aesKey = deriveSessionKey(crypto.diffieHellman({ privateKey: cli.privateKey, publicKey: kp.publicKey }), 42);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
        const ct = Buffer.concat([cipher.update(JSON.stringify(stepPayload)), cipher.final(), cipher.getAuthTag()]);
        return adaptive.verify(
          { sid: kp.id, cpk: session.clientPublicKey, iv: iv.toString("base64"), ct: ct.toString("base64") },
          req
        );
      });
      assert.equal(typeof token, "string");
      assert(token.split(".").length === 3);

      // Python pow_verifier.py cross-check against longDomain64
      const pyBin = fs.existsSync(path.join(ROOT_DIR, "sim", ".venv", "Scripts", "python.exe"))
        ? path.join(ROOT_DIR, "sim", ".venv", "Scripts", "python.exe")
        : "python";
      const pyCheck = spawnSync(
        pyBin,
        [
          "-c",
          `import sys; from pow_verifier import verify_pow; r = verify_pow(sys.argv[1], int(sys.argv[2]), 8, int(sys.argv[3])); assert r['valid'] is True, r`,
          challenge.challenge,
          String(sol.nonce),
          String(challenge.issuedAt),
        ],
        { cwd: ROOT_DIR, env: { ...process.env, ATTESTATION_POW_DOMAIN: longDomain64 }, encoding: "utf8" }
      );
      assert.equal(pyCheck.status, 0, pyCheck.stderr || pyCheck.stdout);
    } finally {
      if (prevDiff === undefined) delete process.env.POW_DIFFICULTY;
      else process.env.POW_DIFFICULTY = prevDiff;
      if (prevDom === undefined) delete process.env.ATTESTATION_POW_DOMAIN;
      else process.env.ATTESTATION_POW_DOMAIN = prevDom;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("Public-repo config externalization & hygiene hardening tests passed");
}

if (require.main === module) {
  testPublicConfigHardening().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}

module.exports = { testPublicConfigHardening };
