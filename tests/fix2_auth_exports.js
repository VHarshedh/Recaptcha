"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Module = require("node:module");
const { spawn, spawnSync } = require("node:child_process");

const { ROOT_DIR, solve } = require("./helpers");
const { generateEphemeralKeyPair, deriveSessionKey } = require("../compiler/ecdh_session");
const { SessionStore } = require("../compiler/middleware");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { renderAnswer, answerHash } = require("../attestation/visual_captcha");
const { attestationMiddleware } = require("../attestation/verifier");
const { generateChallenge } = require("../pow_verifier");
const attestation = require("../attestation");

async function testFix2AuthorizeDeploymentCliAndExports() {
  const headers = {
    "user-agent": "Mozilla/5.0 Chrome/130.0",
    "accept-language": "en-US",
    "sec-ch-ua": '"Chromium";v="130"',
    "sec-ch-ua-platform": '"Windows"',
    "sec-ch-ua-mobile": "?0",
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
  };
  const req = { headers: { ...headers, host: "app.example", origin: "https://app.example" }, socket: { encrypted: true, remoteAddress: "192.0.2.10" } };
  const bypassReq = { headers: { ...req.headers, "x-passkey-verified": "1" }, socket: req.socket };
  const store = new SessionStore(100, 60_000);
  const secret = crypto.randomBytes(32);

  const adaptive = new AdaptiveChallenge(store, {
    secret,
    authorize: (r) => r.headers["x-allow"] !== "0",
    authBypass: (r) => r.headers["x-passkey-verified"] === "1",
    powFactory: () => ({ ...generateChallenge(), difficulty: 8 }),
    visualFactory: (k, id) => ({ answerHash: answerHash(k, "ABC234", id), instructions: renderAnswer("ABC234") }),
  });

  // Independent authBypass issues 0.70 token without telemetry
  const bypassed = await adaptive.assess({ action: "login" }, bypassReq, { penalty: 0, anomalies: [] }, { sessionId: "s0" });
  assert.equal(bypassed.status, "passed");
  assert.equal(bypassed.score, 0.70);

  // authorize denying fails closed
  const denied = await adaptive.assess({ action: "login" }, { ...req, headers: { ...req.headers, "x-allow": "0" } }, { penalty: 0, anomalies: [] }, { sessionId: "s1" });
  assert.equal(denied.status, "failed");

  // authorize permitting runs real computeScore()
  const humanTelemetry = {
    action: "login",
    runtime: { confidence_penalty: 0, receiverErrorText: "TypeError: Illegal invocation" },
    hardware: { profile: { userAgent: headers["user-agent"], hardwareConcurrency: 8 } },
    kinematics: { eventCounts: { mousemove: 80 }, mouse: { pointCount: 45, entropyRatio: 0.92 } },
    pow: { serverVerified: true },
  };
  const scoredPass = await adaptive.assess(humanTelemetry, req, { penalty: 0, anomalies: [] }, { sessionId: "s2" });
  assert.equal(scoredPass.status, "passed");
  assert(scoredPass.score > 0.70, `expected real computeScore > 0.70, got ${scoredPass.score}`);

  // authorize permitting with low kinematics enters step_up_visual and verify() works
  const kp = generateEphemeralKeyPair();
  const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const vmState = 42;
  const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const aesKey = deriveSessionKey(crypto.diffieHellman({ privateKey: client.privateKey, publicKey: kp.publicKey }), vmState);
  const lowTelemetry = { ...humanTelemetry, kinematics: { eventCounts: {} } };
  const stepUp = await adaptive.assess(lowTelemetry, req, { penalty: 0, anomalies: [] }, {
    sessionId: kp.id, keyPair: kp, expectedVmState: vmState, clientPublicKey: cpk,
  });
  assert.equal(stepUp.status, "step_up_visual");
  const sol = solve(stepUp.pow.challenge, stepUp.pow.difficulty);
  const stepPayload = {
    sessionId: stepUp.sessionId,
    challengeId: stepUp.challengeId,
    challengeToken: stepUp.challengeToken,
    answer: "ABC234",
    powSolution: sol,
    modalKinematics: {
      trustedPointerdowns: 1, trustedFocusChanges: 0, pointerBeforeTyping: true, focusBeforeTyping: false,
      screenSamples: 0, displacementSamples: 0, zeroScreenDeltaRatio: 0, zeroMovementRatio: 0,
      untrustedCount: 0, trustedKeydowns: 6, dwellCount: 6, ttfkMs: 300, totalTypingMs: 600,
      dwellVariance: 10, intervalVariance: 20,
    },
  };
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(stepPayload)), cipher.final(), cipher.getAuthTag()]);
  const verified = await adaptive.verify({ sid: kp.id, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }, req);
  assert.equal(verified.status, "passed");

  // 2b. deployment.js accepts authorize, authBypass, allowedOrigins and forwards allowedOrigins
  const origLoad = Module._load;
  let capturedServerOpts = null;
  let capturedAdaptive = null;
  Module._load = function (request, parent) {
    if (request === "redis") {
      return {
        createClient: () => ({
          isOpen: false,
          on() {},
          async connect() { this.isOpen = true; },
          async configGet() { return { "maxmemory-policy": "noeviction" }; },
          async quit() { this.isOpen = false; },
          destroy() { this.isOpen = false; },
        }),
      };
    }
    if (request === "./server" && parent?.filename?.endsWith("deployment.js")) {
      return {
        createServer(opts) {
          capturedServerOpts = opts;
          capturedAdaptive = opts.adaptive;
          return { close(cb) { cb(); } };
        },
      };
    }
    return origLoad.apply(this, arguments);
  };
  try {
    delete require.cache[require.resolve("../attestation/deployment")];
    const { createRedisDeployment } = require("../attestation/deployment");
    const customAuth = () => true;
    const dep1 = await createRedisDeployment({
      url: "redis://localhost:6379",
      encryptionKey: crypto.randomBytes(32),
      challengeSecret: crypto.randomBytes(32),
      rpID: "app.example",
      origin: "https://app.example",
      allowedOrigins: ["https://other.example"],
      authorize: customAuth,
    });
    assert.deepEqual(capturedServerOpts.allowedOrigins, ["https://other.example"]);
    assert.equal(capturedAdaptive.authorize, customAuth);
    await dep1.close();

    const dep2 = await createRedisDeployment({
      url: "redis://localhost:6379",
      encryptionKey: crypto.randomBytes(32),
      challengeSecret: crypto.randomBytes(32),
      rpID: "app.example",
      origin: "https://app.example",
    });
    assert.equal(await capturedAdaptive.authorize(req, "login"), false);
    await dep2.close();
  } finally {
    Module._load = origLoad;
    delete require.cache[require.resolve("../attestation/deployment")];
  }

  // 2c. server.js and middleware.js CLI exit cleanly without ALLOW_INSECURE_DEMO=1, and run with it
  for (const script of ["attestation/server.js", "compiler/middleware.js"]) {
    const cleanEnv = { ...process.env };
    delete cleanEnv.ALLOW_INSECURE_DEMO;
    const noDemo = spawnSync(process.execPath, [script], { cwd: ROOT_DIR, env: cleanEnv, encoding: "utf8" });
    assert.equal(noDemo.status, 1, `${script} should exit 1 without ALLOW_INSECURE_DEMO`);
    assert(noDemo.stderr.includes("ALLOW_INSECURE_DEMO=1"), `${script} should print clear config message`);
    assert(!noDemo.stderr.includes("at new AdaptiveChallenge"), `${script} should not dump uncaught stack trace`);

    const prodDemo = spawnSync(process.execPath, [script], {
      cwd: ROOT_DIR,
      env: { ...cleanEnv, ALLOW_INSECURE_DEMO: "1", NODE_ENV: "production" },
      encoding: "utf8",
    });
    assert.equal(prodDemo.status, 1);
  }
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["attestation/server.js", "0"], {
      cwd: ROOT_DIR,
      env: { ...process.env, ALLOW_INSECURE_DEMO: "1", NODE_ENV: "development" },
    });
    let out = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error("server demo startup timed out: " + out)); }, 5000);
    child.stdout.on("data", chunk => {
      out += chunk.toString();
      if (out.includes("listening on")) {
        clearTimeout(timer);
        child.kill();
        resolve();
      }
    });
    child.on("exit", (code) => {
      if (!out.includes("listening on") && code !== null && code !== 0) {
        clearTimeout(timer);
        reject(new Error("server demo exited early with " + code));
      }
    });
  });

  // 2d. attestationMiddleware validates opts.action
  const baseMw = { origin: "https://app.example", host: "https://app.example" };
  assert.throws(() => attestationMiddleware({ ...baseMw }), /action required/);
  assert.throws(() => attestationMiddleware({ ...baseMw, action: "" }), /action required/);
  assert.throws(() => attestationMiddleware({ ...baseMw, action: "a".repeat(129) }), /action required/);
  assert.throws(() => attestationMiddleware({ ...baseMw, action: 123 }), /action required/);

  // 2e. attestation/index.js & index.js lazy-load Passkeys/createRedisDeployment and do not expose privateKey
  assert.equal(attestation.keys.privateKey, undefined);
  assert(attestation.keys.publicKey);
  assert(attestation.keys.publicKeyPem);
  assert(attestation.keys.publicKeyDer);

  const lazyCheck = spawnSync(process.execPath, ["-e", `
    const Module = require("node:module");
    const orig = Module._load;
    Module._load = function(req) {
      if (req === "@simplewebauthn/server" || req === "redis") {
        throw new Error("Optional dependency " + req + " missing");
      }
      return orig.apply(this, arguments);
    };
    const root = require("./index.js");
    const att = require("./attestation");
    if (att.keys.privateKey !== undefined) throw new Error("privateKey exposed");
    if (typeof root.computeScore !== "function") throw new Error("root missing computeScore");
  `], { cwd: ROOT_DIR, encoding: "utf8" });
  assert.equal(lazyCheck.status, 0, lazyCheck.stderr);
}

module.exports = { testFix2AuthorizeDeploymentCliAndExports };
