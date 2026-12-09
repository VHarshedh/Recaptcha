"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { ROOT_DIR, solve } = require("./helpers");
const { createServer } = require("../attestation/server");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { SessionStore } = require("../compiler/middleware");
const { deriveSessionKey } = require("../compiler/ecdh_session");

function makeValidTelemetry(ua) {
  return {
    action: "login",
    runtime: {
      confidence_penalty: 0,
      receiverErrorText: "TypeError: Illegal invocation",
      probeGroups: {
        native: [],
        receiver: [],
        collections: [],
        network: [],
        "automation-stack": [],
        "automation-globals": [],
        stack: [],
        format: [],
        coverage: [],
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
        sumFloat64Hex: "3ff0000000000000",
      },
      fonts: {
        status: "ok",
        measurements: [
          {
            family: '"Segoe UI"',
            distinguishableFromFallback: true,
            samples: [
              { fallback: "monospace", baseline: { width: 320, inkWidth: 320 }, target: { width: 318, inkWidth: 318 } },
              { fallback: "serif", baseline: { width: 310, inkWidth: 310 }, target: { width: 314, inkWidth: 314 } },
              { fallback: "monospace", baseline: { width: 290, inkWidth: 290 }, target: { width: 295, inkWidth: 295 } },
              { fallback: "serif", baseline: { width: 282, inkWidth: 282 }, target: { width: 288, inkWidth: 288 } },
            ],
          },
        ],
      },
      geometry: { status: "ok", checks: { outerAtLeastInner: true, availableWithinScreen: true, requestedColorDepth: true } },
      anomalies: [],
      timing: { elapsedMs: 42, withinTarget: true },
      consistency: "inconclusive",
    },
    kinematics: {
      version: 1,
      running: true,
      eventCounts: { mousemove: 12, keydown: 10, keyup: 10, rejectedUntrusted: 0 },
      mouse: { pointCount: 12, entropyRatio: 0.91, zeroJerkRatio: 0.03, nearConstantJerkRatio: 0.10 },
      typing: {
        dwell: { milliseconds: { count: 8, mean: 40 }, coefficientOfVariation: 0.21 },
        interval: { milliseconds: { count: 8, mean: 35 }, coefficientOfVariation: 0.35 },
      },
      totalTypingMs: 320,
    },
  };
}

async function testDepHardening() {
  // 1. DEP-2: Env-tunable NAT quotas (SESSION_MAX_PER_SUBNET, RATE_LIMIT_MAX_REQ, RATE_LIMIT_WINDOW_MS)
  const prevMaxSub = process.env.SESSION_MAX_PER_SUBNET;
  const prevRateMax = process.env.RATE_LIMIT_MAX_REQ;
  const prevRateWin = process.env.RATE_LIMIT_WINDOW_MS;
  const prevEndpoint = process.env.ATTEST_ENDPOINT;
  const prevTrust = process.env.TRUST_PROXY;

  try {
    process.env.SESSION_MAX_PER_SUBNET = "20";
    process.env.RATE_LIMIT_MAX_REQ = "40";
    process.env.RATE_LIMIT_WINDOW_MS = "120000";
    process.env.ATTEST_ENDPOINT = "/api/captcha/attest/";
    process.env.TRUST_PROXY = "1";

    assert.throws(() => createServer({ allowInsecureDemo: true, attestEndpoint: "http://insecure.example/attest" }), /Invalid attestEndpoint/);
    assert.throws(() => createServer({ allowInsecureDemo: true, attestEndpoint: "/" }), /Invalid attestEndpoint/);

    const logs = [];
    const customSessionStore = new SessionStore(100, 300_000, 20);
    let capturedSid = null;
    const origSet = customSessionStore.set.bind(customSessionStore);
    customSessionStore.set = (sid, data, resId) => {
      capturedSid = sid;
      return origSet(sid, data, resId);
    };

    // Default SessionStore + RateLimiter read env vars cleanly when omitted
    const envDefaultSrv = createServer({ allowInsecureDemo: true });
    envDefaultSrv.close();

    // Test NAT concurrency (18 > old default 15) + sub-path attestEndpoint trailing-slash stripping
    const server = createServer({
      allowInsecureDemo: true,
      sessionStore: customSessionStore,
      logger: (e) => logs.push(e),
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const base = `http://127.0.0.1:${server.address().port}`;
      const natHeaders = {
        "user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
        "accept-language": "en-US",
        "sec-ch-ua": '"Chromium";v="131"',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-mobile": "?0",
        "x-forwarded-for": "10.20.30.40",
      };

      // 18 concurrent requests in the same /24 succeed because SESSION_MAX_PER_SUBNET=20
      const batch = await Promise.all(
        Array.from({ length: 18 }, (_, idx) =>
          fetch(`${base}/collector.js`, { headers: { ...natHeaders, "x-forwarded-for": `10.20.30.${10 + idx}` } })
        )
      );
      assert.equal(batch.filter((r) => r.status === 200).length, 18);

      // Verify trailing slash was stripped before compilation & test sub-path POST /api/captcha/attest
      const lastBundle = await batch[17].text();
      assert(lastBundle.length > 50_000, "expected full compiled polymorphic bundle");
      const notFoundDoubleSlash = await fetch(`${base}/api/captcha/attest//verify-challenge`, {
        method: "POST",
        headers: { ...natHeaders, origin: base, "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(notFoundDoubleSlash.status, 404);
      const challengeRouteRes = await fetch(`${base}/api/captcha/attest/verify-challenge`, {
        method: "POST",
        headers: { ...natHeaders, origin: base, "content-type": "application/json" },
        body: "{}",
      });
      assert.equal(challengeRouteRes.status, 403); // Reached handleChallenge (not 404)

      // Submit real encrypted POST against sub-path /api/captcha/attest
      const sess = customSessionStore._map.get(capturedSid);
      sess.createdAt = Date.now() - 2500;
      const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
      const aesKey = deriveSessionKey(
        crypto.diffieHellman({ privateKey: client.privateKey, publicKey: sess.keyPair.publicKey }),
        sess.expectedVmState
      );
      const payload = makeValidTelemetry(natHeaders["user-agent"]);
      payload.pow = { challenge: sess.pow.challenge, ...solve(sess.pow.challenge, sess.pow.difficulty), durationMs: 120 };
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final(), cipher.getAuthTag()]);

      const subRes = await fetch(`${base}/api/captcha/attest`, {
        method: "POST",
        headers: {
          ...natHeaders,
          "x-forwarded-for": "10.20.30.27",
          origin: base,
          "sec-fetch-site": "same-origin",
          "sec-fetch-mode": "cors",
          "content-type": "application/json",
        },
        body: JSON.stringify({ sid: capturedSid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
      });
      assert.equal(subRes.status, 200);
      const subJson = await subRes.json();
      assert.equal(subJson.status, "passed");
    } finally {
      if (typeof server.closeAllConnections === "function") server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }

    // 2. DEP-8: Zero-downtime Ed25519 key rotation via ATTESTATION_PREVIOUS_PUBKEY_PATH
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "att-rot-"));
    try {
      const k1 = crypto.generateKeyPairSync("ed25519");
      const k2 = crypto.generateKeyPairSync("ed25519");
      const k3 = crypto.generateKeyPairSync("ed25519");

      const writeKeyJson = (name, pair) => {
        const p = path.join(tmpDir, name);
        fs.writeFileSync(
          p,
          JSON.stringify({
            privateKeyDer: pair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
          })
        );
        return p;
      };
      const k1Path = writeKeyJson("k1.json", k1);
      const k2Path = writeKeyJson("k2.json", k2);
      const k3Path = writeKeyJson("k3.json", k3);
      const k1PemPath = path.join(tmpDir, "k1.pub.pem");
      fs.writeFileSync(k1PemPath, k1.publicKey.export({ type: "spki", format: "pem" }));

      const mintScript = `
const { issueToken } = require("./attestation/token");
const tok = issueToken({ score: 0.9, action: "login", origin: "https://app.test", host: "https://app.test", ipSubnet: "198.51.100.0/24" });
console.log(tok.token);
`;
      const oldMint = spawnSync(process.execPath, ["-e", mintScript], {
        cwd: ROOT_DIR,
        env: { ...process.env, ATTESTATION_KEY_PATH: k1Path, ATTESTATION_PREVIOUS_PUBKEY_PATH: "" },
        encoding: "utf8",
      });
      assert.equal(oldMint.status, 0, oldMint.stderr);
      const oldToken = oldMint.stdout.trim();

      const badMint = spawnSync(process.execPath, ["-e", mintScript], {
        cwd: ROOT_DIR,
        env: { ...process.env, ATTESTATION_KEY_PATH: k3Path, ATTESTATION_PREVIOUS_PUBKEY_PATH: "" },
        encoding: "utf8",
      });
      assert.equal(badMint.status, 0, badMint.stderr);
      const thirdToken = badMint.stdout.trim();

      const verifyScript = `
const assert = require("node:assert/strict");
const { issueToken, verifyToken } = require("./attestation");
const opts = { action: "login", origin: "https://app.test", host: "https://app.test", clientIP: "198.51.100.42" };
assert.equal(verifyToken(process.argv[1], opts).valid, true);
const fresh = issueToken({ score: 0.9, action: "login", origin: "https://app.test", host: "https://app.test", ipSubnet: "198.51.100.0/24" }).token;
assert.equal(verifyToken(fresh, opts).valid, true);
assert.equal(verifyToken(process.argv[2], opts).reason, "invalid signature");
`;
      const rotVerify = spawnSync(process.execPath, ["-e", verifyScript, oldToken, thirdToken], {
        cwd: ROOT_DIR,
        env: { ...process.env, ATTESTATION_KEY_PATH: k2Path, ATTESTATION_PREVIOUS_PUBKEY_PATH: k1PemPath },
        encoding: "utf8",
      });
      assert.equal(rotVerify.status, 0, rotVerify.stderr);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    if (prevMaxSub === undefined) delete process.env.SESSION_MAX_PER_SUBNET; else process.env.SESSION_MAX_PER_SUBNET = prevMaxSub;
    if (prevRateMax === undefined) delete process.env.RATE_LIMIT_MAX_REQ; else process.env.RATE_LIMIT_MAX_REQ = prevRateMax;
    if (prevRateWin === undefined) delete process.env.RATE_LIMIT_WINDOW_MS; else process.env.RATE_LIMIT_WINDOW_MS = prevRateWin;
    if (prevEndpoint === undefined) delete process.env.ATTEST_ENDPOINT; else process.env.ATTEST_ENDPOINT = prevEndpoint;
    if (prevTrust === undefined) delete process.env.TRUST_PROXY; else process.env.TRUST_PROXY = prevTrust;
  }

  console.log("DEP-2, DEP-3, and DEP-8 deployment hardening tests passed");
}

if (require.main === module) {
  testDepHardening().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}

module.exports = { testDepHardening };
