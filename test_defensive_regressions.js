/**
 * test_defensive_regressions.js — Defensive Regression Suite
 *
 * Drop into the repository root and run:
 *   node test_defensive_regressions.js
 *
 * Verifies defensive boundaries across exports, scoring, headers,
 * visual CAPTCHA structure, modal kinematics, rate limiting, subnet
 * session quotas, and compiler concurrency.
 */

"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const REPO_ROOT = process.env.RECAPTCHA_REPO_ROOT
  ? path.resolve(process.env.RECAPTCHA_REPO_ROOT)
  : __dirname;

const fromRepo = (rel) => require(path.join(REPO_ROOT, rel));

const results = [];

async function check(name, fn) {
  const start = Date.now();
  try {
    await fn();
    results.push({ name, passed: true, ms: Date.now() - start });
    console.log(`  [PASS] ${name} (${Date.now() - start} ms)`);
  } catch (err) {
    results.push({ name, passed: false, ms: Date.now() - start, error: err.message });
    console.log(`  [FAIL] ${name} (${Date.now() - start} ms)\n         -> ${err.message}`);
  }
}

async function main() {
  console.log("Running Defensive Regression Suite against:", REPO_ROOT);
  console.log("");

  // 1. Modular exports & private key hygiene
  await check("Exports: root index loads without optional npm deps", () => {
    const pkg = fromRepo("index.js");
    assert.equal(typeof pkg.computeScore, "function");
    assert.equal(typeof pkg.verifyToken, "function");
    assert.equal(typeof pkg.compile, "function");
  });

  await check("Exports: attestation/index.js does not expose privateKey", () => {
    const att = fromRepo("attestation/index.js");
    assert.equal(att.keys.privateKey, undefined, "keys.privateKey should not be publicly exported");
    assert.ok(att.keys.publicKey, "keys.publicKey must remain exported");
  });

  // 2. Verifier & token policy boundaries
  await check("Verifier: rejects replay, wrong action, wrong origin, wrong subnet, tampered sig", () => {
    const { issueToken } = fromRepo("attestation/token.js");
    const { verifyToken, attestationMiddleware } = fromRepo("attestation/verifier.js");

    const { token } = issueToken({
      score: 0.85,
      action: "login",
      ipSubnet: "203.0.113.0/24",
      origin: "https://app.example",
      host: "https://app.example",
    });

    const baseOpts = {
      action: "login",
      clientIP: "203.0.113.42",
      origin: "https://app.example",
      host: "https://app.example",
    };

    assert.equal(verifyToken(token, { ...baseOpts, action: "checkout" }).valid, false);
    assert.equal(verifyToken(token, { ...baseOpts, origin: "https://evil.example" }).valid, false);
    assert.equal(verifyToken(token, { ...baseOpts, clientIP: "198.51.100.9" }).valid, false);
    assert.equal(verifyToken(token.slice(0, -4) + "AAAA", baseOpts).valid, false);

    // First valid redemption succeeds; immediate replay must fail.
    assert.equal(verifyToken(token, baseOpts).valid, true);
    assert.equal(verifyToken(token, baseOpts).valid, false);

    // Middleware must validate `action` at creation time.
    assert.throws(
      () => attestationMiddleware({ origin: "https://app.example", host: "https://app.example" }),
      /action/i,
      "attestationMiddleware should fail fast when action is omitted"
    );
  });

  // 3. Scorer defensive invariants
  await check("Scorer: clamps zero-interaction, failed PoW, and pointer coordinate anomalies", () => {
    const { computeScore } = fromRepo("attestation/scorer.js");

    const cleanBase = {
      runtime: { confidence_penalty: 0, anomalies: [] },
      hardware: { profile: { hardwareConcurrency: 8 }, anomalies: [] },
      kinematics: {
        eventCounts: { mousemove: 40, keydown: 12, rejectedUntrusted: 0 },
        mouse: { pointCount: 40, entropyRatio: 0.85, zeroJerkRatio: 0.05 },
      },
      pow: { serverVerified: true, difficulty: 16 },
    };

    // Fewer than 5 trusted interactions -> clamped <= 0.30 (forces visual step-up).
    const zeroInt = computeScore({
      ...cleanBase,
      kinematics: { eventCounts: { mousemove: 0, keydown: 0 } },
    });
    assert.ok(zeroInt.score <= 0.30, `expected <= 0.30 for zero interaction, got ${zeroInt.score}`);

    // Unverified PoW -> clamped <= 0.10.
    const badPow = computeScore({
      ...cleanBase,
      pow: { serverVerified: false, difficulty: 16 },
    });
    assert.ok(badPow.score <= 0.10, `expected <= 0.10 for unverified PoW, got ${badPow.score}`);

    // Pointer coordinate anomaly -> clamped <= 0.30.
    const badPointer = computeScore({
      ...cleanBase,
      kinematics: {
        ...cleanBase.kinematics,
        pointerArtifacts: { screenSamples: 12, zeroScreenDeltaRatio: 1.0, displacementSamples: 12, zeroMovementRatio: 0.0 },
      },
    });
    assert.ok(badPointer.score <= 0.30, `expected <= 0.30 for pointer anomalies, got ${badPointer.score}`);
  });

  await check("Scorer: rejects oversized/wide telemetry payloads (>2000 nodes)", () => {
    const { computeScore } = fromRepo("attestation/scorer.js");
    const wide = {};
    for (let i = 0; i < 2500; i++) wide["k" + i] = i;
    const res = computeScore({
      runtime: { confidence_penalty: 0, anomalies: [] },
      hardware: { profile: { hardwareConcurrency: 8 }, extra: wide },
      kinematics: { eventCounts: { mousemove: 20 } },
      pow: { serverVerified: true },
    });
    assert.equal(res.score, 0, "Oversized telemetry object (>2000 nodes) should be rejected with score 0");
  });

  await check("Scorer: does not blindly trust client confidence_penalty=0 when raw anomalies exist", () => {
    const { _scoreRuntime } = fromRepo("attestation/scorer.js");
    const s = _scoreRuntime({
      confidence_penalty: 0,
      anomalies: [
        "Navigator.languages: incompatible receiver did not throw TypeError",
        "Function.prototype.toString: failed source-text preservation canary",
        "Automation-associated global name: __playwright__binding__",
      ],
    });
    assert.ok(s < 0.5, `Expected server-side penalty for raw runtime anomalies even if confidence_penalty=0, got ${s}`);
  });

  // 4. Header consistency checks
  await check("Headers: flags mid-session drift, UA/JS mismatch, and Chrome/Firefox engine spoofing", () => {
    const { verifyHeaderConsistency } = fromRepo("attestation/header_check.js");
    const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
    const firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";

    const initial = {
      origin: "https://app.example",
      host: "https://app.example",
      ua: chromeUA,
      acceptLanguage: "en-US,en;q=0.9",
      secChUa: '"Chromium";v="126"',
      secChUaMobile: "?0",
      secChUaPlatform: '"Windows"',
      secFetchSite: "same-origin",
      secFetchMode: "cors",
      clientIP: "203.0.113.10",
    };

    // Mid-session IP change
    const drift = verifyHeaderConsistency(
      initial,
      { ...initial, clientIP: "203.0.113.99" },
      { hardware: { profile: { userAgent: chromeUA } }, runtime: { receiverErrorText: "TypeError: Illegal invocation" } }
    );
    assert.ok(drift.penalty >= 0.6);

    // Firefox UA sending Chrome Sec-CH-UA + V8 error
    const ffSpoof = verifyHeaderConsistency(
      { ...initial, ua: firefoxUA },
      { ...initial, ua: firefoxUA },
      { hardware: { profile: { userAgent: firefoxUA } }, runtime: { receiverErrorText: "TypeError: Illegal invocation" } }
    );
    assert.ok(ffSpoof.penalty >= 0.8);

    // Plain HTTP intranet Chrome without Sec-CH-UA should not get penalized for client hints
    const httpChrome = {
      ...initial,
      origin: "http://intranet.corp",
      host: "http://intranet.corp",
      secChUa: "",
      secChUaMobile: "",
      secChUaPlatform: "",
    };
    const httpRes = verifyHeaderConsistency(
      httpChrome,
      httpChrome,
      { hardware: { profile: { userAgent: chromeUA } }, runtime: { receiverErrorText: "TypeError: Illegal invocation" } }
    );
    assert.equal(
      httpRes.anomalies.includes("chrome_ua_missing_client_hints"),
      false,
      "Plain HTTP intranet origin should not penalize missing Sec-CH-UA"
    );
  });

  // 5. Visual CAPTCHA & modal UX invariants
  await check("Visual CAPTCHA: rasterizer emits 3 separate temporal frames (not 1 static PNG)", () => {
    const { generateVisual } = fromRepo("attestation/visual_captcha.js");
    const { rasterize } = fromRepo("attestation/raster.js");
    const { instructions } = generateVisual(Buffer.alloc(32, 7), "test-challenge-1");
    const out = rasterize(instructions);
    assert.ok(
      Array.isArray(out.frames) && out.frames.length === 3,
      "rasterize() should return a 3-element frames array for temporal rendering"
    );
  });

  await check("Visual CAPTCHA: step_up.js does not programmatically auto-focus input on open", () => {
    const src = fs.readFileSync(path.join(REPO_ROOT, "compiler/step_up.js"), "utf8");
    assert.equal(
      /input\s*\[\s*["']focus["']\s*\]\s*\(\s*\)|input\.focus\(\)/.test(src),
      false,
      "Programmatic input.focus() on open traps legitimate humans who type before clicking"
    );
  });

  await check("Visual CAPTCHA: decoy clusters overlap the middle vertical band", () => {
    const src = fs.readFileSync(path.join(REPO_ROOT, "attestation/visual_captcha.js"), "utf8");
    assert.equal(
      /i\s*%\s*2\s*\?\s*85\s*:\s*30/.test(src),
      false,
      "Decoy clusters should not be hardcoded to top/bottom margins (y=30 / y=85)"
    );
  });

  // 6. Adaptive challenge difficulty & modal kinematics
  await check("AdaptiveChallenge: difficultyForScore is monotonic & modalKinematics rejects synthetic typing", () => {
    const { difficultyForScore, validModalKinematics } = fromRepo("attestation/adaptive_challenge.js");
    assert.ok(
      difficultyForScore(0.20) >= difficultyForScore(0.40),
      `Expected difficulty(0.20)=${difficultyForScore(0.20)} >= difficulty(0.40)=${difficultyForScore(0.40)}`
    );

    const good = {
      untrustedCount: 0,
      trustedKeydowns: 6,
      dwellCount: 6,
      ttfkMs: 600,
      totalTypingMs: 1200,
      dwellVariance: 18,
      intervalVariance: 42,
      trustedPointerdowns: 1,
      pointerBeforeTyping: true,
      trustedFocusChanges: 1,
      focusBeforeTyping: true,
      screenSamples: 10,
      displacementSamples: 10,
      zeroScreenDeltaRatio: 0,
      zeroMovementRatio: 0,
    };
    assert.equal(validModalKinematics(good), true);
    assert.equal(validModalKinematics({ ...good, untrustedCount: 1 }), false);
    assert.equal(validModalKinematics({ ...good, dwellVariance: 1 }), false);
    assert.equal(validModalKinematics({ ...good, intervalVariance: 2 }), false);
    assert.equal(validModalKinematics({ ...good, pointerBeforeTyping: false, focusBeforeTyping: false }), false);
  });

  // 7. RateLimiter capacity resilience
  await check("RateLimiter: evicts oldest clean entry at capacity while preserving active bans", () => {
    const { RateLimiter } = fromRepo("attestation/rate_limiter.js");
    let now = 1000;
    const limiter = new RateLimiter({ maxEntries: 5, failureLimit: 2, now: () => now });

    // Ban one abusive IP
    limiter.failure("203.0.113.1");
    limiter.failure("203.0.113.1");
    assert.equal(limiter.check("203.0.113.1").allowed, false);

    // Fill remaining 4 slots with clean IPs
    for (let i = 2; i <= 5; i++) assert.equal(limiter.check(`203.0.113.${i}`).allowed, true);

    // A 6th legitimate IP should succeed by evicting an old clean IP, while the banned IP stays blocked.
    assert.equal(
      limiter.check("203.0.113.6").allowed,
      true,
      "New legitimate IP should not be locked out when clean entries can be evicted"
    );
    assert.equal(limiter.check("203.0.113.1").allowed, false, "Active ban must not be evicted");
  });

  // 8. SessionStore IPv6 /48 subnet isolation
  await check("SessionStore: enforces maxPerSubnet across distinct IPs in the same IPv6 /48", async () => {
    const { createMiddleware, SessionStore } = fromRepo("compiler/middleware.js");
    const store = new SessionStore(100, 60_000, 3);
    const mw = createMiddleware({ sessionStore: store });

    const statuses = [];
    for (let i = 1; i <= 5; i++) {
      const req = {
        headers: { host: "localhost:3100", "user-agent": "TestAgent/1.0" },
        socket: { remoteAddress: `2001:db8:abcd::${i}` },
      };
      const res = {
        status: 0,
        headers: {},
        writeHead(code, h = {}) { this.status = code; this.headers = h; },
        end() {},
      };
      await mw(req, res);
      statuses.push(res.status);
    }

    const allowed = statuses.filter((s) => s === 200).length;
    const throttled = statuses.filter((s) => s === 429).length;
    assert.equal(allowed, 3, `Expected 3 allowed in /48 subnet, got ${allowed} (statuses=${statuses})`);
    assert.equal(throttled, 2, `Expected 2 throttled in /48 subnet, got ${throttled}`);
  });

  // 9. Compiler concurrency resilience
  await check("Compiler: 4 concurrent compileAsync() calls succeed via worker pooling/queue", async () => {
    const { compileAsync } = fromRepo("compiler/compile_async.js");
    const builds = await Promise.all([
      compileAsync({ powDifficulty: 1 }),
      compileAsync({ powDifficulty: 1 }),
      compileAsync({ powDifficulty: 1 }),
      compileAsync({ powDifficulty: 1 }),
    ]);
    assert.equal(builds.length, 4);
    for (const b of builds) assert.ok(typeof b.bundle === "string" && b.bundle.length > 0);
  });

  console.log("");
  const passed = results.filter((r) => r.passed).length;
  const failed = results.length - passed;
  console.log(`Summary: ${passed}/${results.length} passed, ${failed} failed`);
  if (failed > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});