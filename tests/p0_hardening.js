"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");

const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { issueToken } = require("../attestation/token");
const { verifyToken, verifyTokenAsync, _verifyDemoTokenForTest, attestationMiddleware } = require("../attestation/verifier");
const { createServer } = require("../attestation/server");
const { SessionStore } = require("../compiler/middleware");
const { RateLimiter } = require("../attestation/rate_limiter");
const { maskIP } = require("../attestation/ip_mask");
const { Passkeys } = require("../attestation/passkeys");
const { deriveSessionKey } = require("../compiler/ecdh_session");
const { generateChallenge, hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");

function solvePoW(challenge, difficulty) {
  const pad = createScratchpad(challenge);
  for (let nonce = 0; ; nonce++) {
    if (countLeadingZeroBits(hashPoW(challenge, nonce, pad)) >= difficulty) return { nonce };
  }
}

function sendRawJson(port, path, bodyString, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port,
      path,
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(bodyString),
        ...extraHeaders,
      },
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on("error", reject);
    req.end(bodyString);
  });
}

async function testDemoTokenBoundary() {
  const policy = { action: "login", origin: "https://app.test", host: "https://app.test", clientIP: "192.0.2.1" };
  const { token } = issueToken({ ...policy, score: 0.9, ipSubnet: "192.0.2.0/24", demo: true });
  const header = JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8"));
  assert.equal(header.typ, "ATT-DEMO+JWT");

  const prevEnv = process.env.NODE_ENV;
  const prevMode = process.env.ATTESTATION_STATE_MODE;
  try {
    for (const env of [undefined, "staging", "production"]) {
      if (env === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = env;
      if (env === "production") process.env.ATTESTATION_STATE_MODE = "single-process";
      assert.equal(verifyToken(token, { ...policy, allowInsecureDemo: true }).valid, false);
      assert.equal((await verifyTokenAsync(token, { ...policy, allowInsecureDemo: true })).valid, false);
      if (env === "staging" || env === "production") {
        assert.equal(_verifyDemoTokenForTest(token, policy).valid, false);
        assert.throws(() => new AdaptiveChallenge(new SessionStore(), { allowInsecureDemo: true }), /authorization policy/);
      }
    }

    process.env.NODE_ENV = "test";
    // Middleware never accepts demo tokens even when allowInsecureDemo is passed in test mode.
    const mw = attestationMiddleware({ action: "login", origin: policy.origin, host: policy.host, allowInsecureDemo: true });
    let mwStatus = null;
    mw({ headers: { "x-attestation-token": token }, socket: { remoteAddress: policy.clientIP } },
      { writeHead(code) { mwStatus = code; }, end() {} }, () => assert.fail("middleware must reject demo tokens"));
    assert.equal(mwStatus, 403);

    const first = verifyToken(token, { ...policy, allowInsecureDemo: true });
    assert.equal(first.valid, true);
    assert.equal(first.claims.demo, true);
    const replay = verifyToken(token, { ...policy, allowInsecureDemo: true });
    assert.equal(replay.valid, false);

    // Production token cannot spoof demo header or vice versa.
    const prod = issueToken({ ...policy, score: 0.9, ipSubnet: "192.0.2.0/24" });
    const [h, p, s] = prod.token.split(".");
    const spoofedHeader = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "ATT-DEMO+JWT" })).toString("base64url");
    assert.equal(verifyToken(`${spoofedHeader}.${p}.${s}`, { ...policy, allowInsecureDemo: true }).valid, false);
  } finally {
    if (prevEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevEnv;
    if (prevMode === undefined) delete process.env.ATTESTATION_STATE_MODE;
    else process.env.ATTESTATION_STATE_MODE = prevMode;
  }
}

async function testIPv6SubnetRateLimiting() {
  const prevProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = "1";
  const rateLimiter = new RateLimiter({ maxRequests: 3, windowMs: 60_000, failureLimit: 3 });
  const server = createServer({ allowInsecureDemo: true, rateLimiter, sessionStore: new SessionStore() });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    // Three different hosts within the same /48 share one rate-limit bucket.
    for (let i = 1; i <= 3; i++) {
      const res = await fetch(`${base}/collector.js`, { headers: { "x-forwarded-for": `2001:db8:abcd:${i}::1` } });
      assert.equal(res.status, 200);
    }
    const blocked = await fetch(`${base}/collector.js`, { headers: { "x-forwarded-for": "2001:db8:abcd:9999::42" } });
    assert.equal(blocked.status, 429);

    // Failure penalties accrue on the canonical /48 subnet.
    const cleanRl = new RateLimiter({ maxRequests: 100, failureLimit: 2 });
    const server2 = createServer({ allowInsecureDemo: true, rateLimiter: cleanRl, sessionStore: new SessionStore() });
    await new Promise((resolve) => server2.listen(0, "127.0.0.1", resolve));
    try {
      const base2 = `http://127.0.0.1:${server2.address().port}`;
      for (let i = 1; i <= 2; i++) {
        const res = await fetch(`${base2}/attest`, {
          method: "POST",
          headers: { origin: base2, "content-type": "application/json", "x-forwarded-for": `2001:db8:beef:${i}::7` },
          body: JSON.stringify({ sid: "x", cpk: "x", iv: "x", ct: "x" }),
        });
        assert.equal(res.status, 400);
      }
      const banned = await fetch(`${base2}/attest`, {
        method: "POST",
        headers: { origin: base2, "content-type": "application/json", "x-forwarded-for": "2001:db8:beef:cafe::9" },
        body: JSON.stringify({ sid: "x", cpk: "x", iv: "x", ct: "x" }),
      });
      assert.equal(banned.status, 429);
      assert(cleanRl.penalty(maskIP("2001:db8:beef:1::7")) < 1, "expected subnet penalty after repeated /48 failures");
    } finally {
      await new Promise((resolve) => server2.close(resolve));
    }
  } finally {
    if (prevProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = prevProxy;
    await new Promise((resolve) => server.close(resolve));
  }
}

async function testCrossOriginCollectorRefererFlow() {
  const sessionStore = new SessionStore();
  let lastSession = null;
  const origSet = sessionStore.set.bind(sessionStore);
  sessionStore.set = (sid, value) => {
    lastSession = { sid, value };
    return origSet(sid, value);
  };
  const challenges = new SessionStore(100, 60_000);
  const adaptive = new AdaptiveChallenge(challenges, {
    secret: crypto.randomBytes(32),
    allowInsecureDemo: true,
    powFactory: () => ({ ...generateChallenge(), difficulty: 8 }),
  });
  const server = createServer({
    allowInsecureDemo: true,
    sessionStore,
    adaptive,
    allowedOrigins: ["https://sub.app.test"],
    rateLimiter: new RateLimiter({ maxRequests: 100, failureLimit: 20 }),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const commonHeaders = {
      host: `127.0.0.1:${port}`,
      "user-agent": "Mozilla/5.0 Chrome/130.0",
      "accept-language": "en-US",
      "sec-ch-ua": '"Chromium";v="130"',
      "sec-ch-ua-platform": '"Windows"',
      "sec-ch-ua-mobile": "?0",
    };

    // Disallowed Referer on GET /collector.js is rejected.
    const badRef = await fetch(`${base}/collector.js`, { headers: { ...commonHeaders, referer: "https://evil.example/page" } });
    assert.equal(badRef.status, 403);

    // Cross-site without Origin or Referer gives an actionable crossorigin="anonymous" error.
    const noRef = await fetch(`${base}/collector.js`, { headers: { ...commonHeaders, "sec-fetch-site": "cross-site" } });
    assert.equal(noRef.status, 403);
    assert.match((await noRef.json()).error, /crossorigin="anonymous"/);

    // Allowed Referer with NO Origin succeeds without leaking Access-Control-Allow-Origin,
    // records embedding origin in session.headerProfile.origin, and allows subsequent POST /attest.
    const collectorRes = await fetch(`${base}/collector.js`, { headers: { ...commonHeaders, referer: "https://sub.app.test/login?next=1" } });
    assert.equal(collectorRes.status, 200);
    assert.equal(collectorRes.headers.get("access-control-allow-origin"), null);
    assert.ok(lastSession);
    assert.equal(lastSession.value.headerProfile.origin, "https://sub.app.test");
    sessionStore._map.get(lastSession.sid).createdAt -= 1500;

    const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const cpk = client.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const shared = crypto.diffieHellman({ privateKey: client.privateKey, publicKey: lastSession.value.keyPair.publicKey });
    const aesKey = deriveSessionKey(shared, lastSession.value.expectedVmState);
    const pow = lastSession.value.pow;
    const payload = {
      action: "login",
      runtime: { confidence_penalty: 0, receiverErrorText: "TypeError: Illegal invocation" },
      hardware: { profile: { userAgent: commonHeaders["user-agent"], hardwareConcurrency: 8 } },
      kinematics: { eventCounts: { mousemove: 80 }, mouse: { pointCount: 45, entropyRatio: 0.92 } },
      pow: { challenge: pow.challenge, ...solvePoW(pow.challenge, pow.difficulty), durationMs: 100 },
    };
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    const ct = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final(), cipher.getAuthTag()]);

    const attestRes = await fetch(`${base}/attest`, {
      method: "POST",
      headers: {
        ...commonHeaders,
        origin: "https://sub.app.test",
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "content-type": "application/json",
      },
      body: JSON.stringify({ sid: lastSession.sid, cpk, iv: iv.toString("base64"), ct: ct.toString("base64") }),
    });
    assert.equal(attestRes.status, 200);
    assert.equal(attestRes.headers.get("access-control-allow-origin"), "https://sub.app.test");
    const attestJson = await attestRes.json();
    assert.equal(attestJson.status, "passed");
    assert.equal(attestJson.demo, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function testHttpHardeningTimeouts413HeadersAndPasskeys() {
  const rl = new RateLimiter({ maxRequests: 100, failureLimit: 5 });
  const pkStoreEntries = new Map();
  const pkStore = {
    async put(k, v) { if (pkStoreEntries.has(k)) return false; pkStoreEntries.set(k, v); return true; },
    async get(k) { return pkStoreEntries.get(k); },
    async consume(k) { const v = pkStoreEntries.get(k); pkStoreEntries.delete(k); return v; },
    async update(k, p, n) { if (pkStoreEntries.get(k)?.revision !== p.revision) return false; pkStoreEntries.set(k, n); return true; },
  };
  const passkeys = new Passkeys({ store: pkStore, rpID: "localhost", origin: "http://localhost" });
  const server = createServer({
    allowInsecureDemo: true,
    rateLimiter: rl,
    sessionStore: new SessionStore(),
    passkeys,
  });
  assert.equal(server.headersTimeout, 10_000);
  assert.equal(server.requestTimeout, 15_000);
  assert.equal(server.keepAliveTimeout, 5_000);

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const subnet = maskIP("127.0.0.1");

    // Security headers present on 200, 403, and 404 responses.
    for (const [path, opts, expectedStatus] of [
      ["/health", {}, 200],
      ["/collector.js", { headers: { origin: "https://evil.example" } }, 403],
      ["/missing", {}, 404],
    ]) {
      const res = await fetch(base + path, opts);
      assert.equal(res.status, expectedStatus);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
      assert.equal(res.headers.get("x-frame-options"), "DENY");
      assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    }

    // Oversized (>64 KB) body on POST /attest and POST /attest/verify-challenge returns 413 cleanly
    // (never ECONNRESET) and increments failure penalties on the client subnet.
    const bigBody = JSON.stringify({ pad: "x".repeat(70_000) });
    const r413a = await sendRawJson(port, "/attest", bigBody, { origin: base });
    assert.equal(r413a.status, 413);
    assert.equal(r413a.headers["x-content-type-options"], "nosniff");
    const r413b = await sendRawJson(port, "/attest/verify-challenge", bigBody, { origin: base });
    assert.equal(r413b.status, 413);

    // Failing /passkeys/* call also invokes rateLimiter.failure(subnet).
    const pkRes = await sendRawJson(port, "/passkeys/register/options", JSON.stringify({ ticket: "invalid" }), {
      origin: "http://localhost",
      host: "localhost",
    });
    assert.equal(pkRes.status, 403);
    // 2 oversized failures + 1 passkeys failure => 3 failures total; verify a 3rd failure pushes strikes or consecutive count
    const r413c = await sendRawJson(port, "/attest", bigBody, { origin: base });
    assert.equal(r413c.status, 413);
    // failureLimit = 5 -> at 4 failures let's send 1 more /passkeys failure to verify cooldown/penalty kicks in.
    await sendRawJson(port, "/passkeys/register/options", JSON.stringify({ ticket: "invalid" }), {
      origin: "http://localhost",
      host: "localhost",
    });
    assert(rl.penalty(subnet) < 1, "expected penalty on subnet from 413 + /passkeys failures");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

module.exports = {
  testDemoTokenBoundary,
  testIPv6SubnetRateLimiting,
  testCrossOriginCollectorRefererFlow,
  testHttpHardeningTimeouts413HeadersAndPasskeys,
};
