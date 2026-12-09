"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const { RedisState } = require("../attestation/redis_state");
const { RedisTelemetryMonitor } = require("../attestation/redis_adapters");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { createServer } = require("../attestation/server");
const { generateEphemeralKeyPair, deriveSessionKey } = require("../compiler/ecdh_session");
const { SessionStore } = require("../compiler/middleware");
const { generateChallenge, hashPoW, createScratchpad, countLeadingZeroBits } = require("../pow_verifier");
const { RateLimiter } = require("../attestation/rate_limiter");

function solvePoW(challenge, difficulty) {
  const pad = createScratchpad(challenge);
  for (let nonce = 0; ; nonce++) {
    if (countLeadingZeroBits(hashPoW(challenge, nonce, pad)) >= difficulty) return { nonce };
  }
}

function crc16(buf) {
  let crc = 0;
  for (const byte of buf) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
      crc &= 0xffff;
    }
  }
  return crc;
}

function redisClusterSlot(key) {
  const s = key.indexOf("{");
  if (s !== -1) {
    const e = key.indexOf("}", s + 1);
    if (e > s + 1) return crc16(Buffer.from(key.slice(s + 1, e), "utf8")) % 16384;
  }
  return crc16(Buffer.from(key, "utf8")) % 16384;
}

function createMonitorClusterDouble() {
  let now = 500_000;
  const kv = new Map();
  const sets = new Map();
  const zsets = new Map();

  const getKV = (k) => {
    const e = kv.get(k);
    if (!e) return null;
    if (e.expiresAt !== null && e.expiresAt <= now) {
      kv.delete(k);
      return null;
    }
    return e;
  };
  const getSet = (k) => {
    const s = sets.get(k);
    if (!s) return null;
    if (s.expiresAt !== null && s.expiresAt <= now) {
      sets.delete(k);
      return null;
    }
    return s;
  };
  const getZ = (k) => {
    const z = zsets.get(k);
    if (!z) return null;
    if (z.expiresAt !== null && z.expiresAt <= now) {
      zsets.delete(k);
      return null;
    }
    return z;
  };

  return {
    advance(ms) {
      now += ms;
    },
    async eval(script, { keys, arguments: args }) {
      const slots = new Set(keys.map(redisClusterSlot));
      if (slots.size > 1) {
        throw new Error(`CROSSSLOT Keys in request must map to the same slot: ${keys.join(", ")}`);
      }
      if (script.includes("SCARD") && script.includes("SADD")) {
        const [countKey, subnetsKey] = keys;
        const winMs = Number(args[0]);
        const subnet = args[1];
        const maxSubnets = Number(args[2]);

        const prev = getKV(countKey);
        const count = (prev ? Number(prev.value) : 0) + 1;
        let expiresAt = prev ? prev.expiresAt : now + winMs;
        if (count === 1 || expiresAt === null || expiresAt <= now) {
          expiresAt = now + winMs;
        }
        kv.set(countKey, { value: String(count), expiresAt });

        let s = getSet(subnetsKey);
        if (!s) {
          s = { values: new Set(), expiresAt };
          sets.set(subnetsKey, s);
        }
        if (subnet && s.values.size < maxSubnets) {
          s.values.add(subnet);
        }
        if (s.expiresAt === null || s.expiresAt > expiresAt) {
          s.expiresAt = expiresAt;
        }
        return [count, s.values.size];
      }
      if (script.includes("ZREMRANGEBYSCORE") && script.includes("ZCARD")) {
        const [winKey, seqKey] = keys;
        const winMs = Number(args[0]);
        let z = getZ(winKey);
        if (!z) {
          z = { entries: new Map(), expiresAt: null };
          zsets.set(winKey, z);
        }
        for (const [m, score] of z.entries) {
          if (score <= now - winMs) z.entries.delete(m);
        }
        const seq = Number(getKV(seqKey)?.value || 0) + 1;
        kv.set(seqKey, { value: String(seq), expiresAt: now + winMs });
        z.entries.set(`${now}:${seq}`, now);
        z.expiresAt = now + winMs;
        return z.entries.size;
      }
      throw new Error(`Unsupported Lua script in RedisTelemetryMonitor double: ${script}`);
    },
  };
}

function makeRichPayload(entropy = 0.87) {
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
        userAgent: "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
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
      mouse: { pointCount: 12, entropyRatio: entropy, zeroJerkRatio: 0.03, nearConstantJerkRatio: 0.10 },
      typing: {
        dwell: { milliseconds: { count: 8, mean: 40 }, coefficientOfVariation: 0.21 },
        interval: { milliseconds: { count: 8, mean: 35 }, coefficientOfVariation: 0.35 },
      },
      totalTypingMs: 320,
    },
  };
}

async function testSecHardening() {
  const redisClient = createMonitorClusterDouble();
  const state = new RedisState(redisClient, { prefix: "sec-test:", encryptionKey: crypto.randomBytes(32) });
  const monitorA = new RedisTelemetryMonitor(state, {
    repeatThreshold: 3,
    minSubnets: 2,
    maxTrackedSubnets: 3,
    issuanceLimitPerMinute: 2,
  });
  const monitorB = new RedisTelemetryMonitor(state, {
    repeatThreshold: 3,
    minSubnets: 2,
    maxTrackedSubnets: 3,
    issuanceLimitPerMinute: 2,
  });

  // 1. Cluster slot parity & cross-process fingerprint repetition + fixed-window 5m TTL
  const payload = makeRichPayload(0.88);
  const f1 = await monitorA.recordFingerprint(payload, "198.51.100.0/24");
  const f2 = await monitorB.recordFingerprint(payload, "203.0.113.0/24");
  assert.equal(f1.repeated, false);
  assert.equal(f2.repeated, false);
  assert.equal(f2.count, 2);
  assert.equal(f2.uniqueSubnets, 2);

  // Verify Cluster slot hash tags match for fingerprint count & subnets keys
  assert.equal(redisClusterSlot(monitorA.fpCountKey(f1.digest)), redisClusterSlot(monitorA.fpSubnetsKey(f1.digest)));

  const f3 = await monitorA.recordFingerprint(payload, "192.0.2.0/24");
  assert.equal(f3.repeated, true);
  assert.equal(f3.count, 3);
  assert.equal(f3.uniqueSubnets, 3);

  // Bounded SCARD < maxTrackedSubnets prevents 4th subnet growth
  const f4 = await monitorB.recordFingerprint(payload, "198.18.0.0/24");
  assert.equal(f4.uniqueSubnets, 3);

  // Fixed window resets after 300,000 ms
  redisClient.advance(300_000);
  const fAfterTtl = await monitorA.recordFingerprint(payload, "198.51.100.0/24");
  assert.equal(fAfterTtl.count, 1);
  assert.equal(fAfterTtl.uniqueSubnets, 1);
  assert.equal(fAfterTtl.repeated, false);

  // 2. Issuance burst sliding window & Cluster slot parity
  assert.equal(redisClusterSlot(monitorA.issuanceKey("win")), redisClusterSlot(monitorA.issuanceKey("seq")));
  const b1 = await monitorA.recordIssuance();
  const b2 = await monitorB.recordIssuance();
  const b3 = await monitorA.recordIssuance();
  assert.equal(b1.burst, false);
  assert.equal(b2.burst, false);
  assert.equal(b3.burst, true);
  assert.equal(b3.count, 3);

  redisClient.advance(60_001);
  const bAfter = await monitorB.recordIssuance();
  assert.equal(bAfter.burst, false);
  assert.equal(bAfter.count, 1);

  // 3. End-to-end AdaptiveChallenge + createServer with async RedisTelemetryMonitor
  const logs = [];
  const asyncMonitor = new RedisTelemetryMonitor(state, {
    namespace: "srv",
    repeatThreshold: 2,
    minSubnets: 2,
    issuanceLimitPerMinute: 1,
  });
  const sessionStore = new SessionStore(50, 60_000, 50);
  const challengeStore = new SessionStore(50, 60_000, 50);
  const adaptive = new AdaptiveChallenge(challengeStore, {
    secret: crypto.randomBytes(32),
    authorize: () => true,
    logger: (e) => logs.push(e),
    monitor: asyncMonitor,
  });
  const server = createServer({
    sessionStore,
    adaptive,
    monitor: asyncMonitor,
    logger: (e) => logs.push(e),
    rateLimiter: new RateLimiter({ maxRequests: 100, failureLimit: 50 }),
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const oldTrust = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = "1";
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const submitOnce = async (ip, entropy) => {
      const kp = generateEphemeralKeyPair();
      const client = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const vmState = 123456;
      const pow = { ...generateChallenge(), difficulty: 8 };
      const hdrs = {
        origin: base,
        host: new URL(base).host,
        "user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
        "accept-language": "en-US",
        "sec-ch-ua": '"Chromium";v="131"',
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-mobile": "?0",
        "x-forwarded-for": ip,
      };
      const profile = require("../attestation/header_check").extractHeaderProfile({
        headers: hdrs,
        socket: { remoteAddress: "127.0.0.1" },
      });
      sessionStore.set(kp.id, { keyPair: kp, expectedVmState: vmState, headerProfile: profile, pow });
      sessionStore._map.get(kp.id).createdAt -= 2500;
      const aesKey = deriveSessionKey(crypto.diffieHellman({ privateKey: client.privateKey, publicKey: kp.publicKey }), vmState);
      const bodyPayload = makeRichPayload(entropy);
      bodyPayload.pow = { challenge: pow.challenge, ...solvePoW(pow.challenge, pow.difficulty), durationMs: 120 };
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
      const ct = Buffer.concat([cipher.update(JSON.stringify(bodyPayload)), cipher.final(), cipher.getAuthTag()]);
      const res = await fetch(`${base}/attest`, {
        method: "POST",
        headers: { ...hdrs, "content-type": "application/json" },
        body: JSON.stringify({
          sid: kp.id,
          cpk: client.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
          iv: iv.toString("base64"),
          ct: ct.toString("base64"),
        }),
      });
      return res.json();
    };

    const r1 = await submitOnce("198.51.100.10", 0.91);
    assert.equal(r1.status, "passed");
    const r2 = await submitOnce("203.0.113.10", 0.91);
    assert.equal(r2.status, "step_up_pow");
    assert(r2.score <= 0.65);
    assert(logs.some((e) => e.event === "repeated_telemetry_fingerprint"));

    const r3 = await submitOnce("192.0.2.10", 0.94);
    assert.equal(r3.status, "passed");
    assert(logs.some((e) => e.event === "token_issuance_burst"));
  } finally {
    if (oldTrust === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = oldTrust;
    if (typeof server.closeAllConnections === "function") server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }

  console.log("SEC-3 Cluster-safe RedisTelemetryMonitor hardening tests passed");
}

if (require.main === module) {
  testSecHardening().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}

module.exports = { testSecHardening };
