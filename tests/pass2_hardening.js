"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");

const { ROOT_DIR } = require("./helpers");
const { compile } = require("../compiler/pipeline");
const { SessionStore, createMiddleware } = require("../compiler/middleware");
const { compileAsync, shutdown, POOL_SIZE, MAX_QUEUE } = require("../compiler/compile_async");
const { RateLimiter } = require("../attestation/rate_limiter");
const { maskIP } = require("../attestation/ip_mask");
const { RedisRateLimiter } = require("../attestation/redis_adapters");

async function testPass2WorkerPool() {
  const burst = await Promise.all(Array.from({ length: 8 }, () => compileAsync({ powDifficulty: 1 })));
  assert.equal(burst.length, 8);
  assert.equal(new Set(burst.map(b => b.buildId)).size, 8);

  const total = POOL_SIZE + MAX_QUEUE + 5;
  const settled = await Promise.allSettled(
    Array.from({ length: total }, () => compileAsync({ powDifficulty: 1 }))
  );
  const rejected = settled.filter(r => r.status === "rejected").map(r => r.reason);
  const fulfilled = settled.filter(r => r.status === "fulfilled");
  assert(fulfilled.length >= POOL_SIZE + MAX_QUEUE, `expected >= ${POOL_SIZE + MAX_QUEUE} fulfilled, got ${fulfilled.length}`);
  assert(rejected.length >= 1, "expected overflow rejection when queue is full");
  for (const err of rejected) {
    assert.equal(err.status, 503);
    assert.equal(err.retryAfter, 1);
  }

  const mwStore = new SessionStore(100, 60_000, 100);
  const mw = createMiddleware({ sessionStore: mwStore });
  const responses = await Promise.all(Array.from({ length: total }, (_, idx) => new Promise((resolve) => {
    const headers = {};
    const res = {
      writeHead(code, h = {}) { this.status = code; Object.assign(headers, h); },
      end(body) { resolve({ status: this.status, headers, body }); },
    };
    mw({ headers: {}, socket: { remoteAddress: `192.0.${Math.floor(idx / 10)}.1` } }, res);
  })));
  const busyRes = responses.filter(r => r.status === 503);
  assert(busyRes.length >= 1, "expected 503 responses from middleware under overflow");
  for (const r of busyRes) assert.equal(r.headers["Retry-After"], "1");

  await shutdown();
  assert((await compileAsync({ powDifficulty: 1 })).bundle);
  await shutdown();
}

function testPass2RateLimiterCleanEviction() {
  let now = 1000;
  const limiter = new RateLimiter({
    maxEntries: 3, maxRequests: 2, windowMs: 10_000,
    failureWindowMs: 60_000, failureLimit: 2, cooldownMs: 30_000, now: () => now,
  });

  assert.equal(limiter.check("attacker").allowed, true);
  limiter.failure("attacker");
  limiter.failure("attacker");
  assert.equal(limiter.check("attacker").allowed, false);

  assert.equal(limiter.check("clean1").allowed, true);
  assert.equal(limiter.check("clean2").allowed, true);
  assert.equal(limiter.entries.size, 3);

  assert.equal(limiter.check("clean3").allowed, true);
  assert.equal(limiter.check("clean4").allowed, true);
  assert.equal(limiter.entries.size, 3);
  assert(limiter.entries.has("attacker"), "banned attacker must remain in entries");
  assert.equal(limiter.check("attacker").allowed, false, "banned attacker must remain blocked");
}

async function testPass2SessionStoreSubnetAndToctou() {
  const store = new SessionStore(50, 60_000, 2);
  const mw = createMiddleware({ sessionStore: store });

  const ips = [1, 2, 3, 4, 5].map(n => `2001:db8:abcd::${n}`);
  assert.equal(new Set(ips.map(maskIP)).size, 1);

  const results = await Promise.all(ips.map(ip => new Promise((resolve) => {
    const hdrs = {};
    const res = {
      writeHead(code, h = {}) { this.status = code; Object.assign(hdrs, h); },
      end(body) { resolve({ status: this.status, headers: hdrs, body }); },
    };
    mw({ headers: {}, socket: { remoteAddress: ip } }, res);
  })));

  const ok = results.filter(r => r.status === 200);
  const limited = results.filter(r => r.status === 429);
  assert.equal(ok.length, 2, `expected exactly 2 allowed per /48 subnet, got ${ok.length}`);
  assert.equal(limited.length, 3, `expected 3 rejected with 429, got ${limited.length}`);
  for (const r of limited) assert.equal(r.headers["Retry-After"], "60");

  const resId = store.reserve("2001:db8:beef::/48");
  assert(resId && store.consume(resId) === null);
  store.release(resId);
  assert.equal(store.canAccept("2001:db8:beef::/48"), true);
  await shutdown();
}

async function testPass2RedisRateLimiterParity() {
  let now = 1_000_000;
  const kv = new Map();
  const zsets = new Map();

  function getKV(k) {
    const e = kv.get(k);
    if (!e) return null;
    if (e.expiresAt !== null && now >= e.expiresAt) { kv.delete(k); return null; }
    return e;
  }
  function getZ(k) {
    const z = zsets.get(k);
    if (!z) return null;
    if (z.expiresAt !== null && now >= z.expiresAt) { zsets.delete(k); return null; }
    return z;
  }

  const fakeClient = {
    async get(k) { const e = getKV(k); return e ? e.value : null; },
    async del(k) { kv.delete(k); zsets.delete(k); return 1; },
    async eval(script, { keys, arguments: args }) {
      const isCheck = script.includes("ZRANGE");
      if (isCheck) {
        const [winKey, banKey, seqKey] = keys;
        const maxReq = Number(args[0]), winMs = Number(args[1]);
        const ban = Number((getKV(banKey)?.value) || 0);
        const z = getZ(winKey) || { entries: new Map(), expiresAt: null };
        for (const [m, s] of z.entries) if (s <= now - winMs) z.entries.delete(m);
        const sorted = [...z.entries.entries()].sort((a, b) => a[1] - b[1]);
        let untilTs = ban;
        if (sorted.length >= maxReq && sorted[0]) {
          untilTs = Math.max(untilTs, sorted[0][1] + winMs);
        }
        if (untilTs > now) return [0, Math.max(1, Math.ceil((untilTs - now) / 1000))];
        const seq = Number((getKV(seqKey)?.value) || 0) + 1;
        kv.set(seqKey, { value: String(seq), expiresAt: now + winMs });
        z.entries.set(`${now}:${seq}`, now);
        z.expiresAt = now + winMs;
        zsets.set(winKey, z);
        return [1, 0];
      }
      const [failKey, consecKey, strikesKey, banKey, fseqKey] = keys;
      const failWin = Number(args[0]), failLim = Number(args[1]), coolMs = Number(args[2]), maxCoolMs = Number(args[3]);
      const consec = Number((getKV(consecKey)?.value) || 0) + 1;
      const fz = getZ(failKey) || { entries: new Map(), expiresAt: null };
      for (const [m, s] of fz.entries) if (s <= now - failWin) fz.entries.delete(m);
      const fseq = Number((getKV(fseqKey)?.value) || 0) + 1;
      kv.set(fseqKey, { value: String(fseq), expiresAt: now + failWin });
      fz.entries.set(`${now}:${fseq}`, now);
      fz.expiresAt = now + failWin;
      zsets.set(failKey, fz);
      let ttl = failWin;
      if (fz.entries.size >= failLim) {
        const strikes = Number((getKV(strikesKey)?.value) || 0);
        const banMs = Math.min(maxCoolMs, coolMs * (2 ** Math.min(strikes, 20)));
        const untilTs = now + banMs;
        const strikeTtl = Math.max(failWin, maxCoolMs);
        kv.set(strikesKey, { value: String(strikes + 1), expiresAt: now + strikeTtl });
        kv.set(banKey, { value: String(untilTs), expiresAt: now + banMs });
        if (fz.entries.size > failLim) {
          const sorted = [...fz.entries.entries()].sort((a, b) => a[1] - b[1]);
          for (let i = 0; i < sorted.length - failLim; i++) fz.entries.delete(sorted[i][0]);
        }
        if (banMs > ttl) ttl = banMs;
      }
      kv.set(consecKey, { value: String(consec), expiresAt: now + ttl });
      return consec;
    },
  };

  const state = { client: fakeClient, name: k => "t:" + k };
  const rl = new RedisRateLimiter(state, {
    maxRequests: 2, windowMs: 1000, failureWindowMs: 5000, failureLimit: 3, cooldownMs: 1000, maxCooldownMs: 4000,
  });

  now = 1900;
  assert.equal((await rl.check("1.2.3.4")).allowed, true);
  assert.equal((await rl.check("1.2.3.4")).allowed, true);
  now = 2100;
  const blockedWin = await rl.check("1.2.3.4");
  assert.equal(blockedWin.allowed, false);
  assert.equal(blockedWin.retryAfter, 1);

  now = 10_000;
  await rl.failure("9.9.9.9");
  await rl.failure("9.9.9.9");
  assert.equal(await rl.penalty("9.9.9.9"), 0);
  await rl.failure("9.9.9.9");
  assert.equal(await rl.penalty("9.9.9.9"), 0.5);
  assert.equal((await rl.check("9.9.9.9")).allowed, false);

  assert(kv.get("t:rate:consec:9.9.9.9").expiresAt > now);
  assert(kv.get("t:rate:strikes:9.9.9.9").expiresAt > now);

  await rl.success("9.9.9.9");
  assert.equal(await rl.penalty("9.9.9.9"), 0);

  now += 1001;
  await rl.failure("9.9.9.9");
  const secondBan = await rl.check("9.9.9.9");
  assert.equal(secondBan.allowed, false);
  assert.equal(secondBan.retryAfter, 2);
}

function testPass2DeduplicatedCanonicalsAndShims() {
  assert.equal(require("../runtime_integrity"), require("../client/runtime_integrity"));
  assert.equal(require("../hardware_consistency"), require("../client/hardware_consistency"));
  assert.equal(require("../kinematics"), require("../client/kinematics"));
  assert.equal(require("../pow_client"), require("../client/pow_client"));
  assert.equal(require("../pow_inline"), require("../client/pow_inline"));
  assert.equal(require("../pow/client"), require("../client/pow_client"));
  assert.equal(require("../pow/inline"), require("../client/pow_inline"));
  assert.equal(require("../pow/verifier"), require("../pow_verifier"));

  const { bundle, stats } = compile({ powDifficulty: 1 });
  assert(stats.bytes > 20_000, "compiled bundle must include full canonical collectors");
  assert(bundle.includes("/* runtime_integrity_source_canary */"));

  const py = spawnSync("python", [
    "-c",
    "import sys; sys.path.insert(0, 'pow'); from verifier import verify_pow, generate_challenge; ch = generate_challenge(); print(verify_pow(ch['challenge'], 0, 1, ch['issued_at'])['valid'])",
  ], { cwd: ROOT_DIR, encoding: "utf8" });
  assert.equal(py.status, 0, py.stderr);
}

module.exports = {
  testPass2WorkerPool,
  testPass2RateLimiterCleanEviction,
  testPass2SessionStoreSubnetAndToctou,
  testPass2RedisRateLimiterParity,
  testPass2DeduplicatedCanonicalsAndShims,
};
