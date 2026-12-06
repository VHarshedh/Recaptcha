"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");

const { ROOT_DIR } = require("./helpers");
const { generateEphemeralKeyPair } = require("../compiler/ecdh_session");
const { createMiddleware } = require("../compiler/middleware");
const { RedisState } = require("../attestation/redis_state");
const { RedisRateLimiter } = require("../attestation/redis_rate_limiter");
const { RedisSessions } = require("../attestation/redis_sessions");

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

function createClusterRedisDouble() {
  let now = 100_000;
  const kv = new Map();
  const zsets = new Map();

  function getKV(k) {
    const e = kv.get(k);
    if (!e) return null;
    if (e.expiresAt !== null && e.expiresAt <= now) { kv.delete(k); return null; }
    return e;
  }
  function getZ(k) {
    const z = zsets.get(k);
    if (!z) return null;
    if (z.expiresAt !== null && z.expiresAt <= now) { zsets.delete(k); return null; }
    return z;
  }

  const client = {
    kv,
    zsets,
    advance(ms) { now += ms; },
    failNextDel: false,
    async get(k) { const e = getKV(k); return e ? e.value : null; },
    async set(k, v, opts = {}) {
      const existing = getKV(k);
      if (opts.NX && existing) return null;
      const expiresAt = opts.PX ? now + opts.PX : null;
      kv.set(k, { value: v, expiresAt });
      return "OK";
    },
    async del(k) {
      if (this.failNextDel) {
        this.failNextDel = false;
        throw new Error("transient DEL error");
      }
      kv.delete(k);
      zsets.delete(k);
      return 1;
    },
    async zCount(k, min, _max) {
      const z = getZ(k);
      if (!z) return 0;
      const minNum = Number(min);
      let count = 0;
      for (const score of z.entries.values()) {
        if (score >= minNum) count++;
      }
      return count;
    },
    async eval(script, { keys, arguments: args }) {
      const slots = new Set(keys.map(redisClusterSlot));
      if (slots.size > 1) {
        throw new Error(`CROSSSLOT Keys in request must map to the same slot: ${keys.join(", ")}`);
      }
      if (script.includes("ZREMRANGEBYSCORE") && script.includes("ZRANGE")) {
        const [winKey, banKey, seqKey] = keys;
        const maxReq = Number(args[0]), winMs = Number(args[1]);
        const ban = Number(getKV(banKey)?.value || 0);
        const z = getZ(winKey) || { entries: new Map(), expiresAt: null };
        for (const [m, s] of z.entries) if (s <= now - winMs) z.entries.delete(m);
        const sorted = [...z.entries.entries()].sort((a, b) => a[1] - b[1]);
        let untilTs = ban;
        if (sorted.length >= maxReq && sorted[0]) untilTs = Math.max(untilTs, sorted[0][1] + winMs);
        if (untilTs > now) return [0, Math.max(1, Math.ceil((untilTs - now) / 1000))];
        const seq = Number(getKV(seqKey)?.value || 0) + 1;
        kv.set(seqKey, { value: String(seq), expiresAt: now + winMs });
        z.entries.set(`${now}:${seq}`, now);
        z.expiresAt = now + winMs;
        zsets.set(winKey, z);
        return [1, 0];
      }
      if (script.includes("ZREMRANGEBYSCORE") && script.includes("coolMs") || script.includes("strikes")) {
        const [failKey, consecKey, strikesKey, banKey, fseqKey] = keys;
        const failWin = Number(args[0]), failLim = Number(args[1]), coolMs = Number(args[2]), maxCoolMs = Number(args[3]);
        const consec = Number(getKV(consecKey)?.value || 0) + 1;
        const fz = getZ(failKey) || { entries: new Map(), expiresAt: null };
        for (const [m, s] of fz.entries) if (s <= now - failWin) fz.entries.delete(m);
        const fseq = Number(getKV(fseqKey)?.value || 0) + 1;
        kv.set(fseqKey, { value: String(fseq), expiresAt: now + failWin });
        fz.entries.set(`${now}:${fseq}`, now);
        fz.expiresAt = now + failWin;
        zsets.set(failKey, fz);
        let ttl = failWin;
        if (fz.entries.size >= failLim) {
          const strikes = Number(getKV(strikesKey)?.value || 0);
          const banMs = Math.min(maxCoolMs, coolMs * (2 ** Math.min(strikes, 20)));
          kv.set(strikesKey, { value: String(strikes + 1), expiresAt: now + Math.max(failWin, maxCoolMs) });
          kv.set(banKey, { value: String(now + banMs), expiresAt: now + banMs });
          if (banMs > ttl) ttl = banMs;
        }
        kv.set(consecKey, { value: String(consec), expiresAt: now + ttl });
        return consec;
      }
      if (keys.length === 2 && script.includes('"1","PX"') && script.includes("PTTL")) {
        // RESERVE_LUA
        const [resKey, quotaKey] = keys;
        const resTtl = Number(args[0]), maxPerIP = Number(args[1]);
        const q = getZ(quotaKey) || { entries: new Map(), expiresAt: null };
        for (const [m, s] of q.entries) if (s <= now) q.entries.delete(m);
        if (getKV(resKey) || q.entries.size >= maxPerIP) return 0;
        kv.set(resKey, { value: "1", expiresAt: now + resTtl });
        q.entries.set(resKey, now + resTtl);
        q.expiresAt = Math.max(q.expiresAt || 0, now + resTtl);
        zsets.set(quotaKey, q);
        return 1;
      }
      if (keys.length === 2 && script.includes('ZREM') && !script.includes('ZREMRANGEBYSCORE') && !script.includes('ARGV[1]')) {
        // RELEASE_LUA
        const [resKey, quotaKey] = keys;
        kv.delete(resKey);
        const q = getZ(quotaKey);
        if (q) q.entries.delete(resKey);
        return 1;
      }
      if (script.includes("ZREMRANGEBYSCORE") && script.includes("ZCARD")) {
        // SET_LUA
        const [sessionKey, quotaKey, resKey] = keys;
        const raw = args[0], ttl = Number(args[1]), maxPerIP = Number(args[2]);
        const q = getZ(quotaKey) || { entries: new Map(), expiresAt: null };
        if (resKey) {
          kv.delete(resKey);
          q.entries.delete(resKey);
        }
        for (const [m, s] of q.entries) if (s <= now) q.entries.delete(m);
        if (getKV(sessionKey) || q.entries.size >= maxPerIP) return 0;
        kv.set(sessionKey, { value: raw, expiresAt: now + ttl });
        q.entries.set(sessionKey, now + ttl);
        q.expiresAt = Math.max(q.expiresAt || 0, now + ttl);
        zsets.set(quotaKey, q);
        return 1;
      }
      if (script.includes('redis.call("GET",KEYS[1])~=ARGV[1]')) {
        // CONSUME_LUA
        const [sessionKey, quotaKey] = keys;
        const cur = getKV(sessionKey);
        if (!cur || cur.value !== args[0]) return 0;
        kv.delete(sessionKey);
        const q = getZ(quotaKey);
        if (q) q.entries.delete(sessionKey);
        return 1;
      }
      throw new Error("Unexpected script in fake Redis double: " + script);
    },
  };
  return client;
}

async function testP2RedisClusterTagsAndReservations() {
  const client = createClusterRedisDouble();
  const state = new RedisState(client, { prefix: "att:", encryptionKey: crypto.randomBytes(32) });

  // Cluster hash tags match across related rate-limiter keys.
  const k1 = state.taggedName("203.0.113.0/24", "rate:win:203.0.113.0/24");
  const k2 = state.taggedName("203.0.113.0/24", "rate:ban:203.0.113.0/24");
  assert.equal(redisClusterSlot(k1), redisClusterSlot(k2));

  const rl = new RedisRateLimiter(state, { maxRequests: 2, windowMs: 1000, failureLimit: 2 });
  assert.equal((await rl.check("203.0.113.0/24")).allowed, true);
  assert.equal((await rl.check("203.0.113.0/24")).allowed, true);
  assert.equal((await rl.check("203.0.113.0/24")).allowed, false);
  await rl.failure("203.0.113.0/24");
  await rl.failure("203.0.113.0/24");
  await rl.success("203.0.113.0/24");

  // RedisSessions reserve / release / set / consume avoid CROSSSLOT and enforce maxPerIP without TOCTOU.
  const sessions = new RedisSessions(state, { ttl: 300_000, maxPerIP: 2, reserveTtlMs: 15_000 });
  const r1 = await sessions.reserve("2001:db8:abcd::/48");
  const r2 = await sessions.reserve("2001:db8:abcd::/48");
  const r3 = await sessions.reserve("2001:db8:abcd::/48");
  assert(typeof r1 === "string" && typeof r2 === "string");
  assert.equal(r3, null);
  assert.equal(await sessions.release(r2), true);
  const r2b = await sessions.reserve("2001:db8:abcd::/48");
  assert(typeof r2b === "string");

  // Store session on r1 (long TTL 300s), then make a reservation on the same subnet and confirm quota TTL stays >= 300s.
  const kp1 = generateEphemeralKeyPair();
  assert.equal(await sessions.set(kp1.id, { keyPair: kp1, ipSubnet: "2001:db8:abcd::/48" }, r1), true);
  const qKey = sessions.quota("2001:db8:abcd::/48");
  const ttlAfterSession = client.get && client.zsets.get(qKey).expiresAt;
  assert(ttlAfterSession >= 100_000 + 300_000);

  // Mismatched subnet reservation passed to set() is released separately first without CROSSSLOT.
  const kp2 = generateEphemeralKeyPair();
  assert.equal(await sessions.set(kp2.id, { keyPair: kp2, ipSubnet: "198.51.100.0/24" }, r2b), true);
  // Slot on 2001:db8:abcd::/48 should now have only 1 entry (r2b was released).
  assert.equal(client.zsets.get(qKey).entries.size, 1);

  // Transient post-consume DEL ptr failure must not abort consume().
  client.failNextDel = true;
  const consumed = await sessions.consume(kp1.id);
  assert(consumed && consumed.ipSubnet === "2001:db8:abcd::/48");
  assert.equal(await sessions.consume(kp1.id), null);

  // createMiddleware + RedisSessions concurrent burst respects maxPerIP=2 (TOCTOU closed).
  const burstState = new RedisState(createClusterRedisDouble(), { prefix: "burst:", encryptionKey: crypto.randomBytes(32) });
  const burstStore = new RedisSessions(burstState, { ttl: 60_000, maxPerIP: 2, reserveTtlMs: 15_000 });
  const mw = createMiddleware({ sessionStore: burstStore });
  const burstResponses = await Promise.all(Array.from({ length: 5 }, () => new Promise((resolve) => {
    const hdrs = {};
    const res = {
      writeHead(code, h = {}) { this.status = code; Object.assign(hdrs, h); },
      end(body) { resolve({ status: this.status, headers: hdrs, body }); },
    };
    mw({ headers: {}, socket: { remoteAddress: "203.0.113.55" } }, res);
  })));
  assert.equal(burstResponses.filter((r) => r.status === 200).length, 2);
  const limited = burstResponses.filter((r) => r.status === 429);
  assert.equal(limited.length, 3);
  assert(limited.every((r) => r.headers["Retry-After"] === "60"));
}

async function testP2DeploymentReconnectAndErrorLogging() {
  const logs = [];
  let capturedOpts = null;
  let fakeClient = null;
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "redis") {
      return {
        createClient(opts) {
          capturedOpts = opts;
          const emitter = new EventEmitter();
          fakeClient = Object.assign(emitter, {
            isOpen: false,
            async connect() { this.isOpen = true; },
            async configGet() { return { "maxmemory-policy": "noeviction" }; },
            async quit() { this.isOpen = false; },
            destroy() { this.isOpen = false; },
          });
          return fakeClient;
        },
      };
    }
    return origLoad.call(this, request, parent, isMain);
  };
  try {
    const { createRedisDeployment } = require("../attestation/deployment");
    const dep = await createRedisDeployment({
      url: "redis://secret-user:secret-pass@127.0.0.1:6379",
      encryptionKey: crypto.randomBytes(32),
      challengeSecret: crypto.randomBytes(32),
      rpID: "app.example",
      origin: "https://app.example",
      logger: (entry) => logs.push(entry),
    });
    try {
      assert.equal(typeof capturedOpts.socket.reconnectStrategy, "function");
      assert.equal(capturedOpts.socket.reconnectStrategy(0), 100);
      assert.equal(capturedOpts.socket.reconnectStrategy(1), 200);
      assert.equal(capturedOpts.socket.reconnectStrategy(50), 3000);

      fakeClient.emit("error", Object.assign(new Error("socket closed"), { code: "ECONNRESET" }));
      assert.equal(logs.length, 1);
      assert.equal(logs[0].event, "redis_client_error");
      assert.equal(logs[0].reason, "ECONNRESET");
      assert(!JSON.stringify(logs[0]).includes("secret-pass"));
    } finally {
      await dep.close();
    }
  } finally {
    Module._load = origLoad;
  }
}

function testP2DocsAndPackagingHygiene() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8"));
  assert(Array.isArray(pkg.files), "package.json must define files allowlist");
  for (const required of ["index.js", "attestation/", "compiler/", "client/", "pow/", "pow_verifier.js", "pow_verifier.py"]) {
    assert(pkg.files.includes(required), `package.json files missing ${required}`);
  }
  assert(!pkg.files.some((f) => f.includes("sim") || f.includes("audit_bypass")));

  const dockerignore = fs.readFileSync(path.join(ROOT_DIR, ".dockerignore"), "utf8");
  for (const entry of ["sim/", "audit_bypass.cjs", "test_*.js", "tests/", "FINDINGS.md", "findings_plan.md", "FIX_PLAN.md", "security_report.md"]) {
    assert(dockerignore.includes(entry), `.dockerignore missing ${entry}`);
  }

  const readme = fs.readFileSync(path.join(ROOT_DIR, "readme.md"), "utf8");
  const sec = fs.readFileSync(path.join(ROOT_DIR, "SECURITY.md"), "utf8");
  for (const doc of [readme, sec]) {
    assert(doc.includes('crossorigin="anonymous"'));
    assert(doc.includes("transport confidentiality"));
    assert(doc.includes("authorize"));
  }
}

module.exports = {
  testP2RedisClusterTagsAndReservations,
  testP2DeploymentReconnectAndErrorLogging,
  testP2DocsAndPackagingHygiene,
};
