"use strict";
const crypto = require("node:crypto");

const RESERVE_LUA = [
  'local t=redis.call("TIME")',
  'local now=t[1]*1000+math.floor(t[2]/1000)',
  'redis.call("ZREMRANGEBYSCORE",KEYS[2],"-inf",now)',
  'if redis.call("EXISTS",KEYS[1])==1 or redis.call("ZCARD",KEYS[2])>=tonumber(ARGV[2]) then return 0 end',
  'redis.call("SET",KEYS[1],"1","PX",ARGV[1])',
  'redis.call("ZADD",KEYS[2],now+tonumber(ARGV[1]),KEYS[1])',
  'local curTtl=redis.call("PTTL",KEYS[2])',
  'if curTtl<tonumber(ARGV[1]) then redis.call("PEXPIRE",KEYS[2],ARGV[1]) end',
  'return 1',
].join("\n");

const RELEASE_LUA = [
  'redis.call("DEL",KEYS[1])',
  'redis.call("ZREM",KEYS[2],KEYS[1])',
  'return 1',
].join("\n");

const SET_LUA = [
  'local t=redis.call("TIME")',
  'local now=t[1]*1000+math.floor(t[2]/1000)',
  'if KEYS[3] then',
  '  redis.call("DEL",KEYS[3])',
  '  redis.call("ZREM",KEYS[2],KEYS[3])',
  'end',
  'redis.call("ZREMRANGEBYSCORE",KEYS[2],"-inf",now)',
  'if redis.call("EXISTS",KEYS[1])==1 or redis.call("ZCARD",KEYS[2])>=tonumber(ARGV[3]) then return 0 end',
  'redis.call("SET",KEYS[1],ARGV[1],"PX",ARGV[2])',
  'redis.call("ZADD",KEYS[2],now+tonumber(ARGV[2]),KEYS[1])',
  'local curTtl=redis.call("PTTL",KEYS[2])',
  'if curTtl<tonumber(ARGV[2]) then redis.call("PEXPIRE",KEYS[2],ARGV[2]) end',
  'return 1',
].join("\n");

const CONSUME_LUA =
  'if redis.call("GET",KEYS[1])~=ARGV[1] then return 0 end; redis.call("DEL",KEYS[1]); redis.call("ZREM",KEYS[2],KEYS[1]); return 1';

class RedisSessions {
  constructor(state, { namespace = "sessions", ttl = 300000, maxPerIP = 15, reserveTtlMs = 15000 } = {}) {
    for (const n of [ttl, maxPerIP, reserveTtlMs]) if (!Number.isSafeInteger(n) || n < 1) throw new Error("Invalid session limit");
    Object.assign(this, { state, namespace, ttl, maxPerIP, reserveTtlMs });
    this.distributed = true;
  }
  slotKey(ip, rawKey) {
    const scope = `${this.namespace}:${ip}`;
    return typeof this.state.taggedName === "function"
      ? this.state.taggedName(scope, rawKey)
      : this.state.name(rawKey);
  }
  quota(ip) { return this.slotKey(ip, `${this.namespace}:quota:${ip}`); }
  sessionKey(ip, id) { return this.slotKey(ip, `${this.namespace}:${id}`); }
  resKey(ip, resId) { return this.slotKey(ip, `${this.namespace}:res:${resId}`); }
  ptrKey(id) { return this.state.name(`${this.namespace}:ptr:${id}`); }
  parseReservation(reservationId) {
    if (typeof reservationId !== "string") return null;
    const match = /^res:([A-Za-z0-9_-]+):([a-f0-9]{16})$/.exec(reservationId);
    if (!match) return null;
    try {
      const subnet = Buffer.from(match[1], "base64url").toString("utf8");
      return subnet ? { id: reservationId, subnet } : null;
    } catch {
      return null;
    }
  }
  async canAccept(ip) {
    return Number(await this.state.client.zCount(this.quota(ip), Date.now() + 1, "+inf")) < this.maxPerIP;
  }
  async reserve(ipSubnet = "unknown") {
    const ip = typeof ipSubnet === "string" && ipSubnet ? ipSubnet.slice(0, 128) : "unknown";
    const reservationId = "res:" + Buffer.from(ip, "utf8").toString("base64url") + ":" + crypto.randomBytes(8).toString("hex");
    const rKey = this.resKey(ip, reservationId);
    const qKey = this.quota(ip);
    const ok = await this.state.client.eval(RESERVE_LUA, {
      keys: [rKey, qKey],
      arguments: [String(this.reserveTtlMs), String(this.maxPerIP)],
    });
    return Number(ok) === 1 ? reservationId : null;
  }
  async release(reservationId) {
    const parsed = this.parseReservation(reservationId);
    if (!parsed) return false;
    await this.state.client.eval(RELEASE_LUA, {
      keys: [this.resKey(parsed.subnet, parsed.id), this.quota(parsed.subnet)],
      arguments: [],
    });
    return true;
  }
  async set(id, data, reservationId) {
    const ip = data.ipSubnet || data.headerProfile?.clientIP || "unknown";
    let parsedRes = this.parseReservation(reservationId);
    const createdAt = Number.isFinite(data.createdAt) ? data.createdAt : Date.now();
    const keyPair = data.keyPair && typeof data.keyPair.privateKey?.export === "function"
      ? { ...data.keyPair, privateKey: data.keyPair.privateKey.export({ type: "pkcs8", format: "der" }), publicKey: null }
      : data.keyPair;
    const key = this.sessionKey(ip, id), quota = this.quota(ip), ptr = this.ptrKey(id);
    const ptrVal = this.state.seal({ k: key, q: quota }, ptr);
    const claimedPtr = await this.state.client.set(ptr, ptrVal, { PX: this.ttl, NX: true });
    if (claimedPtr !== "OK") {
      if (parsedRes) await this.release(parsedRes.id);
      return false;
    }
    // Only bundle resKey into the same-slot EVAL when its subnet matches `ip`;
    // mismatched reservation slots must be released separately first.
    let keys = [key, quota];
    if (parsedRes) {
      if (parsedRes.subnet === ip) {
        keys = [key, quota, this.resKey(ip, parsedRes.id)];
      } else {
        await this.release(parsedRes.id);
        parsedRes = null;
      }
    }
    const raw = this.state.seal({ ...data, createdAt, keyPair, quota }, key);
    const ok = Number(await this.state.client.eval(SET_LUA, {
      keys,
      arguments: [raw, String(this.ttl), String(this.maxPerIP)],
    }));
    if (ok !== 1) {
      try { await this.state.client.del(ptr); } catch {}
      return false;
    }
    return true;
  }
  async consume(id) {
    if (typeof id !== "string" || id.length > 128) return null;
    const ptr = this.ptrKey(id);
    const ptrRaw = await this.state.client.get(ptr);
    if (!ptrRaw) return null;
    const { k: key, q: quota } = this.state.open(ptrRaw, ptr);
    const raw = await this.state.client.get(key);
    if (!raw) return null;
    const entry = this.state.open(raw, key);
    const taken = await this.state.client.eval(CONSUME_LUA, { keys: [key, quota], arguments: [raw] });
    if (Number(taken) !== 1) return null;
    try { await this.state.client.del(ptr); } catch {}
    if (entry.keyPair?.privateKey) {
      entry.keyPair.privateKey = crypto.createPrivateKey({ key: entry.keyPair.privateKey, type: "pkcs8", format: "der" });
    }
    return entry;
  }
}

module.exports = { RedisSessions };
