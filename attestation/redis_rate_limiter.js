"use strict";

const CHECK_LUA = [
  'local t=redis.call("TIME")',
  'local now=t[1]*1000+math.floor(t[2]/1000)',
  'local maxReq=tonumber(ARGV[1])',
  'local winMs=tonumber(ARGV[2])',
  'local banUntil=tonumber(redis.call("GET",KEYS[2]) or "0")',
  'redis.call("ZREMRANGEBYSCORE",KEYS[1],"-inf",now-winMs)',
  'local count=redis.call("ZCARD",KEYS[1])',
  'local untilTs=banUntil',
  'if count>=maxReq then',
  '  local oldest=redis.call("ZRANGE",KEYS[1],0,0,"WITHSCORES")',
  '  if oldest[2] then',
  '    local winUntil=tonumber(oldest[2])+winMs',
  '    if winUntil>untilTs then untilTs=winUntil end',
  '  end',
  'end',
  'if untilTs>now then return {0,math.max(1,math.ceil((untilTs-now)/1000))} end',
  'local seq=redis.call("INCR",KEYS[3])',
  'redis.call("PEXPIRE",KEYS[3],winMs)',
  'redis.call("ZADD",KEYS[1],now,tostring(now)..":"..tostring(seq))',
  'redis.call("PEXPIRE",KEYS[1],winMs)',
  'return {1,0}',
].join("\n");

const FAILURE_LUA = [
  'local t=redis.call("TIME")',
  'local now=t[1]*1000+math.floor(t[2]/1000)',
  'local failWin=tonumber(ARGV[1])',
  'local failLim=tonumber(ARGV[2])',
  'local coolMs=tonumber(ARGV[3])',
  'local maxCoolMs=tonumber(ARGV[4])',
  'local consec=redis.call("INCR",KEYS[2])',
  'redis.call("ZREMRANGEBYSCORE",KEYS[1],"-inf",now-failWin)',
  'local fseq=redis.call("INCR",KEYS[5])',
  'redis.call("PEXPIRE",KEYS[5],failWin)',
  'redis.call("ZADD",KEYS[1],now,tostring(now)..":"..tostring(fseq))',
  'redis.call("PEXPIRE",KEYS[1],failWin)',
  'local fcount=redis.call("ZCARD",KEYS[1])',
  'local ttl=failWin',
  'if fcount>=failLim then',
  '  local strikes=tonumber(redis.call("GET",KEYS[3]) or "0")',
  '  local exp=math.min(strikes,20)',
  '  local banMs=math.min(maxCoolMs,coolMs*(2^exp))',
  '  local untilTs=now+banMs',
  '  local strikeTtl=math.max(failWin,maxCoolMs)',
  '  redis.call("SET",KEYS[3],tostring(strikes+1),"PX",strikeTtl)',
  '  redis.call("PEXPIRE",KEYS[3],strikeTtl)',
  '  redis.call("SET",KEYS[4],tostring(untilTs),"PX",banMs)',
  '  if fcount>failLim then redis.call("ZREMRANGEBYRANK",KEYS[1],0,-(failLim+1)) end',
  '  if banMs>ttl then ttl=banMs end',
  'end',
  'redis.call("PEXPIRE",KEYS[2],ttl)',
  'return consec',
].join("\n");

class RedisRateLimiter {
  constructor(state, { maxRequests = 30, windowMs = 60000, failureWindowMs = 300000, failureLimit = 8, cooldownMs = 60000, maxCooldownMs = 900000 } = {}) {
    for (const n of [maxRequests, windowMs, failureWindowMs, failureLimit, cooldownMs, maxCooldownMs])
      if (!Number.isSafeInteger(n) || n < 1) throw new Error("Invalid rate limit");
    Object.assign(this, { state, maxRequests, windowMs, failureWindowMs, failureLimit, cooldownMs, maxCooldownMs });
    this.distributed = true;
  }
  key(subkey, ip) {
    const raw = `rate:${subkey}:${ip}`;
    return typeof this.state.taggedName === "function"
      ? this.state.taggedName(ip, raw)
      : this.state.name(raw);
  }
  async check(ip) {
    const winKey = this.key("win", ip), banKey = this.key("ban", ip), seqKey = this.key("seq", ip);
    const result = await this.state.client.eval(CHECK_LUA, { keys: [winKey, banKey, seqKey], arguments: [String(this.maxRequests), String(this.windowMs)] });
    return result[0] === 1 ? { allowed: true } : { allowed: false, retryAfter: Math.max(1, Number(result[1]) || 1) };
  }
  async failure(ip) {
    const failKey = this.key("fail", ip), consecKey = this.key("consec", ip),
      strikesKey = this.key("strikes", ip), banKey = this.key("ban", ip), fseqKey = this.key("fseq", ip);
    await this.state.client.eval(FAILURE_LUA, {
      keys: [failKey, consecKey, strikesKey, banKey, fseqKey],
      arguments: [String(this.failureWindowMs), String(this.failureLimit), String(this.cooldownMs), String(this.maxCooldownMs)],
    });
  }
  async penalty(ip) {
    const consec = Number(await this.state.client.get(this.key("consec", ip)) || 0);
    return consec >= 3 ? 0.5 : 0;
  }
  async success(ip) {
    await this.state.client.del(this.key("consec", ip));
  }
}

module.exports = { RedisRateLimiter };
