"use strict";

const { computeTelemetryFingerprint } = require("./telemetry_monitor");
const { getPolicy } = require("./policy");

const RECORD_FP_LUA = [
  'local count = redis.call("INCR", KEYS[1])',
  'local pttl = redis.call("PTTL", KEYS[1])',
  'if count == 1 or pttl < 0 then',
  '  redis.call("PEXPIRE", KEYS[1], ARGV[1])',
  '  pttl = tonumber(ARGV[1])',
  'end',
  'if ARGV[2] ~= "" then',
  '  local tracked = redis.call("SCARD", KEYS[2])',
  '  if tracked < tonumber(ARGV[3]) then',
  '    redis.call("SADD", KEYS[2], ARGV[2])',
  '  end',
  '  local sttl = redis.call("PTTL", KEYS[2])',
  '  if sttl < 0 or sttl > pttl then',
  '    redis.call("PEXPIRE", KEYS[2], pttl)',
  '  end',
  'end',
  'local uniqueSubnets = redis.call("SCARD", KEYS[2])',
  'return { count, uniqueSubnets }',
].join("\n");

const RECORD_ISSUANCE_LUA = [
  'local t = redis.call("TIME")',
  'local now = t[1] * 1000 + math.floor(t[2] / 1000)',
  'local winMs = tonumber(ARGV[1])',
  'redis.call("ZREMRANGEBYSCORE", KEYS[1], "-inf", now - winMs)',
  'local seq = redis.call("INCR", KEYS[2])',
  'redis.call("PEXPIRE", KEYS[2], winMs)',
  'redis.call("ZADD", KEYS[1], now, tostring(now) .. ":" .. tostring(seq))',
  'redis.call("PEXPIRE", KEYS[1], winMs)',
  'return redis.call("ZCARD", KEYS[1])',
].join("\n");

class RedisTelemetryMonitor {
  constructor(
    state,
    {
      namespace = "monitor",
      windowMs = getPolicy().monitor.windowMs,
      issuanceWindowMs = 60_000,
      repeatThreshold = getPolicy().monitor.repeatThreshold,
      minSubnets = getPolicy().monitor.minSubnets,
      maxTrackedSubnets = undefined,
      issuanceLimitPerMinute = 100,
    } = {}
  ) {
    if (!state || typeof namespace !== "string" || !namespace) {
      throw new Error("Valid RedisState and namespace required");
    }
    for (const n of [windowMs, issuanceWindowMs, repeatThreshold, minSubnets]) {
      if (!Number.isSafeInteger(n) || n < 1) {
        throw new Error("Invalid telemetry monitor configuration");
      }
    }
    if (!Number.isSafeInteger(issuanceLimitPerMinute) || issuanceLimitPerMinute < 0) {
      throw new Error("Invalid telemetry monitor issuance limit");
    }
    const resolvedMaxSubnets =
      maxTrackedSubnets === undefined
        ? Math.max(minSubnets, 32)
        : maxTrackedSubnets;
    if (!Number.isSafeInteger(resolvedMaxSubnets) || resolvedMaxSubnets < minSubnets) {
      throw new Error("Invalid telemetry monitor maxTrackedSubnets");
    }
    Object.assign(this, {
      state,
      namespace,
      windowMs,
      issuanceWindowMs,
      repeatThreshold,
      minSubnets,
      maxTrackedSubnets: resolvedMaxSubnets,
      issuanceLimitPerMinute,
    });
    this.distributed = true;
  }

  slotKey(scope, rawKey) {
    return typeof this.state.taggedName === "function"
      ? this.state.taggedName(scope, rawKey)
      : this.state.name(rawKey);
  }

  fpScope(digest) {
    return `${this.namespace}:fp:${digest}`;
  }

  fpCountKey(digest) {
    const scope = this.fpScope(digest);
    return this.slotKey(scope, `${scope}:count`);
  }

  fpSubnetsKey(digest) {
    const scope = this.fpScope(digest);
    return this.slotKey(scope, `${scope}:subnets`);
  }

  issuanceKey(subkey) {
    const scope = `${this.namespace}:issuance`;
    return this.slotKey(scope, `${scope}:${subkey}`);
  }

  async recordFingerprint(payload, subnet = "unknown") {
    const digest = computeTelemetryFingerprint(payload);
    if (!digest) return { digest: "", repeated: false, count: 0, uniqueSubnets: 0 };

    const safeSubnet = typeof subnet === "string" && subnet ? subnet.slice(0, 128) : "";
    const res = await this.state.client.eval(RECORD_FP_LUA, {
      keys: [this.fpCountKey(digest), this.fpSubnetsKey(digest)],
      arguments: [String(this.windowMs), safeSubnet, String(this.maxTrackedSubnets)],
    });
    const count = Number(res?.[0] || 0);
    const uniqueSubnets = Number(res?.[1] || 0);
    const repeated = count >= this.repeatThreshold && uniqueSubnets >= this.minSubnets;
    return { digest, repeated, count, uniqueSubnets };
  }

  async recordIssuance() {
    const count = Number(
      await this.state.client.eval(RECORD_ISSUANCE_LUA, {
        keys: [this.issuanceKey("win"), this.issuanceKey("seq")],
        arguments: [String(this.issuanceWindowMs)],
      })
    );
    return {
      burst:
        Number.isSafeInteger(this.issuanceLimitPerMinute) &&
        this.issuanceLimitPerMinute > 0 &&
        count > this.issuanceLimitPerMinute,
      count,
      threshold: this.issuanceLimitPerMinute,
      windowMs: this.issuanceWindowMs,
    };
  }
}

module.exports = { RedisTelemetryMonitor };
