"use strict";

const crypto = require("node:crypto");

class SessionStore {
  /**
   * @param {number} maxSize — maximum stored sessions
   * @param {number} ttlMs   — session lifetime in ms
   * @param {number} maxPerSubnet — max concurrent sessions per subnet
   */
  constructor(maxSize = 10_000, ttlMs = 300_000, maxPerSubnet = 15) {
    for (const value of [maxSize, ttlMs, maxPerSubnet])
      if (!Number.isSafeInteger(value) || value < 1) throw new TypeError("invalid session store limit");
    this._map          = new Map();
    this._maxSize      = maxSize;
    this._ttlMs        = ttlMs;
    this._maxPerSubnet = maxPerSubnet;
    this._subnets      = new Map();
  }

  remove(id) {
    const entry = this._map.get(id);
    if (!entry) return;
    const count = this._subnets.get(entry.ipSubnet) - 1;
    if (count) this._subnets.set(entry.ipSubnet, count);
    else this._subnets.delete(entry.ipSubnet);
    this._map.delete(id);
  }

  prune() {
    for (const [id, entry] of this._map) {
      if (Date.now() - entry.createdAt < this._ttlMs) break;
      this.remove(id);
    }
  }

  canAccept(subnet) {
    this.prune();
    return (this._subnets.get(subnet) || 0) < this._maxPerSubnet;
  }

  /** Reserve a subnet slot before async compilation to prevent TOCTOU races. */
  reserve(ipSubnet = "unknown") {
    const subnet = typeof ipSubnet === "string" && ipSubnet ? ipSubnet : "unknown";
    if (!this.canAccept(subnet)) return null;
    if (this._map.size >= this._maxSize) return null;
    const reservationId = "res:" + crypto.randomBytes(8).toString("hex");
    this._map.set(reservationId, {
      pending: true,
      ipSubnet: subnet,
      createdAt: Date.now(),
    });
    this._subnets.set(subnet, (this._subnets.get(subnet) || 0) + 1);
    return reservationId;
  }

  /** Release an unconsumed reservation (e.g., when compilation fails). */
  release(reservationId) {
    if (typeof reservationId === "string" && reservationId) this.remove(reservationId);
  }

  /** Store a session's ECDH key pair and PoW challenge. */
  set(sessionId, data, reservationId) {
    if (typeof reservationId === "string" && reservationId) this.remove(reservationId);
    const entry = (data && data.keyPair) ? data : { keyPair: data };
    const ipSubnet = entry.ipSubnet || entry.headerProfile?.clientIP || "unknown";
    this.remove(sessionId);
    if (!this.canAccept(ipSubnet)) return false;
    if (this._map.size >= this._maxSize) return false;
    this._map.set(sessionId, {
      ...entry,
      ipSubnet,
      createdAt: Date.now(),
    });
    this._subnets.set(ipSubnet, (this._subnets.get(ipSubnet) || 0) + 1);
    return true;
  }

  /** Retrieve and consume a session (one-time use). */
  consume(sessionId) {
    const entry = this._map.get(sessionId);
    if (!entry || entry.pending) return null;
    this.remove(sessionId);
    if (Date.now() - entry.createdAt >= this._ttlMs) return null;
    if (entry.keyPair) {
      return Object.assign(Object.create(entry.keyPair), entry);
    }
    return entry;
  }

  get size() { return this._map.size; }
}

module.exports = { SessionStore };
