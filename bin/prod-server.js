#!/usr/bin/env node
"use strict";
/**
 * bin/prod-server.js — Production bootstrap entrypoint for Docker/single-host deploys.
 *
 * - Runs `createRedisDeployment()` when `REDIS_URL` is set.
 * - Otherwise requires `ATTESTATION_STATE_MODE=single-process` and starts `createServer()`
 *   with an explicit fail-closed authorization policy (`authorize: () => false`) unless
 *   `ATTESTATION_POLICY_MODULE` supplies custom callbacks.
 * - Handles `SIGTERM` / `SIGINT` cleanly by closing HTTP listeners, Redis, and the
 *   compiler worker pool (`compile_async.shutdown()`).
 */

if (!process.env.NODE_ENV) {
  process.env.NODE_ENV = "production";
}

const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");

const { SessionStore } = require("../compiler/middleware");
const { shutdown: shutdownCompiler } = require("../compiler/compile_async");
const { AdaptiveChallenge } = require("../attestation/adaptive_challenge");
const { createServer } = require("../attestation/server");
const { createRedisDeployment } = require("../attestation/deployment");
const { Passkeys } = require("../attestation/passkeys");
const { parseEdgeFpSecret } = require("../attestation/edge_fingerprint");
const { parsePositiveIntEnv } = require("../attestation/http_utils");

function parseRequiredSecret32(envName) {
  const raw = process.env[envName];
  if (!raw) {
    throw new Error(`${envName} must be configured (32-byte hex or base64/base64url)`);
  }
  try {
    const buf = parseEdgeFpSecret(raw);
    if (!buf) throw new Error("empty secret");
    return buf;
  } catch (err) {
    throw new Error(`${envName}: ${err.message}`);
  }
}

function parseCsvEnv(envName) {
  const raw = process.env[envName];
  if (!raw || !raw.trim()) return null;
  const items = raw.split(",").map((s) => s.trim()).filter(Boolean);
  return items.length > 0 ? items : null;
}

function loadTrustedRootsPem(filePath) {
  if (!filePath || !filePath.trim()) return null;
  const raw = fs.readFileSync(filePath.trim(), "utf8");
  const blocks = raw.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!blocks || blocks.length === 0) {
    throw new Error(`TRUSTED_ATTESTATION_ROOTS_PATH (${filePath}) contains no PEM certificates`);
  }
  return blocks;
}

function loadPolicyCallbacks() {
  const modPath = process.env.ATTESTATION_POLICY_MODULE;
  if (!modPath || !modPath.trim()) {
    return { authorize: () => false, authBypass: null };
  }
  const resolved = path.isAbsolute(modPath) ? modPath : path.resolve(process.cwd(), modPath);
  const loaded = require(resolved);
  const authorize = typeof loaded?.authorize === "function" ? loaded.authorize : () => false;
  const authBypass = typeof loaded?.authBypass === "function" ? loaded.authBypass : null;
  return { authorize, authBypass };
}

function createMemoryPasskeyStore() {
  const entries = new Map();
  return {
    async put(k, v) {
      if (entries.has(k)) return false;
      entries.set(k, v);
      return true;
    },
    async get(k) {
      return entries.get(k);
    },
    async consume(k) {
      const v = entries.get(k);
      entries.delete(k);
      return v;
    },
    async update(k, prev, next) {
      if (entries.get(k)?.revision !== prev.revision) return false;
      entries.set(k, next);
      return true;
    },
  };
}

function jsonLogger(entry) {
  console.error(JSON.stringify(entry));
}

async function start() {
  if (process.env.ALLOW_INSECURE_DEMO === "1") {
    throw new Error("Refusing to start production entrypoint with ALLOW_INSECURE_DEMO=1");
  }

  const port = parseInt(process.argv[2] || process.env.PORT || "3100", 10) || 3100;
  const host = process.env.LISTEN_HOST || "0.0.0.0";
  const allowedOrigins = parseCsvEnv("ALLOWED_ORIGINS") || [];
  const { authorize, authBypass } = loadPolicyCallbacks();

  const requireHardwareBound = ["1", "true"].includes(
    String(process.env.PASSKEY_REQUIRE_HARDWARE_BOUND || "").toLowerCase()
  );
  const allowedAaguids = parseCsvEnv("ALLOWED_AAGUIDS");
  const trustedAttestationRootsPem = loadTrustedRootsPem(process.env.TRUSTED_ATTESTATION_ROOTS_PATH);
  const revokedCertFingerprints = parseCsvEnv("REVOKED_CERT_FINGERPRINTS");
  const revokedAaguids = parseCsvEnv("REVOKED_AAGUIDS");

  let server;
  let closeBackend = null;

  if (process.env.REDIS_URL) {
    const encryptionKey = parseRequiredSecret32("REDIS_STATE_ENCRYPTION_KEY");
    const challengeSecret = parseRequiredSecret32("CHALLENGE_HMAC_SECRET");
    const rpID = process.env.RP_ID;
    const origin = process.env.PUBLIC_ORIGIN;
    if (!rpID || !origin) {
      throw new Error("RP_ID and PUBLIC_ORIGIN are required when REDIS_URL is configured");
    }
    const dep = await createRedisDeployment({
      url: process.env.REDIS_URL,
      encryptionKey,
      challengeSecret,
      rpID,
      origin,
      allowedOrigins,
      authorize,
      authBypass,
      logger: jsonLogger,
      requireHardwareBound,
      allowedAaguids,
      trustedAttestationRootsPem,
      revokedCertFingerprints,
      revokedAaguids,
    });
    server = dep.server;
    closeBackend = () => dep.close();
  } else {
    if (process.env.ATTESTATION_STATE_MODE !== "single-process") {
      throw new Error(
        "Set REDIS_URL for clustered deployment or ATTESTATION_STATE_MODE=single-process for single-node mode"
      );
    }
    const maxPerSubnet = parsePositiveIntEnv("SESSION_MAX_PER_SUBNET", 15);
    const challengeSecret = process.env.CHALLENGE_HMAC_SECRET
      ? parseRequiredSecret32("CHALLENGE_HMAC_SECRET")
      : crypto.randomBytes(32);

    let passkeys = null;
    if (process.env.RP_ID && process.env.PUBLIC_ORIGIN) {
      passkeys = new Passkeys({
        store: createMemoryPasskeyStore(),
        rpID: process.env.RP_ID,
        origin: process.env.PUBLIC_ORIGIN,
        requireHardwareBound,
        allowedAaguids,
        trustedAttestationRootsPem,
        revokedCertFingerprints,
        revokedAaguids,
      });
    }

    const adaptive = new AdaptiveChallenge(new SessionStore(10_000, 60_000, maxPerSubnet), {
      secret: challengeSecret,
      authorize,
      authBypass,
      logger: jsonLogger,
    });
    server = createServer({
      sessionStore: new SessionStore(10_000, 300_000, maxPerSubnet),
      adaptive,
      allowedOrigins,
      passkeys,
      logger: jsonLogger,
    });
    closeBackend = async () => {
      if (typeof server.closeAllConnections === "function") server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    };
  }

  server.on("error", (err) => {
    console.error("[prod-server] HTTP error:", err.message);
    process.exit(1);
  });

  await new Promise((resolve) => server.listen(port, host, resolve));
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      event: "prod_server_listening",
      host,
      port: server.address()?.port || port,
      mode: process.env.REDIS_URL ? "redis" : "single-process",
    })
  );

  let shuttingDown = false;
  async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    const forceTimer = setTimeout(() => process.exit(1), 5000);
    forceTimer.unref();
    try {
      if (closeBackend) await closeBackend();
      await shutdownCompiler();
      clearTimeout(forceTimer);
      process.exit(0);
    } catch (err) {
      console.error("[prod-server] shutdown error:", err);
      process.exit(1);
    }
  }

  process.on("SIGTERM", () => { void shutdown("SIGTERM"); });
  process.on("SIGINT", () => { void shutdown("SIGINT"); });
}

start().catch((err) => {
  console.error("[prod-server] startup failed:", err.message);
  process.exit(1);
});
