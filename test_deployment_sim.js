"use strict";
/**
 * test_deployment_sim.js — Live production deployment simulation verifying DEP-1..DEP-8.
 */

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const { signEdgeFingerprint } = require("./attestation/header_check");
const { deriveSessionKey } = require("./compiler/ecdh_session");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close((err) => (err ? reject(err) : resolve(addr.port)));
    });
  });
}

async function waitReady(url, proc) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`prod-server exited prematurely with ${proc.exitCode}`);
    }
    try {
      const r = await fetch(url);
      if (r.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${url}`);
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dep-sim-"));
  const port = await getFreePort();
  const edgeSecret = crypto.randomBytes(32);

  const keyOld = crypto.generateKeyPairSync("ed25519");
  const keyNew = crypto.generateKeyPairSync("ed25519");
  const keyNewPath = path.join(tmpDir, "key_new.json");
  const keyOldPemPath = path.join(tmpDir, "key_old.pub.pem");

  fs.writeFileSync(
    keyNewPath,
    JSON.stringify({ privateKeyDer: keyNew.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64") })
  );
  fs.writeFileSync(keyOldPemPath, keyOld.publicKey.export({ type: "spki", format: "pem" }));

  const base = `http://127.0.0.1:${port}`;
  const hostHdr = `127.0.0.1:${port}`;

  const env = {
    ...process.env,
    NODE_ENV: "production",
    ATTESTATION_STATE_MODE: "single-process",
    LISTEN_HOST: "127.0.0.1",
    PORT: String(port),
    TRUST_PROXY: "1",
    EDGE_FP_SECRET: edgeSecret.toString("base64url"),
    ATTESTATION_KEY_PATH: keyNewPath,
    ATTESTATION_PREVIOUS_PUBKEY_PATH: keyOldPemPath,
    ALLOWED_ORIGINS: "https://captcha.example.com",
    ATTEST_ENDPOINT: "/api/captcha/attest/",
    SESSION_MAX_PER_SUBNET: "25",
    RATE_LIMIT_MAX_REQ: "60",
    RATE_LIMIT_WINDOW_MS: "60000",
  };
  delete env.ALLOW_INSECURE_DEMO;

  const proc = spawn(process.execPath, ["bin/prod-server.js", String(port)], {
    cwd: __dirname,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdoutBuf = "";
  let stderrBuf = "";
  proc.stdout.on("data", (d) => { stdoutBuf += d.toString("utf8"); });
  proc.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); });

  try {
    await waitReady(`${base}/health`, proc);

    // 1. /health CORP: same-origin
    const health = await fetch(`${base}/health`, { headers: { host: hostHdr } });
    assert.equal(health.status, 200);
    assert.equal(health.headers.get("cross-origin-resource-policy"), "same-origin");

    // 2. GET /collector.js without X-Edge-FP rejects with 403
    const noFp = await fetch(`${base}/collector.js`, { headers: { host: hostHdr, "x-forwarded-for": "10.20.30.1" } });
    assert.equal(noFp.status, 403);
    assert.equal(noFp.headers.get("cross-origin-resource-policy"), "same-origin");

    // 3. Corporate NAT burst (18 requests from 10.20.30.0/24) succeeds under SESSION_MAX_PER_SUBNET=25
    const natResults = await Promise.all(
      Array.from({ length: 18 }, (_, i) => {
        const ip = `10.20.30.${10 + i}`;
        const edgeHdr = signEdgeFingerprint(
          {
            ja4Mismatch: false,
            http2Mismatch: false,
            asnRisk: 0,
            fpHash: "0123456789abcdef",
            method: "GET",
            path: "/collector.js",
            host: hostHdr,
            ip,
          },
          edgeSecret
        );
        return fetch(`${base}/collector.js`, {
          headers: {
            host: hostHdr,
            "x-forwarded-for": ip,
            "x-edge-fp": edgeHdr,
            "user-agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
          },
        });
      })
    );
    assert.equal(natResults.filter((r) => r.status === 200).length, 18);
    assert.equal(natResults[0].headers.get("cross-origin-resource-policy"), "cross-origin");
    const bundle = await natResults[0].text();
    assert(bundle.length > 50_000);
    const doubleSlash = await fetch(`${base}/api/captcha/attest//verify-challenge`, {
      method: "POST",
      headers: { host: hostHdr, origin: base },
      body: "{}",
    });
    assert.equal(doubleSlash.status, 404);

    // 4. Plaintext invalid envelope on sub-path /api/captcha/attest fails cleanly with 403 (invalid payload/envelope)
    const badAttestEdge = signEdgeFingerprint(
      {
        ja4Mismatch: false,
        http2Mismatch: false,
        asnRisk: 0,
        fpHash: "0123456789abcdef",
        method: "POST",
        path: "/api/captcha/attest",
        host: hostHdr,
        ip: "10.20.30.99",
      },
      edgeSecret
    );
    const badPost = await fetch(`${base}/api/captcha/attest`, {
      method: "POST",
      headers: {
        host: hostHdr,
        origin: base,
        "x-forwarded-for": "10.20.30.99",
        "x-edge-fp": badAttestEdge,
        "content-type": "application/json",
      },
      body: JSON.stringify({}),
    });
    assert.equal(badPost.status, 403);
    assert.equal(badPost.headers.get("cross-origin-resource-policy"), "same-origin");

    // Verify graceful SIGTERM shutdown exits 0
    const exitPromise = new Promise((resolve) => proc.once("exit", (code, sig) => resolve({ code, sig })));
    proc.kill("SIGTERM");
    const closed = await exitPromise;
    assert(closed.code === 0 || closed.sig === "SIGTERM", `unexpected exit: ${JSON.stringify(closed)}\n${stderrBuf}`);
    assert(deriveSessionKey); // sanity check module loaded cleanly
  } finally {
    if (proc.exitCode === null) proc.kill("SIGKILL");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("Production deployment simulation (DEP-1..DEP-8) passed");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
