"use strict";

const assert = require("node:assert/strict");
const vm = require("node:vm");

const { generateClientECDHCode, generateEphemeralKeyPair } = require("../compiler/ecdh_session");
const { verifyHeaderConsistency } = require("../attestation/header_check");

function testFix3HttpIntranetAndHeaders() {
  // 3a. Missing crypto / crypto.subtle throws clear message
  const kp = generateEphemeralKeyPair();
  const code = generateClientECDHCode(kp.publicKeyBase64, kp.id, "send");
  for (const cryptoObj of [undefined, {}]) {
    const ctx = vm.createContext({ crypto: cryptoObj, JSON, TextEncoder, Function });
    assert.throws(() => vm.runInContext(code, ctx), /Web Crypto requires HTTPS or localhost/);
  }

  // 3b. Edge, Opera, and plain HTTP intranet exemptions
  const edge = {
    origin: "https://app.example", host: "https://app.example",
    ua: "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    acceptLanguage: "en-US", secChUa: "", secChUaMobile: "", secChUaPlatform: "",
    secFetchSite: "same-origin", secFetchMode: "cors", clientIP: "192.0.2.1",
  };
  const edgeTel = { hardware: { profile: { userAgent: edge.ua } }, runtime: { receiverErrorText: "TypeError: Illegal invocation" } };
  assert.equal(verifyHeaderConsistency(edge, edge, edgeTel).penalty, 0);

  const opera = { ...edge, ua: "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36 OPR/114.0.0.0" };
  assert.equal(verifyHeaderConsistency(opera, opera, { hardware: { profile: { userAgent: opera.ua } }, runtime: edgeTel.runtime }).penalty, 0);

  const intranetChrome = {
    ...edge,
    origin: "http://intranet.corp", host: "http://intranet.corp",
    ua: "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36",
  };
  assert.equal(verifyHeaderConsistency(intranetChrome, intranetChrome, { hardware: { profile: { userAgent: intranetChrome.ua } }, runtime: edgeTel.runtime }).penalty, 0);

  // HTTPS or localhost Chrome without Sec-CH-UA still gets penalized
  for (const secureOrigin of ["https://app.example", "http://localhost:3100"]) {
    const httpsChrome = { ...intranetChrome, origin: secureOrigin, host: secureOrigin };
    const res = verifyHeaderConsistency(httpsChrome, httpsChrome, { hardware: { profile: { userAgent: httpsChrome.ua } }, runtime: edgeTel.runtime });
    assert(res.anomalies.includes("chrome_ua_missing_client_hints"), `expected missing client hints penalty for ${secureOrigin}`);
  }
}

module.exports = { testFix3HttpIntranetAndHeaders };
