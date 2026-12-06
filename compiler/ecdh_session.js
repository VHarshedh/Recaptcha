/**
 * ecdh_session.js — Ephemeral ECDH Key Exchange & AES-GCM Telemetry Encryption
 *
 * Server side:  generate per-request P-256 key pairs, decrypt client payloads.
 * Client side:  generate JS code that performs ECDH + AES-GCM in-browser via
 *               Web Crypto API. Together with `vmState`, this provides transport
 *               confidentiality, single-use session binding, and bot friction—not
 *               standalone human authentication; an instrumented client can still
 *               inspect or forge telemetry. Production auth requires `authorize`
 *               or WebAuthn Passkeys.
 */

"use strict";

const crypto = require("node:crypto");

/* ------------------------------------------------------------------ */
/*  Server-side key management                                         */
/* ------------------------------------------------------------------ */

/**
 * Generate an ephemeral ECDH P-256 key pair.
 *
 * @returns {{
 *   publicKey:  crypto.KeyObject,
 *   privateKey: crypto.KeyObject,
 *   publicKeyBase64: string,    — SPKI DER, base64-encoded (for embedding in JS)
 *   id: string                  — 8-byte hex session identifier
 * }}
 */
function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  return {
    publicKey,
    privateKey,
    publicKeyBase64: spkiDer.toString("base64"),
    id: crypto.randomBytes(8).toString("hex"),
  };
}

/* ------------------------------------------------------------------ */
/*  Client-side code generation                                        */
/* ------------------------------------------------------------------ */

/**
 * Generate the client-side JS code for ECDH key exchange + AES-GCM
 * encrypted telemetry submission.
 *
 * The generated function signature:
 *   async function <fnName>(payload, endpoint, vmState)
 *
 * It performs:
 *   1. Import server's SPKI public key
 *   2. Generate ephemeral client EC key pair
 *   3. ECDH → 256-bit shared secret
 *   4. SHA-256(shared bits || signed big-endian 32-bit execution state)
 *   5. Encrypt JSON payload with AES-GCM (random 96-bit IV)
 *   6. POST { cpk, iv, ct, sid } to endpoint
 *
 * All property accesses use bracket notation for string encryption.
 *
 * @param {string} serverPubKeyBase64 — server's SPKI public key (base64)
 * @param {string} sessionId          — session identifier
 * @param {string} fnName             — function name (randomized by caller)
 * @returns {string}                  — JS source code
 */
function generateClientECDHCode(serverPubKeyBase64, sessionId, fnName) {
  const name = fnName || "encryptAndSend";

  // The generated code captures pristine references to Web Crypto and
  // encoding primitives at load time. Earlier scripts and a controlled client
  // can still replace these; this is not a browser-authentication boundary.
  return `
if (typeof crypto === "undefined" || !crypto["subtle"]) {
  throw new Error("Web Crypto requires HTTPS or localhost");
}
var _subtle = crypto["subtle"];
var _clientKeyPromise;
var _jsonStringify = JSON["stringify"];
var _TextEncoder = TextEncoder;
var _getRandomValues = crypto["getRandomValues"]["bind"](crypto);

(function() {
  var _fts = Function["prototype"]["toString"];
  function _isNative(fn) {
    return typeof fn === "function" &&
      _fts["call"](fn)["indexOf"]("[native code]") !== -1;
  }
  if (!_isNative(_jsonStringify) || !_isNative(_subtle["encrypt"]) ||
      !_isNative(_subtle["importKey"]) || !_isNative(_subtle["generateKey"]) ||
      !_isNative(_subtle["deriveBits"]) || !_isNative(_subtle["exportKey"])) {
    throw new Error("integrity");
  }
})();

async function ${name}(payloadObj, endpointUrl, vmState) {
  // The state includes runtime invariants; never coerce missing/invalid state to zero.
  if (!Number["isInteger"](vmState) || vmState !== (vmState | 0)) throw new Error("invalid execution state");
  var spkiB64 = "${serverPubKeyBase64}";
  var sessionId = "${sessionId}";

  var spkiRaw = atob(spkiB64);
  var spkiBytes = new Uint8Array(spkiRaw["length"]);
  for (var si = 0; si < spkiRaw["length"]; si++) {
    spkiBytes[si] = spkiRaw["charCodeAt"](si);
  }

  var serverPub = await _subtle["importKey"](
    "spki",
    spkiBytes["buffer"],
    { "name": "ECDH", "namedCurve": "P-256" },
    false,
    []
  );

  var clientKP = await (_clientKeyPromise || (_clientKeyPromise = _subtle["generateKey"](
    { "name": "ECDH", "namedCurve": "P-256" },
    true,
    ["deriveBits"]
  )));

  var sharedBits = await _subtle["deriveBits"](
    { "name": "ECDH", "public": serverPub },
    clientKP["privateKey"],
    256
  );

  var keyMaterial = new Uint8Array(36);
  keyMaterial["set"](new Uint8Array(sharedBits));
  new DataView(keyMaterial["buffer"])["setInt32"](32, vmState, false);
  var derivedBits = await _subtle["digest"]("SHA-256", keyMaterial);
  var aesKey = await _subtle["importKey"](
    "raw",
    derivedBits,
    { "name": "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );

  var ivBytes = _getRandomValues(new Uint8Array(12));
  var plainBytes = new _TextEncoder()["encode"](_jsonStringify(payloadObj));

  var cipherBuf = await _subtle["encrypt"](
    { "name": "AES-GCM", "iv": ivBytes },
    aesKey,
    plainBytes
  );

  var clientPubSpki = await _subtle["exportKey"]("spki", clientKP["publicKey"]);

  function toB64(arrBuf) {
    var bytes = new Uint8Array(arrBuf);
    var binStr = "";
    for (var bi = 0; bi < bytes["length"]; bi++) {
      binStr += String["fromCharCode"](bytes[bi]);
    }
    return btoa(binStr);
  }

  var wireMsg = {};
  wireMsg["cpk"] = toB64(clientPubSpki);
  wireMsg["iv"]  = toB64(ivBytes["buffer"]);
  wireMsg["ct"]  = toB64(cipherBuf);
  wireMsg["sid"] = sessionId;

  var response = await fetch(endpointUrl, {
    "method": "POST",
    "headers": { "Content-Type": "application/json" },
    "body": _jsonStringify(wireMsg)
  });
  var responseData = await response["json"]();
  if (!response["ok"]) throw new Error(responseData["error"] || "Attestation failed");
  if (responseData["rendering"]) {
    function fromB64(value) {
      var binary = atob(value);
      var outBytes = new Uint8Array(binary["length"]);
      for (var di = 0; di < binary["length"]; di++) outBytes[di] = binary["charCodeAt"](di);
      return outBytes;
    }
    var renderPlain = await _subtle["decrypt"](
      { "name": "AES-GCM", "iv": fromB64(responseData["rendering"]["iv"]) }, aesKey,
      fromB64(responseData["rendering"]["ct"]));
    responseData["rendering"] = JSON["parse"](new TextDecoder()["decode"](renderPlain));
  }
  return responseData;
}
`;
}

/* ------------------------------------------------------------------ */
/*  Server-side decryption                                             */
/* ------------------------------------------------------------------ */

/**
 * Decrypt an encrypted telemetry payload from the client.
 *
 * Wire format (all base64):
 *   { cpk: clientPublicKey(SPKI), iv: 12-byte IV, ct: AES-GCM ciphertext, sid: sessionId }
 *
 * AES-GCM ciphertext from Web Crypto includes the 16-byte auth tag
 * appended to the ciphertext.
 *
 * @param {{ cpk: string, iv: string, ct: string }} encrypted
 * @param {crypto.KeyObject} serverPrivateKey
 * @returns {Object} — the decrypted JSON payload
 */
function decryptTelemetry(encrypted, serverPrivateKey, expectedVmState) {
  validateEnvelope(encrypted);
  // Decode base64 fields.
  const clientPubDer = Buffer.from(encrypted.cpk, "base64");
  const iv           = Buffer.from(encrypted.iv, "base64");
  const ciphertext   = Buffer.from(encrypted.ct, "base64");

  // Import client's ephemeral public key.
  const clientPubKey = crypto.createPublicKey({
    key: clientPubDer,
    format: "der",
    type: "spki",
  });

  // ECDH shared secret.
  const sharedSecret = crypto.diffieHellman({
    privateKey: serverPrivateKey,
    publicKey: clientPubKey,
  });

  // Web Crypto deriveBits for P-256 returns the raw 32-byte X coordinate.
  const aesKey = deriveSessionKey(sharedSecret, expectedVmState);

  // AES-GCM: Web Crypto appends the 16-byte auth tag to the ciphertext.
  if (ciphertext.length < 16) {
    throw new Error("ciphertext too short for AES-GCM auth tag");
  }
  const authTag    = ciphertext.subarray(ciphertext.length - 16);
  const encPayload = ciphertext.subarray(0, ciphertext.length - 16);

  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(encPayload),
    decipher.final(),
  ]);

  return JSON.parse(decrypted.toString("utf-8"));
}

/* ------------------------------------------------------------------ */

function deriveSessionKey(sharedSecret, vmState) {
  if (!Number.isInteger(vmState) || vmState !== (vmState | 0)) {
    throw new Error("missing or invalid execution state");
  }
  const state = Buffer.alloc(4);
  state.writeInt32BE(vmState);
  return crypto.createHash("sha256").update(sharedSecret).update(state).digest();
}

module.exports = {
  validateEnvelope,
  deriveSessionKey,
  generateEphemeralKeyPair,
  generateClientECDHCode,
  decryptTelemetry,
};

function validateEnvelope(value) {
  if (!value || typeof value.sid !== "string" || !/^[a-f0-9]{16}$/.test(value.sid)) throw new Error("Invalid session ID");
  for (const field of ["cpk", "iv", "ct"]) {
    const text = value[field];
    if (typeof text !== "string" || text.length > 65536 || Buffer.from(text, "base64").toString("base64") !== text) throw new Error("Invalid base64 envelope");
  }
  if (Buffer.from(value.iv, "base64").length !== 12 || Buffer.from(value.ct, "base64").length < 16) throw new Error("Invalid cipher lengths");
  const key = crypto.createPublicKey({ key: Buffer.from(value.cpk, "base64"), format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails.namedCurve !== "prime256v1") throw new Error("P-256 key required");
}
