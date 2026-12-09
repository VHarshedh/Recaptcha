"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Module = require("node:module");
const EventEmitter = require("node:events");
const { encodeCBOR } = require("@levischuck/tiny-cbor");
require("@simplewebauthn/server");
const x509 = require("@peculiar/x509");
const { Passkeys } = require("./attestation/passkeys");
const { verifyHardwareAttestation } = require("./attestation/passkey_attestation");
const { verifyToken } = require("./attestation/verifier");

x509.cryptoProvider.set(crypto.webcrypto);

const b64 = (buf) => Buffer.from(buf).toString("base64url");

function createMemoryStore() {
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

function webCryptoKeyPairToP256NodePrivateKey(privateCryptoKey) {
  return crypto.createPrivateKey({ key: privateCryptoKey, format: "jwk" });
}

async function generateTestPki({ aaguidHex }) {
  const alg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const now = Date.now();
  const aaguidBuf = Buffer.from(aaguidHex.replace(/-/g, ""), "hex");
  const rootKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  const interKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  const leafKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  const rogueRootKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);
  const rogueLeafKeys = await crypto.webcrypto.subtle.generateKey(alg, true, ["sign", "verify"]);

  const rootCert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: "CN=Test Hardware Root CA, O=TestFIDO, C=US",
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    keys: rootKeys,
    extensions: [new x509.BasicConstraintsExtension(true, 1, true)],
  });

  const interCert = await x509.X509CertificateGenerator.create({
    serialNumber: "02",
    subject: "CN=Test Hardware Intermediate CA, O=TestFIDO, C=US",
    issuer: rootCert.subject,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    publicKey: interKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(true, 0, true)],
  });

  const fidoAaguidExt = new x509.Extension(
    "1.3.6.1.4.1.45724.1.1.4",
    false,
    Buffer.concat([Buffer.from([0x04, 0x10]), aaguidBuf])
  );

  const leafCert = await x509.X509CertificateGenerator.create({
    serialNumber: "03",
    subject: "CN=Hardware FIDO2 Authenticator, OU=Authenticator Attestation, O=TestFIDO, C=US",
    issuer: interCert.subject,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    publicKey: leafKeys.publicKey,
    signingKey: interKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true), fidoAaguidExt],
  });

  const rogueRootCert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "10",
    name: "CN=Rogue Untrusted Root CA, O=RogueFIDO, C=US",
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    keys: rogueRootKeys,
    extensions: [new x509.BasicConstraintsExtension(true, 1, true)],
  });

  const rogueLeafCert = await x509.X509CertificateGenerator.create({
    serialNumber: "11",
    subject: "CN=Rogue Authenticator, OU=Authenticator Attestation, O=RogueFIDO, C=US",
    issuer: rogueRootCert.subject,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    publicKey: rogueLeafKeys.publicKey,
    signingKey: rogueRootKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true), fidoAaguidExt],
  });

  const nonCaInterCert = await x509.X509CertificateGenerator.create({
    serialNumber: "21",
    subject: "CN=Misconfigured Non-CA Intermediate, O=TestFIDO, C=US",
    issuer: rootCert.subject,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    publicKey: rogueLeafKeys.publicKey,
    signingKey: rootKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true)],
  });

  const leafUnderNonCaCert = await x509.X509CertificateGenerator.create({
    serialNumber: "22",
    subject: "CN=Leaf Under Non-CA, OU=Authenticator Attestation, O=TestFIDO, C=US",
    issuer: nonCaInterCert.subject,
    notBefore: new Date(now - 60_000),
    notAfter: new Date(now + 86_400_000),
    signingAlgorithm: alg,
    publicKey: leafKeys.publicKey,
    signingKey: rogueLeafKeys.privateKey,
    extensions: [new x509.BasicConstraintsExtension(false, undefined, true), fidoAaguidExt],
  });

  const leafJwk = await crypto.webcrypto.subtle.exportKey("jwk", leafKeys.privateKey);
  const rogueLeafJwk = await crypto.webcrypto.subtle.exportKey("jwk", rogueLeafKeys.privateKey);

  return {
    rootPem: rootCert.toString("pem"),
    rootDer: Buffer.from(rootCert.rawData),
    interDer: Buffer.from(interCert.rawData),
    leafDer: Buffer.from(leafCert.rawData),
    leafPrivKey: webCryptoKeyPairToP256NodePrivateKey(leafJwk),
    rogueLeafDer: Buffer.from(rogueLeafCert.rawData),
    rogueRootDer: Buffer.from(rogueRootCert.rawData),
    rogueLeafPrivKey: webCryptoKeyPairToP256NodePrivateKey(rogueLeafJwk),
    nonCaInterDer: Buffer.from(nonCaInterCert.rawData),
    leafUnderNonCaDer: Buffer.from(leafUnderNonCaCert.rawData),
    aaguidBuf,
  };
}

async function buildRegistrationResponse(service, req, rpID, origin, {
  fmt = "packed",
  flags = 0x45, // UP(0x01) + UV(0x04) + AT(0x40); BE=0x08, BS=0x10
  aaguidBuf = Buffer.alloc(16),
  x5c = null,
  attPrivKey = null,
  selfAttest = false,
} = {}) {
  const ticket = await service.enrollmentTicket("user-hw", "Hardware User");
  const pending = await service.handle("register/options", { ticket }, req);

  const credPair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = credPair.publicKey.export({ format: "jwk" });
  const cose = encodeCBOR(new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(jwk.x, "base64url")],
    [-3, Buffer.from(jwk.y, "base64url")],
  ]));

  const credentialId = crypto.randomBytes(32);
  const idLen = Buffer.alloc(2);
  idLen.writeUInt16BE(credentialId.length);
  const rpHash = crypto.createHash("sha256").update(rpID).digest();
  const authData = Buffer.concat([rpHash, Buffer.from([flags]), Buffer.alloc(4), aaguidBuf, idLen, credentialId, Buffer.from(cose)]);
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: "webauthn.create",
    challenge: pending.options.challenge,
    origin,
  }));
  const clientDataHash = crypto.createHash("sha256").update(clientDataJSON).digest();

  let attStmt;
  if (fmt === "none") {
    attStmt = new Map();
  } else {
    const signingKey = selfAttest ? credPair.privateKey : attPrivKey;
    const sig = crypto.sign("sha256", Buffer.concat([authData, clientDataHash]), signingKey);
    attStmt = new Map([["alg", -7], ["sig", sig]]);
    if (x5c) attStmt.set("x5c", x5c);
  }

  const attestationObject = encodeCBOR(new Map([["fmt", fmt], ["attStmt", attStmt], ["authData", authData]]));
  return {
    pending,
    credPair,
    credentialId,
    rpHash,
    payload: {
      id: pending.id,
      response: {
        id: b64(credentialId),
        rawId: b64(credentialId),
        type: "public-key",
        clientExtensionResults: {},
        response: {
          clientDataJSON: b64(clientDataJSON),
          attestationObject: b64(attestationObject),
          transports: ["usb"],
        },
      },
    },
  };
}

async function runPasskeyHardwareTests() {
  const rpID = "app.test";
  const origin = "https://app.test";
  const req = { headers: { host: rpID, origin }, socket: { encrypted: true, remoteAddress: "192.0.2.1" } };

  const allowedUuid = "7a98c250-6808-11cf-b73b-00aa00b677a7";
  const otherUuid = "f8a011f3-8c0a-4d15-8006-17111f9edc7d";
  const pki = await generateTestPki({ aaguidHex: allowedUuid });

  // 1. Default constructor options preserve backwards-compatible attestationType: "none"
  const compat = new Passkeys({ store: createMemoryStore(), rpID, origin });
  const compatTicket = await compat.enrollmentTicket("u0", "Default User");
  const compatOpts = await compat.handle("register/options", { ticket: compatTicket }, req);
  assert.equal(compatOpts.options.attestation, "none");

  // 2. Constructor validation fails closed on malformed hardware options
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, requireHardwareBound: "yes" }), /configuration/);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, allowedAaguids: [] }), /configuration/);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, allowedAaguids: ["not-a-uuid"] }), /configuration/);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, trustedAttestationRootsPem: [] }), /configuration/);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, trustedAttestationRootsPem: ["not-pem"] }), /configuration/);
  assert.throws(
    () => new Passkeys({ store: createMemoryStore(), rpID, origin, requireHardwareBound: true }),
    /trustedAttestationRootsPem/
  );
  assert.throws(
    () =>
      verifyHardwareAttestation(
        { credentialDeviceType: "singleDevice", credentialBackedUp: false, fmt: "packed" },
        { requireHardwareBound: true, trustedAttestationRoots: null }
      ),
    /trustedAttestationRoots/
  );

  // 3. Hardware-bound service requests direct attestation and rejects virtual / synced / untrusted registrations
  const hwService = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    requireHardwareBound: true,
    allowedAaguids: [allowedUuid.toUpperCase()],
    trustedAttestationRootsPem: [pki.rootPem],
  });

  const ticketOpts = await hwService.enrollmentTicket("u1", "Check Options");
  const directOpts = await hwService.handle("register/options", { ticket: ticketOpts }, req);
  assert.equal(directOpts.options.attestation, "direct");

  const noneReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "none",
    aaguidBuf: pki.aaguidBuf,
  });
  await assert.rejects(() => hwService.handle("register/verify", noneReg.payload, req), /direct attestation/);

  const selfAttReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    aaguidBuf: pki.aaguidBuf,
    selfAttest: true,
  });
  await assert.rejects(() => hwService.handle("register/verify", selfAttReg.payload, req), /x5c/);

  const multiDeviceReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45 | 0x08, // BE=1 -> multiDevice
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  await assert.rejects(() => hwService.handle("register/verify", multiDeviceReg.payload, req), /Synced or backup-eligible/);

  const rogueReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.rogueLeafDer, pki.rogueRootDer],
    attPrivKey: pki.rogueLeafPrivKey,
  });
  await assert.rejects(() => hwService.handle("register/verify", rogueReg.payload, req), /trusted root/);

  const nonCaInterReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafUnderNonCaDer, pki.nonCaInterDer],
    attPrivKey: pki.leafPrivKey,
  });
  await assert.rejects(() => hwService.handle("register/verify", nonCaInterReg.payload, req), /not a CA/);

  // Unlisted AAGUID rejected even if chained to trusted root
  const hwNoAaguidPki = await generateTestPki({ aaguidHex: otherUuid });
  const otherAaguidService = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    requireHardwareBound: true,
    allowedAaguids: [allowedUuid],
    trustedAttestationRootsPem: [hwNoAaguidPki.rootPem],
  });
  const wrongAaguidReg = await buildRegistrationResponse(otherAaguidService, req, rpID, origin, {
    fmt: "packed",
    aaguidBuf: hwNoAaguidPki.aaguidBuf,
    x5c: [hwNoAaguidPki.leafDer, hwNoAaguidPki.interDer],
    attPrivKey: hwNoAaguidPki.leafPrivKey,
  });
  await assert.rejects(() => otherAaguidService.handle("register/verify", wrongAaguidReg.payload, req), /AAGUID/);

  // 4. Valid hardware-bound singleDevice registration (intermediate without root, AND full chain including root) succeeds + authenticates
  const validReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  assert.deepEqual(await hwService.handle("register/verify", validReg.payload, req), { registered: true });

  const fullChainReg = await buildRegistrationResponse(hwService, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer, pki.rootDer],
    attPrivKey: pki.leafPrivKey,
  });
  assert.deepEqual(await hwService.handle("register/verify", fullChainReg.payload, req), { registered: true });

  const authOpts = await hwService.handle("authenticate/options", { action: "login" }, req);
  const authClientData = Buffer.from(JSON.stringify({
    type: "webauthn.get",
    challenge: authOpts.options.challenge,
    origin,
  }));
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(1);
  const authData = Buffer.concat([validReg.rpHash, Buffer.from([5]), counter]);
  const authSig = crypto.sign(
    "sha256",
    Buffer.concat([authData, crypto.createHash("sha256").update(authClientData).digest()]),
    validReg.credPair.privateKey
  );
  const loginRes = await hwService.handle("authenticate/verify", {
    id: authOpts.id,
    response: {
      id: b64(validReg.credentialId),
      rawId: b64(validReg.credentialId),
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64(authClientData),
        authenticatorData: b64(authData),
        signature: b64(authSig),
      },
    },
  }, req);
  assert.equal(loginRes.status, "passed");
  assert(verifyToken(loginRes.token, { action: "login", origin, host: origin, clientIP: "192.0.2.1" }).valid);

  // 4b. SEC-2: offline certificate SHA-256 & AAGUID revocation lists
  const emptyRevService = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    revokedCertFingerprints: [],
    revokedAaguids: new Set(),
  });
  assert.equal(emptyRevService.revokedCertFingerprints, null);
  assert.equal(emptyRevService.revokedAaguids, null);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, revokedCertFingerprints: ["not-sha256"] }), /configuration/);
  assert.throws(() => new Passkeys({ store: createMemoryStore(), rpID, origin, revokedAaguids: ["not-uuid"] }), /configuration/);

  const leafFp = crypto.createHash("sha256").update(pki.leafDer).digest("hex");
  const interFp = crypto.createHash("sha256").update(pki.interDer).digest("hex");

  const revokedLeafSvc = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    requireHardwareBound: true,
    allowedAaguids: [allowedUuid],
    trustedAttestationRootsPem: [pki.rootPem],
    revokedCertFingerprints: [leafFp.toUpperCase()],
  });
  const revLeafReg = await buildRegistrationResponse(revokedLeafSvc, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  await assert.rejects(() => revokedLeafSvc.handle("register/verify", revLeafReg.payload, req), /revoked/);

  const revokedInterSvc = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    requireHardwareBound: true,
    allowedAaguids: [allowedUuid],
    trustedAttestationRootsPem: [pki.rootPem],
    revokedCertFingerprints: new Set([interFp]),
  });
  const revInterReg = await buildRegistrationResponse(revokedInterSvc, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  await assert.rejects(() => revokedInterSvc.handle("register/verify", revInterReg.payload, req), /revoked/);

  const revokedAaguidSvc = new Passkeys({
    store: createMemoryStore(),
    rpID,
    origin,
    requireHardwareBound: true,
    allowedAaguids: [allowedUuid],
    trustedAttestationRootsPem: [pki.rootPem],
    revokedAaguids: [allowedUuid.toUpperCase()],
  });
  const revAaguidReg = await buildRegistrationResponse(revokedAaguidSvc, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  await assert.rejects(() => revokedAaguidSvc.handle("register/verify", revAaguidReg.payload, req), /AAGUID has been revoked/);

  // Only revokedCertFingerprints set (without requireHardwareBound/roots): inspects x5c if present, skips fmt="none"
  const x5cOnlyReg = await buildRegistrationResponse(emptyRevService, req, rpID, origin, {
    fmt: "packed",
    flags: 0x45,
    aaguidBuf: pki.aaguidBuf,
    x5c: [pki.leafDer, pki.interDer],
    attPrivKey: pki.leafPrivKey,
  });
  assert.throws(
    () =>
      verifyHardwareAttestation(
        {
          fmt: "packed",
          aaguid: allowedUuid,
          attestationObject: Buffer.from(x5cOnlyReg.payload.response.response.attestationObject, "base64url"),
        },
        { revokedCertFingerprints: [leafFp] }
      ),
    /revoked/
  );
  verifyHardwareAttestation(
    { fmt: "none", aaguid: "00000000-0000-0000-0000-000000000000" },
    { revokedCertFingerprints: [leafFp] }
  );

  // 5. Verify createRedisDeployment forwards hardware passkey, revocations, edgeFpSecret & RedisTelemetryMonitor options
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "redis") {
      return {
        createClient() {
          return Object.assign(new EventEmitter(), {
            isOpen: false,
            async connect() { this.isOpen = true; },
            async configGet() { return { "maxmemory-policy": "noeviction" }; },
            async quit() { this.isOpen = false; },
            destroy() { this.isOpen = false; },
          });
        },
      };
    }
    return origLoad.call(this, request, parent, isMain);
  };
  const oldTrustProxy = process.env.TRUST_PROXY;
  process.env.TRUST_PROXY = "1";
  try {
    const { createRedisDeployment } = require("./attestation/deployment");
    const dep = await createRedisDeployment({
      url: "redis://127.0.0.1:6379",
      encryptionKey: crypto.randomBytes(32),
      challengeSecret: crypto.randomBytes(32),
      rpID,
      origin,
      requireHardwareBound: true,
      allowedAaguids: [allowedUuid],
      trustedAttestationRootsPem: [pki.rootPem],
      revokedCertFingerprints: [leafFp],
      revokedAaguids: [otherUuid],
      edgeFpSecret: crypto.randomBytes(32),
      tokenIssuanceAlertPerMinute: 42,
    });
    try {
      assert.equal(dep.passkeys.requireHardwareBound, true);
      assert(dep.passkeys.allowedAaguids.has(allowedUuid));
      assert.equal(dep.passkeys.trustedAttestationRoots.length, 1);
      assert(dep.passkeys.revokedCertFingerprints.has(leafFp));
      assert(dep.passkeys.revokedAaguids.has(otherUuid));
      assert.equal(dep.monitor.distributed, true);
      assert.equal(dep.monitor.issuanceLimitPerMinute, 42);
    } finally {
      await dep.close();
    }
  } finally {
    if (oldTrustProxy === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = oldTrustProxy;
    Module._load = origLoad;
  }

  console.log("Hardware-bound FIDO2/Passkeys offline x5c & AAGUID verification tests passed");
}

if (require.main === module) {
  runPasskeyHardwareTests().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}

module.exports = { runPasskeyHardwareTests };
