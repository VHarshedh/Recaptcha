"use strict";
const crypto = require("node:crypto");
const webauthn = require("@simplewebauthn/server");
const { decodeClientDataJSON, decodeAttestationObject } = require("@simplewebauthn/server/helpers");
const { issueToken } = require("./token");
const { maskIP, getClientIP } = require("./ip_mask");
const { requestOrigin, requestHostOrigin, normalizeOrigin } = require("./origin");

const AAGUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_X5C_CHAIN_LENGTH = 8;

function normalizeAllowedAaguids(allowedAaguids) {
  if (allowedAaguids === null || allowedAaguids === undefined) return null;
  const list = allowedAaguids instanceof Set ? [...allowedAaguids] : allowedAaguids;
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error("Invalid passkey configuration");
  }
  const normalized = new Set();
  for (const entry of list) {
    if (typeof entry !== "string" || !AAGUID_PATTERN.test(entry)) {
      throw new Error("Invalid passkey configuration");
    }
    normalized.add(entry.toLowerCase());
  }
  return normalized;
}

function parseTrustedAttestationRoots(rootsPem) {
  if (rootsPem === null || rootsPem === undefined) return null;
  if (!Array.isArray(rootsPem) || rootsPem.length === 0) {
    throw new Error("Invalid passkey configuration");
  }
  return rootsPem.map((pem) => {
    if ((typeof pem !== "string" && !Buffer.isBuffer(pem)) || pem.length === 0) {
      throw new Error("Invalid passkey configuration");
    }
    let cert;
    try {
      cert = new crypto.X509Certificate(pem);
    } catch {
      throw new Error("Invalid passkey configuration");
    }
    if (!cert.ca) {
      throw new Error("Invalid passkey configuration");
    }
    return cert;
  });
}

function isCertTemporallyValid(cert, nowMs) {
  const validFrom = cert.validFromDate?.getTime?.();
  const validTo = cert.validToDate?.getTime?.();
  return Number.isFinite(validFrom) && Number.isFinite(validTo) && validFrom <= nowMs && nowMs <= validTo;
}

/**
 * Verify an authenticator x5c chain offline via Node X509Certificate without
 * external network calls or global @simplewebauthn SettingsService mutation.
 */
function verifyAttestationChain(x5c, trustedRoots, nowMs = Date.now()) {
  if (!Array.isArray(x5c) || x5c.length === 0 || x5c.length > MAX_X5C_CHAIN_LENGTH) {
    throw new Error("Invalid attestation certificate chain");
  }
  const certs = x5c.map((der) => {
    if (!(der instanceof Uint8Array) || der.byteLength === 0) {
      throw new Error("Invalid attestation certificate encoding");
    }
    try {
      return new crypto.X509Certificate(Buffer.from(der));
    } catch {
      throw new Error("Invalid attestation certificate X.509 payload");
    }
  });
  const uniqueRaw = new Set(certs.map((c) => c.raw.toString("hex")));
  if (uniqueRaw.size !== certs.length) {
    throw new Error("Duplicate certificate in attestation chain");
  }
  for (const cert of certs) {
    if (!isCertTemporallyValid(cert, nowMs)) {
      throw new Error("Attestation certificate expired or not yet valid");
    }
  }
  if (certs[0].ca) {
    throw new Error("Attestation leaf certificate must not be a CA");
  }
  for (let i = 0; i < certs.length - 1; i++) {
    const child = certs[i];
    const parent = certs[i + 1];
    if (!parent.ca) {
      throw new Error("Intermediate attestation certificate is not a CA");
    }
    if (!child.checkIssued(parent) || !child.verify(parent.publicKey)) {
      throw new Error("Attestation certificate chain signature invalid");
    }
  }
  if (trustedRoots !== null) {
    const validRoots = trustedRoots.filter((root) => isCertTemporallyValid(root, nowMs));
    if (validRoots.length === 0) {
      throw new Error("No valid trusted attestation root available");
    }
    const top = certs[certs.length - 1];
    const anchored = validRoots.some(
      (root) =>
        (certs.length >= 2 && top.raw.equals(root.raw)) ||
        (root.ca && top.checkIssued(root) && top.verify(root.publicKey))
    );
    if (!anchored) {
      throw new Error("Attestation certificate chain does not terminate at a trusted root");
    }
  }
}

class Passkeys {
  constructor({
    store,
    rpID,
    origin,
    rpName = "Attestation",
    actions = ["login"],
    requireHardwareBound = false,
    allowedAaguids = null,
    trustedAttestationRootsPem = null,
  }) {
    if (!store || !origin || normalizeOrigin(origin)!==origin || new URL(origin).hostname!==rpID ||
        !Array.isArray(actions) || !actions.length || actions.some(action => typeof action !== "string" || !action || action.length > 128) ||
        typeof requireHardwareBound !== "boolean")
      throw new Error("Invalid passkey configuration");
    const normalizedAaguids = normalizeAllowedAaguids(allowedAaguids);
    const parsedRoots = parseTrustedAttestationRoots(trustedAttestationRootsPem);
    const url = new URL(origin);
    const localDevelopment = process.env.NODE_ENV !== "production" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (url.protocol !== "https:" && !localDevelopment) throw new Error("Passkey origin requires HTTPS");
    Object.assign(this, {
      store,
      rpID,
      origin,
      rpName,
      actions: new Set(actions),
      requireHardwareBound,
      allowedAaguids: normalizedAaguids,
      trustedAttestationRoots: parsedRoots,
    });
    // Shared Redis may serve multiple relying parties. Scope tickets, pending
    // challenges and credentials alike; client-provided IDs cannot select scope.
    this.namespace = "passkeys:v2:" + crypto.createHash("sha256")
      .update(JSON.stringify([rpID, origin])).digest("hex") + ":";
  }
  // Trusted provisioning API only. Never expose this as an unauthenticated route.
  async enrollmentTicket(userID, userName) {
    if (typeof userID!=="string" || !userID || typeof userName!=="string" || !userName) throw new Error("User identity required");
    const ticket=crypto.randomBytes(32).toString("base64url");
    if (!await this.store.put(this.namespace+"enroll:"+ticket,{userID,userName},300000)) throw new Error("Ticket storage failed");
    return ticket;
  }
  verifyHardwareAttestation(info) {
    if (this.requireHardwareBound) {
      if (info.credentialDeviceType !== "singleDevice" || info.credentialBackedUp === true) {
        throw new Error("Synced or backup-eligible passkeys are not permitted");
      }
      if (info.fmt === "none") {
        throw new Error("Hardware-bound registration requires direct attestation");
      }
    }
    if (this.allowedAaguids !== null) {
      const normalized = typeof info.aaguid === "string" ? info.aaguid.toLowerCase() : "";
      if (!this.allowedAaguids.has(normalized)) {
        throw new Error("Authenticator AAGUID is not allowed");
      }
    }
    if (this.requireHardwareBound || this.trustedAttestationRoots !== null) {
      const decoded = decodeAttestationObject(info.attestationObject);
      const x5c = decoded?.get("attStmt")?.get("x5c");
      if (!Array.isArray(x5c) || x5c.length === 0) {
        throw new Error("Hardware-bound registration requires x5c attestation certificate chain");
      }
      verifyAttestationChain(x5c, this.trustedAttestationRoots);
    }
  }
  async handle(path, body, req) {
    if (requestOrigin(req)!==this.origin || requestHostOrigin(req)!==this.origin) throw new Error("Passkey origin mismatch");
    if (path==="register/options") {
      const user=await this.store.consume(this.namespace+"enroll:"+body.ticket);
      if (!user) throw new Error("Enrollment requires an unused provisioning ticket");
      const options=await webauthn.generateRegistrationOptions({rpName:this.rpName,rpID:this.rpID,userName:user.userName,
        userID:crypto.createHash("sha256").update(user.userID).digest(),
        attestationType: this.requireHardwareBound ? "direct" : "none",
        authenticatorSelection:{residentKey:"required",userVerification:"required"}});
      return this.challenge("register",options,{user},req);
    }
    if (path==="authenticate/options") {
      if (!this.actions.has(body.action)) throw new Error("Unsupported action");
      const options=await webauthn.generateAuthenticationOptions({rpID:this.rpID,userVerification:"required"});
      return this.challenge("authenticate",options,{action:body.action},req);
    }
    if (!["register/verify","authenticate/verify"].includes(path)) throw new Error("Unknown passkey route");
    const pending=await this.store.consume(this.namespace+"webauthn:"+body.id);
    if (!pending || pending.kind!==path.split("/")[0] || pending.ip!==getClientIP(req)) throw new Error("Invalid or consumed challenge");
    // This service supports same-origin ceremonies only. Registration and
    // authentication library defaults differ, so enforce one explicit policy.
    const encoded = body.response?.response?.clientDataJSON;
    if (typeof encoded !== "string" || encoded.length > 16384) throw new Error("Invalid client data");
    const clientData = decodeClientDataJSON(encoded);
    if (!clientData || typeof clientData !== "object" || Array.isArray(clientData)) throw new Error("Invalid client data");
    if ((clientData.crossOrigin !== undefined && clientData.crossOrigin !== false) || clientData.topOrigin !== undefined)
      throw new Error("Cross-origin passkey ceremony forbidden");
    if (pending.kind === "authenticate" && !this.actions.has(pending.action)) throw new Error("Unsupported action");
    const common={response:body.response,expectedChallenge:pending.challenge,expectedOrigin:this.origin,expectedRPID:this.rpID,requireUserVerification:true};
    if (pending.kind==="register") {
      const result=await webauthn.verifyRegistrationResponse(common);
      if (!result.verified || !result.registrationInfo) throw new Error("Registration failed");
      this.verifyHardwareAttestation(result.registrationInfo);
      const credential=result.registrationInfo.credential;
      if (!await this.store.put(this.namespace+"credential:"+credential.id,{credential,user:pending.user,revision:0},31536000000)) throw new Error("Credential already registered");
      return {registered:true};
    }
    const saved=await this.store.get(this.namespace+"credential:"+body.response?.id);
    if (!saved) throw new Error("Unknown credential");
    const result=await webauthn.verifyAuthenticationResponse({...common,credential:saved.credential});
    if (!result.verified) throw new Error("Authentication failed");
    const next={...saved,revision:saved.revision+1,credential:{...saved.credential,counter:result.authenticationInfo.newCounter}};
    if (!await this.store.update(this.namespace+"credential:"+saved.credential.id,saved,next)) throw new Error("Concurrent credential update; retry");
    if (!this.actions.has(pending.action)) throw new Error("Unsupported action");
    const ipSubnet=maskIP(getClientIP(req));
    if (ipSubnet==="unknown") throw new Error("Client IP required");
    return {status:"passed",score:0.70,...issueToken({score:0.70,action:pending.action,ipSubnet,origin:this.origin,host:this.origin})};
  }
  async challenge(kind,options,extra,req) {
    const id=crypto.randomBytes(32).toString("base64url");
    if (!await this.store.put(this.namespace+"webauthn:"+id,{...extra,kind,challenge:options.challenge,ip:getClientIP(req)},60000)) throw new Error("Challenge storage failed");
    return {id,options};
  }
}
module.exports={Passkeys};
