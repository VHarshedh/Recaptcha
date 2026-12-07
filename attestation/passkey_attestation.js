/**
 * passkey_attestation.js — Offline Hardware-Bound WebAuthn Attestation Verifier
 *
 * Enforces hardware-bound device type, AAGUID allowlists, and offline x5c PKI
 * certificate chain validation via Node's `crypto.X509Certificate` without
 * outbound CRL/MDS network requests or global SettingsService state mutation.
 */

"use strict";

const crypto = require("node:crypto");
const { decodeAttestationObject } = require("@simplewebauthn/server/helpers");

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
 * Verify an authenticator x5c chain offline via Node X509Certificate.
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

/**
 * Enforce configured hardware-bound device flags, AAGUID allowlist, and x5c root policy.
 */
function verifyHardwareAttestation(
  info,
  { requireHardwareBound = false, allowedAaguids = null, trustedAttestationRoots = null } = {}
) {
  if (requireHardwareBound) {
    if (trustedAttestationRoots === null) {
      throw new Error("Hardware-bound registration requires trustedAttestationRoots");
    }
    if (info.credentialDeviceType !== "singleDevice" || info.credentialBackedUp === true) {
      throw new Error("Synced or backup-eligible passkeys are not permitted");
    }
    if (info.fmt === "none") {
      throw new Error("Hardware-bound registration requires direct attestation");
    }
  }
  if (allowedAaguids !== null) {
    const normalized = typeof info.aaguid === "string" ? info.aaguid.toLowerCase() : "";
    if (!allowedAaguids.has(normalized)) {
      throw new Error("Authenticator AAGUID is not allowed");
    }
  }
  if (requireHardwareBound || trustedAttestationRoots !== null) {
    const decoded = decodeAttestationObject(info.attestationObject);
    const x5c = decoded?.get("attStmt")?.get("x5c");
    if (!Array.isArray(x5c) || x5c.length === 0) {
      throw new Error("Hardware-bound registration requires x5c attestation certificate chain");
    }
    verifyAttestationChain(x5c, trustedAttestationRoots);
  }
}

module.exports = {
  normalizeAllowedAaguids,
  parseTrustedAttestationRoots,
  verifyAttestationChain,
  verifyHardwareAttestation,
};
