"use strict";
const crypto = require("node:crypto");
const { computeScore } = require("./scorer");
const { issueToken } = require("./token");
const { maskIP, getClientIP } = require("./ip_mask");
const { extractHeaderProfile } = require("./header_check");
const { generateChallenge, verifyPoW, getPowDomain } = require("../pow_verifier");
const { decryptTelemetry, deriveSessionKey, validateEnvelope } = require("../compiler/ecdh_session");
const { generateVisual, answerHash } = require("./visual_captcha");
const { validModalKinematics } = require("./modal_kinematics");
const { emitSecurityWarning } = require("./security_log");
const { TelemetryMonitor } = require("./telemetry_monitor");
const { getPolicy } = require("./policy");

function difficultyForScore(score) {
  if (score < 0.35) return 22;
  if (score < 0.45) return 22;
  if (score < 0.55) return 20;
  return 18;
}

const binding = profile => JSON.stringify([profile.ua, profile.acceptLanguage, profile.secChUa,
  profile.secChUaPlatform, profile.secChUaMobile, profile.clientIP, profile.origin, profile.host]);
const equal = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length && crypto.timingSafeEqual(a, b);

function encryptRendering(instructions, session) {
  const publicKey = crypto.createPublicKey({ key: Buffer.from(session.clientPublicKey, "base64"), format: "der", type: "spki" });
  const secret = crypto.diffieHellman({ privateKey: session.keyPair.privateKey, publicKey });
  const key = deriveSessionKey(secret, session.expectedVmState);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(instructions)), cipher.final(), cipher.getAuthTag()]);
  return { iv: iv.toString("base64"), ct: ct.toString("base64") };
}

class AdaptiveChallenge {
  constructor(store, { secret = crypto.randomBytes(32), authorize = null, authBypass = null, allowInsecureDemo = false, visualFactory = generateVisual,
    powFactory = difficulty => ({ ...generateChallenge(), difficulty, domain: getPowDomain() }), logger = null, monitor = null } = {}) {
    if ((process.env.NODE_ENV === "production" || process.env.NODE_ENV === "staging" || allowInsecureDemo !== true) &&
        typeof authorize !== "function" && typeof authBypass !== "function")
      throw new Error("Production requires a server-side authorization policy independent of client telemetry");
    this.authorize = authorize;
    this.authBypass = authBypass;
    this.store = store;
    this.secret = secret;
    this.visualFactory = visualFactory;
    this.powFactory = powFactory;
    this.logger = typeof logger === "function" ? logger : null;
    this.monitor = monitor || new TelemetryMonitor();
  }
  async assess(telemetry, req, headerCheck, session, reputationPenalty = 0) {
    if (!telemetry || typeof telemetry.action !== "string" || !telemetry.action || telemetry.action.length > 128) throw new Error("Invalid action");
    const action = telemetry.action;
    const ipSubnet = maskIP(getClientIP(req));
    const profile = extractHeaderProfile(req);
    const origin = profile.origin;
    const host = profile.host;
    const isDemo = !(this.authorize || this.authBypass);
    // Independent auth bypass (e.g., already-verified passkey/session policy)
    // is separated from telemetry-scored attestation and adaptive step-up.
    if (this.authBypass && await this.authBypass(req, action) === true) {
      return { status: "passed", score: 0.70,
        ...issueToken({ demo: isDemo, score: 0.70, action, ipSubnet, origin, host }) };
    }
    if (this.authorize && await this.authorize(req, action) !== true)
      return { status: "failed", error: "Independent verification required" };
    const sessionAgeMs = Number.isFinite(session?.sessionAgeMs)
      ? session.sessionAgeMs
      : (Number.isFinite(session?.createdAt) ? Math.max(0, Date.now() - session.createdAt) : undefined);
    const result = computeScore(telemetry, headerCheck, { sessionAgeMs, subnet: ipSubnet, logger: this.logger });
    const rawScore = result.score;
    if (reputationPenalty > 0) {
      result.score = Math.min(0.30, Math.max(0, result.score - reputationPenalty));
      if (rawScore >= 0.70) {
        emitSecurityWarning(this.logger, "repeated_high_score_failure", {
          subnet: ipSubnet, action, rawScore, score: result.score, reputationPenalty,
        });
      }
    }
    const fp = await this.monitor.recordFingerprint(telemetry, ipSubnet);
    if (fp.repeated) {
      emitSecurityWarning(this.logger, "repeated_telemetry_fingerprint", {
        subnet: ipSubnet,
        fingerprint: fp.digest,
        uniqueSubnets: fp.uniqueSubnets,
        count: fp.count,
        windowMs: this.monitor.windowMs,
      });
      result.score = Math.min(result.score, 0.65, Math.max(0, result.score - 0.25));
    }
    const thresholds = getPolicy().thresholds;
    if (result.score >= thresholds.passScore) return { status: "passed", ...(isDemo ? { demo: true } : {}), ...result, ...issueToken({ demo: isDemo, score: result.score, action, ipSubnet, origin, host }) };
    const challengeId = crypto.randomBytes(16).toString("hex");
    const status = result.score < thresholds.visualStepUpScore ? "step_up_visual" : "step_up_pow";
    const pow = this.powFactory(reputationPenalty > 0 ? 22 : difficultyForScore(result.score));
    const expiresAt = Date.now() + 60_000;
    const claims = { sessionId: session.sessionId, challengeId, status, action, ipSubnet, origin, host,
      binding: binding(profile), score: result.score, expiresAt, pow };
    const encoded = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const signature = crypto.createHmac("sha256", this.secret).update(encoded).digest("base64url");
    const challengeToken = encoded + "." + signature;
    const visual = status === "step_up_visual" ? this.visualFactory(this.secret, challengeId) : null;
    if (!await this.store.set(session.sessionId, { ...session, claims, challengeToken,
      answerHash: visual?.answerHash, headerProfile: profile })) throw new Error("challenge capacity reached");
    return { status, score: result.score, sessionId: session.sessionId, challengeId, expiresAt,
      pow, challengeToken, ...(visual ? { rendering: encryptRendering(require("./raster").rasterize(visual.instructions), session) } : {}) };
  }
  // Consume before decryption or validation: any attempt burns this challenge.
  async verify(envelope, req) {
    const subnet = maskIP(getClientIP(req));
    try {
      validateEnvelope(envelope);
      const entry = await this.store.consume(envelope.sid);
      if (!entry) throw new Error("unknown, expired, or consumed challenge");
      const { claims } = entry;
      if (!claims || Date.now() >= claims.expiresAt || binding(extractHeaderProfile(req)) !== claims.binding)
        throw new Error("challenge expired or request binding mismatch");
      if (envelope.cpk !== entry.clientPublicKey) throw new Error("client key mismatch");
      const data = decryptTelemetry(envelope, entry.keyPair.privateKey, entry.expectedVmState);
      if (data?.sessionId !== claims.sessionId || data?.challengeId !== claims.challengeId || typeof data.challengeToken !== "string")
        throw new Error("challenge binding mismatch");
      const parts = data.challengeToken.split(".");
      if (parts.length !== 2 || data.challengeToken !== entry.challengeToken ||
          !equal(Buffer.from(parts[1], "base64url"), crypto.createHmac("sha256", this.secret).update(parts[0]).digest()))
        throw new Error("invalid challenge signature");
      // Difficulty, timestamps, score and action always come from server state.
      if (!verifyPoW({ ...claims.pow, domain: claims.pow?.domain || getPowDomain(), nonce: data.powSolution?.nonce, maxAgeMs: 60_000 }).valid)
        throw new Error("invalid challenge work");
      if (claims.status === "step_up_visual") {
        if (!validModalKinematics(data.modalKinematics)) throw new Error("invalid modal kinematics");
        if (typeof data.answer !== "string" || !/^[A-Za-z2-9]{6}$/.test(data.answer) ||
            !equal(answerHash(this.secret, data.answer, claims.challengeId), entry.answerHash))
          throw new Error("invalid visual answer");
      }
      if (this.authorize && (!this.authBypass || await this.authBypass(req, claims.action) !== true) &&
          await this.authorize(req, claims.action) !== true)
        throw new Error("Independent verification required");
      // A step-up is a policy override, not evidence that passive telemetry improved.
      const isDemo = !(this.authorize || this.authBypass);
      return { status: "passed", ...(isDemo ? { demo: true } : {}), passiveScore: claims.score, score: 0.70,
        ...issueToken({ demo: isDemo, score: 0.70, action: claims.action, ipSubnet: claims.ipSubnet, origin: claims.origin, host: claims.host }) };
    } catch (err) {
      emitSecurityWarning(this.logger, "challenge_verification_failed", {
        subnet, reason: err?.message || "challenge_failed",
      });
      throw err;
    }
  }
}

module.exports = { AdaptiveChallenge, difficultyForScore, validModalKinematics };
