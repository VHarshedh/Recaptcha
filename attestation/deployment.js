"use strict";
const { emitSecurityWarning } = require("./security_log");
const { parsePositiveIntEnv } = require("./http_utils");

async function createRedisDeployment({url=process.env.REDIS_URL,encryptionKey,challengeSecret,rpID,origin,allowedOrigins=[],authorize=null,authBypass=null,logger=null,requireHardwareBound=false,allowedAaguids=null,trustedAttestationRootsPem=null,revokedCertFingerprints=null,revokedAaguids=null,edgeFpSecret=undefined,tokenIssuanceAlertPerMinute=parsePositiveIntEnv("ATTESTATION_ISSUANCE_ALERT_PER_MIN", 100),sessionMaxPerSubnet=parsePositiveIntEnv("SESSION_MAX_PER_SUBNET", 15),rateLimitMaxReq=parsePositiveIntEnv("RATE_LIMIT_MAX_REQ", 30),rateLimitWindowMs=parsePositiveIntEnv("RATE_LIMIT_WINDOW_MS", 60_000),attestEndpoint=process.env.ATTEST_ENDPOINT || "/attest"}={}) {
  if (!url || !Buffer.isBuffer(challengeSecret) || challengeSecret.length!==32) throw new Error("Redis URL and shared 32-byte challenge secret required");
  if (!Buffer.isBuffer(encryptionKey) || encryptionKey.length !== 32 || require("./origin").normalizeOrigin(origin) !== origin || !origin || new URL(origin).hostname !== rpID) throw new Error("Invalid deployment configuration");
  const {createClient}=require("redis");
  const client=createClient({url,disableOfflineQueue:true,socket:{connectTimeout:5000,reconnectStrategy:(retries)=>Math.min((retries+1)*100,3000)}});
  client.on("error",(err)=>{emitSecurityWarning(logger,"redis_client_error",{reason:err?.code||err?.message||"redis_error"});});
  try {
  await client.connect();
  const policy=await client.configGet("maxmemory-policy");
  if (policy["maxmemory-policy"]!=="noeviction") { await client.quit(); throw new Error("Redis noeviction policy required for replay protection"); }
  const {RedisState}=require("./redis_state"),{RedisSessions,RedisRateLimiter,RedisTelemetryMonitor}=require("./redis_adapters");
  const state=new RedisState(client,{encryptionKey});
  const {Passkeys}=require("./passkeys"),{AdaptiveChallenge}=require("./adaptive_challenge");
  const passkeys=new Passkeys({store:state,rpID,origin,requireHardwareBound,allowedAaguids,trustedAttestationRootsPem,revokedCertFingerprints,revokedAaguids});
  const sessions=new RedisSessions(state,{maxPerIP:sessionMaxPerSubnet});
  const challengeSessions=new RedisSessions(state,{namespace:"challenges",ttl:60000,maxPerIP:sessionMaxPerSubnet});
  const rateLimiter=new RedisRateLimiter(state,{maxRequests:rateLimitMaxReq,windowMs:rateLimitWindowMs});
  const monitor=new RedisTelemetryMonitor(state,{issuanceLimitPerMinute:tokenIssuanceAlertPerMinute});
  const adaptiveOpts={secret:challengeSecret,monitor};
  if (typeof logger==="function") adaptiveOpts.logger=logger;
  if (typeof authorize==="function") adaptiveOpts.authorize=authorize;
  if (typeof authBypass==="function") adaptiveOpts.authBypass=authBypass;
  if (typeof adaptiveOpts.authorize!=="function" && typeof adaptiveOpts.authBypass!=="function") adaptiveOpts.authorize=()=>false;
  const adaptive=new AdaptiveChallenge(challengeSessions,adaptiveOpts);
  const server=require("./server").createServer({sessionStore:sessions,adaptive,rateLimiter,passkeys,allowedOrigins,logger,edgeFpSecret,monitor,tokenIssuanceAlertPerMinute,attestEndpoint});
  return {server,passkeys,nonceStore:state,monitor,close:async()=>{await new Promise(resolve=>server.close(resolve));await client.quit();}};
  } catch (error) { if (client.isOpen) client.destroy(); throw error; }
}
module.exports={createRedisDeployment};
