"use strict";

const { testFix1ModalUxAndMonotonicity } = require("./tests/fix1_modal_ux");
const { testFix2AuthorizeDeploymentCliAndExports } = require("./tests/fix2_auth_exports");
const { testFix3HttpIntranetAndHeaders } = require("./tests/fix3_intranet_headers");
const { testFix4ThreeLayerTemporalCaptcha } = require("./tests/fix4_visual_captcha");
const { testFix5RuntimeScoringNodeBudgetAndVmState } = require("./tests/fix5_runtime_vmstate");
const {
  testPass2WorkerPool,
  testPass2RateLimiterCleanEviction,
  testPass2SessionStoreSubnetAndToctou,
  testPass2RedisRateLimiterParity,
  testPass2DeduplicatedCanonicalsAndShims,
} = require("./tests/pass2_hardening");
const {
  testDemoTokenBoundary,
  testIPv6SubnetRateLimiting,
  testCrossOriginCollectorRefererFlow,
  testHttpHardeningTimeouts413HeadersAndPasskeys,
} = require("./tests/p0_hardening");
const {
  testP1ProbeCoverageAndHardwareValidation,
  testP1WallClockTimelineAndSimForgedProfile,
  testP1MobileImeVisualCaptchaFlow,
} = require("./tests/p1_hardening");
const {
  testP2RedisClusterTagsAndReservations,
  testP2DeploymentReconnectAndErrorLogging,
  testP2DocsAndPackagingHygiene,
} = require("./tests/p2_hardening");
const {
  testP3ProductionBoundaryRejectsAdaptedPayload,
  testP3TimelinePlatformAndStubFonts,
  testP3RepeatedFingerprintAndIssuanceBurst,
} = require("./tests/p3_adapted_regressions");
const { testEdgeFingerprintHardening } = require("./tests/edge_fingerprint_hardening");
const { testSecHardening } = require("./tests/sec_hardening");
const { testDepHardening } = require("./tests/dep_hardening");
const { testPublicConfigHardening } = require("./tests/public_config_hardening");
const { runPasskeyHardwareTests } = require("./test_passkey_hardware");

async function main() {
  await testFix1ModalUxAndMonotonicity();
  await testFix2AuthorizeDeploymentCliAndExports();
  testFix3HttpIntranetAndHeaders();
  await testFix4ThreeLayerTemporalCaptcha();
  await testFix5RuntimeScoringNodeBudgetAndVmState();
  await testPass2WorkerPool();
  testPass2RateLimiterCleanEviction();
  await testPass2SessionStoreSubnetAndToctou();
  await testPass2RedisRateLimiterParity();
  testPass2DeduplicatedCanonicalsAndShims();
  await testDemoTokenBoundary();
  await testIPv6SubnetRateLimiting();
  await testCrossOriginCollectorRefererFlow();
  await testHttpHardeningTimeouts413HeadersAndPasskeys();
  await testP1ProbeCoverageAndHardwareValidation();
  await testP1WallClockTimelineAndSimForgedProfile();
  await testP1MobileImeVisualCaptchaFlow();
  await testP2RedisClusterTagsAndReservations();
  await testP2DeploymentReconnectAndErrorLogging();
  testP2DocsAndPackagingHygiene();
  await testP3ProductionBoundaryRejectsAdaptedPayload();
  testP3TimelinePlatformAndStubFonts();
  await testP3RepeatedFingerprintAndIssuanceBurst();
  await testEdgeFingerprintHardening();
  await testSecHardening();
  await testDepHardening();
  await testPublicConfigHardening();
  await runPasskeyHardwareTests();
  console.log("All targeted regression checks for Fixes 1-5, Pass 2, and P0-P3 hardening passed");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
