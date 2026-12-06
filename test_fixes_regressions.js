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
  console.log("All targeted regression checks for Fixes 1-5 and Pass 2 hardening passed");
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
