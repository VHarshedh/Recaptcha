"use strict";

const crypto = require("node:crypto");
const {
  invariantHash,
  mixRuntimeState,
  executionCanary,
  executeProgram,
  telemetryShape,
} = require("./runtime_state");

function createNameGenerator() {
  const used = new Set();
  const FIRST = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$";
  const REST  = FIRST + "0123456789";
  return function nameGen() {
    let name;
    do {
      const len = 6 + crypto.randomInt(7); // 6–12 chars
      name = FIRST[crypto.randomInt(FIRST.length)];
      for (let i = 1; i < len; i++) name += REST[crypto.randomInt(REST.length)];
    } while (used.has(name));
    used.add(name);
    return name;
  };
}

/**
 * Generate the main collector function with a switch-dispatch control
 * flow (flattened). All property accesses use bracket notation.
 */
function generateFlattenedMain(names, endpoint, powChallenge, powDifficulty, vmSeed, stepConsts, program, powDomain = "cache64-v1") {
  const caseValues = [];
  for (let i = 0; i < 8; i++) caseValues.push(crypto.randomInt(10, 9999));
  const caseSet = new Set(caseValues);
  while (caseSet.size < 8) caseSet.add(crypto.randomInt(10, 9999));
  const cv = Array.from(caseSet);

  const SENTINEL = crypto.randomInt(10000, 99999);

  const slots = [vmSeed, ...stepConsts].map(value => {
    const a = crypto.randomBytes(4).readInt32BE(), b = crypto.randomBytes(4).readInt32BE() | 1;
    const c = (Math.imul(a, b) ^ value) | 0;
    return '(function(a){return function(b){return function(){return Math["imul"](a,b)^(' + c + ');};}(' + b + ');}(' + a + '))';
  });
  return `
var stateSlots = [${slots.join(",")}];
var challengeProgram = ${JSON.stringify(program)};
${executeProgram.toString()}
${telemetryShape.toString()}
${invariantHash.toString()}
${mixRuntimeState.toString()}
${executionCanary.toString()}
var ${names.kinRef} = Kinematics;
if (${names.kinRef} && typeof ${names.kinRef}["start"] === "function") {
  ${names.kinRef}["start"]();
}

var ${names.powPromise} = solvePoW({
  "challenge": "${powChallenge}",
  "difficulty": ${powDifficulty},
  "domain": "${powDomain}"
});

async function ${names.mainFn}(${names.actionParam}) {
  var ${names.collector} = {};
  var ${names.vmState} = stateSlots[0]();
  var ${names.state} = ${cv[0]};
  var ${names.retVal} = null;
  while (${names.state} !== ${SENTINEL}) {
    switch (${names.state}) {
      case ${cv[0]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[1](), (invariantHash(typeof RuntimeIntegrity["collect"]) ^ invariantHash(Object["prototype"]["toString"]["call"](window["navigator"]))) ^ executeProgram(challengeProgram, 0));
        var ${names.rtRef} = RuntimeIntegrity;
        ${names.collector}["runtime"] = (${names.rtRef} && typeof ${names.rtRef}["collect"] === "function") ? ${names.rtRef}["collect"]() : {};
        ${names.state} = ${cv[1]};
        break;
      case ${cv[1]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[2](), ((Function["prototype"]["toString"]["call"](Function["prototype"]["toString"])["includes"]("[native code]") ? 1 : 0)) ^ executeProgram(challengeProgram, 1));
        var ${names.hwRef} = HardwareConsistency;
        ${names.collector}["hardware"] = (${names.hwRef} && typeof ${names.hwRef}["collect"] === "function") ? await ${names.hwRef}["collect"]() : {};
        if (${names.collector}["hardware"] && typeof ${names.collector}["hardware"] === "object" && typeof document !== "undefined" && typeof document["createElement"] === "function") {
          var ${names.canvasProbe} = document["createElement"]("canvas");
          ${names.collector}["hardware"]["canvas2d"] = Boolean(${names.canvasProbe} && typeof ${names.canvasProbe}["getContext"] === "function" && ${names.canvasProbe}["getContext"]("2d"));
        }
        ${names.state} = ${cv[2]};
        break;
      case ${cv[2]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[3](), executionCanary() ^ executeProgram(challengeProgram, 2));
        var ${names.kinSnap} = Kinematics;
        ${names.collector}["kinematics"] = (${names.kinSnap} && typeof ${names.kinSnap}["getBiometricVector"] === "function") ? ${names.kinSnap}["getBiometricVector"]() : {};
        ${names.state} = ${cv[3]};
        break;
      case ${cv[3]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[4](), (invariantHash(String(telemetryShape(${names.collector})))) ^ executeProgram(challengeProgram, 3));
        ${names.collector}["action"] = (typeof ${names.actionParam} === "string" && ${names.actionParam}["length"] > 0)
          ? ${names.actionParam}
          : ((typeof document !== "undefined" && document["body"])
              ? (document["body"]["getAttribute"]("data-action") || "pageview")
              : "pageview");
        ${names.state} = ${cv[4]};
        break;
      case ${cv[4]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[5](), (invariantHash(String(telemetryShape(${names.collector})))) ^ executeProgram(challengeProgram, 4));
        try {
          var ${names.powRes} = await ${names.powPromise};
          ${names.collector}["pow"] = {
            "challenge": "${powChallenge}",
            "nonce": ${names.powRes}["nonce"],
            "hash": ${names.powRes}["hash"],
            "durationMs": ${names.powRes}["durationMs"]
          };
        } catch (powErr) {
          ${names.collector}["pow"] = {
            "challenge": "${powChallenge}",
            "nonce": -1
          };
        }
        ${names.state} = ${cv[5]};
        break;
      case ${cv[5]}:
        ${names.vmState} = mixRuntimeState(${names.vmState}, stateSlots[6](), (invariantHash(String(telemetryShape(${names.collector})))) ^ executeProgram(challengeProgram, 5));
        ${names.retVal} = await ${names.ecdhFn}(${names.collector}, "${endpoint}", ${names.vmState});
        ${names.state} = ${SENTINEL};
        break;
      default:
        ${names.state} = ${SENTINEL};
        break;
    }
  }
  return completeAttestation(${names.retVal}, function(stepPayload) {
    return ${names.ecdhFn}(stepPayload, "${endpoint}/verify-challenge", ${names.vmState});
  });
}

var ${names.hook} = {};
${names.hook}["execute"] = ${names.mainFn};
(typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : this))["__attestation"] = ${names.hook};
`;
}

module.exports = { createNameGenerator, generateFlattenedMain };
