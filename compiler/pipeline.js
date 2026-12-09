/**
 * pipeline.js — Polymorphic Compilation Pipeline
 *
 * Orchestrates source template assembly, ECDH code generation,
 * control-flow-flattened collector codegen, string encryption,
 * identifier randomization, and dead-code injection.
 *
 * Security boundary: client telemetry, `vmState`, ECDH/AES-GCM, PoW, and the
 * visual CAPTCHA provide transport confidentiality, session binding, and bot
 * friction—not standalone human authentication. Production authorization must
 * use an independent `authorize` callback or WebAuthn Passkeys.
 */

"use strict";

const path   = require("node:path");
const crypto = require("node:crypto");

const { extractStrings, generateKey, buildStringTable,
        generateDecoderSource, replaceStrings } = require("./string_table");
const { extractIdentifiers, generateMapping, applyMapping } = require("./identifiers");
const { injectDeadCode } = require("./dead_code");
const { generateEphemeralKeyPair, generateClientECDHCode } = require("./ecdh_session");
const { invariantHash, mixRuntimeState, executionCanary, executeProgram } = require("./runtime_state");
const { ROOT_DIR, CLIENT_DIR, SOURCE_LIST, preprocess, readTemplate, clientTemplate } = require("./templates");
const { createNameGenerator, generateFlattenedMain } = require("./codegen");
const { getPowDomain, normalizePowDomain } = require("../pow/scratchpad");

/**
 * Compile a unique polymorphic client bundle.
 */
function compile(options = {}) {
  const {
    sourceDir         = ROOT_DIR,
    sourceFiles       = SOURCE_LIST,
    attestEndpoint    = "/attest",
    deadCodeBlocks    = 8,
    includeECDH       = true,
    rawSourceOverride = null,
    powChallenge      = null,
    powDifficulty     = 16,
    powDomain         = getPowDomain(),
  } = options;

  let activeChallenge = powChallenge;
  if (!activeChallenge) {
    const { generateChallenge } = require("../pow_verifier");
    activeChallenge = generateChallenge().challenge;
  }
  const activeDifficulty = Number.isInteger(powDifficulty) ? powDifficulty : 16;
  const activeDomain = normalizePowDomain(powDomain);

  const nameGen = createNameGenerator();

  let rawSource;
  if (rawSourceOverride) {
    rawSource = rawSourceOverride;
  } else {
    const modules = [];
    for (const file of sourceFiles) {
      modules.push(clientTemplate(sourceDir, file));
    }
    rawSource = modules.join("\n\n");
  }

  rawSource += "\n" + readTemplate(path.join(__dirname, "step_up.js"));

  let ecdhKeyPair = null;
  const ecdhFnName = nameGen();
  if (includeECDH) {
    ecdhKeyPair = generateEphemeralKeyPair();
    const ecdhCode = generateClientECDHCode(
      ecdhKeyPair.publicKeyBase64,
      ecdhKeyPair.id,
      ecdhFnName,
    );
    rawSource += "\n\n" + ecdhCode;
  }

  const vmSeed = crypto.randomBytes(4).readInt32BE();
  const stepConsts = Array.from({ length: 6 }, () => crypto.randomBytes(4).readInt32BE());
  const program = Array.from({ length: 6 }, () => [crypto.randomBytes(4).readInt32BE(),
    ...Array.from({ length: 12 }, (_, i) => [i % 3, crypto.randomBytes(4).readInt32BE(), crypto.randomBytes(4).readInt32BE()])]);
  const shape = invariantHash("7");
  const invariants = [invariantHash("function") ^ invariantHash("[object Navigator]"), 1, executionCanary(), shape, shape, shape];
  const expectedVmState = stepConsts.reduce((state, step, i) => mixRuntimeState(state, step, invariants[i] ^ executeProgram(program, i)), vmSeed);
  const mainNames = {
    vmState: nameGen(),
    kinRef:       nameGen(),
    powPromise:   nameGen(),
    mainFn:       nameGen(),
    actionParam:  nameGen(),
    collector:    nameGen(),
    state:        nameGen(),
    rtRef:        nameGen(),
    hwRef:        nameGen(),
    canvasProbe:  nameGen(),
    kinSnap:      nameGen(),
    powRes:       nameGen(),
    retVal:       nameGen(),
    hook:         nameGen(),
    ecdhFn:       ecdhFnName,
  };
  rawSource += "\n\n" + generateFlattenedMain(mainNames, attestEndpoint, activeChallenge, activeDifficulty, vmSeed, stepConsts, program, activeDomain);

  const strings      = extractStrings(rawSource);
  const xorKey       = generateKey(32);
  const encTable     = buildStringTable(strings, xorKey);
  const tableName    = nameGen();
  const keyVarName   = nameGen();
  const decoderName  = nameGen();
  const decoderSrc   = generateDecoderSource(tableName, keyVarName, decoderName, encTable, xorKey);
  rawSource          = replaceStrings(rawSource, strings, decoderName);

  const identifiers = extractIdentifiers(rawSource);
  const mapping     = generateMapping(identifiers);
  rawSource         = applyMapping(rawSource, mapping);

  rawSource = injectDeadCode(rawSource, deadCodeBlocks, nameGen);

  const buildId = crypto.randomBytes(8).toString("hex");
  const bundle  = `(function(){${decoderSrc}\n${rawSource}\n})();`;

  return {
    bundle,
    buildId,
    expectedVmState,
    ecdhKeyPair,
    pow: {
      challenge: activeChallenge,
      difficulty: activeDifficulty,
      domain: activeDomain,
    },
    stats: {
      runtimeProgramDigest: crypto.createHash("sha256").update(JSON.stringify(program)).digest("hex"),
      strings:     strings.length,
      identifiers: identifiers.length,
      deadBlocks:  deadCodeBlocks,
      bytes:       Buffer.byteLength(bundle, "utf-8"),
    },
  };
}

module.exports = { compile, createNameGenerator, preprocess, ROOT_DIR, CLIENT_DIR };
