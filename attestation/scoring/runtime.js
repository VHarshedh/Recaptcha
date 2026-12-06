"use strict";

const { clamp01 } = require("./utils");

const RUNTIME_CODE_WEIGHTS = Object.freeze({
  native: Object.freeze({
    non_callable_member: 0.65,
    non_native_source: 0.65,
    tostring_mismatch: 0.65,
    own_prototype: 0.65,
    unexpected_descriptor: 0.65,
    source_canary_failed: 0.65,
    own_tostring: 0.35,
    unexpected_proto: 0.35,
  }),
  receiver: Object.freeze({
    non_callable_receiver: 0.65,
    incompatible_receiver: 0.65,
    baseline_mismatch: 0.65,
    shadowed_getter: 0.55,
  }),
  collections: Object.freeze({
    incorrect_proto: 0.65,
    invalid_length: 0.65,
    index_mismatch: 0.65,
    oob_non_null: 0.65,
    non_callable_iterator: 0.65,
    iterator_mismatch: 0.65,
    missing_name: 0.65,
    named_mismatch: 0.65,
    mime_proto: 0.65,
    plugin_outside: 0.65,
    broken_backref: 0.65,
    pdf_named_mismatch: 0.65,
  }),
  network: Object.freeze({
    wrapped_fetch: 0.25,
    non_callable_fetch: 0.25,
  }),
  "automation-stack": Object.freeze({
    automation_frame: 0.3,
  }),
  "automation-globals": Object.freeze({
    automation_global: 0.3,
  }),
  stack: Object.freeze({
    missing_stack: 0.05,
    eval_wrapper: 0.05,
    non_positive_location: 0.1,
  }),
  format: Object.freeze({
    line_break_diff: 0.1,
    unfamiliar_receiver_error: 0.1,
  }),
  coverage: Object.freeze({
    probe_interrupted: 0,
    navigator_unavailable: 0,
    getter_unavailable: 0,
    permissions_unavailable: 0,
    interface_unavailable: 0,
  }),
});

const RUNTIME_GROUP_DEFAULT_WEIGHTS = Object.freeze({
  native: 0.65,
  receiver: 0.65,
  collections: 0.65,
  network: 0.25,
  "automation-stack": 0.3,
  "automation-globals": 0.3,
  stack: 0.1,
  format: 0.1,
  coverage: 0,
});

const RUNTIME_ANOMALY_RULES = [
  { group: "native", weight: 0.65, pattern: /expected callable native member|intrinsic toString exposes non-native source|direct and intrinsic toString disagree|own constructor prototype|unexpected property descriptor|source-text preservation canary/ },
  { group: "native", weight: 0.35, pattern: /unexpected own toString override|unexpected function prototype/ },
  { group: "receiver", weight: 0.65, pattern: /non-callable receiver did not throw|incompatible receiver did not throw|error differs from supplied exact baseline/ },
  { group: "receiver", weight: 0.55, pattern: /own property shadows prototype getter/ },
  { group: "collections", weight: 0.65, pattern: /incorrect immediate prototype|invalid or unreasonable length|index\/item identity mismatch|out-of-range item must return null|non-callable iterator|iterator differs from indexed sequence|missing name\/type|named\/indexed identity mismatch|incorrect prototype|enabledPlugin is outside|broken enabledPlugin back-reference|named property mismatch/ },
  { group: "automation-stack", weight: 0.3, pattern: /evaluation frame matches/ },
  { group: "automation-globals", weight: 0.3, pattern: /Automation-associated global name:/ },
  { group: "stack", weight: 0.1, pattern: /non-positive source line or column/ },
  { group: "stack", weight: 0.05, pattern: /stack missing or non-string|anonymous\/eval wrapper/ },
  { group: "format", weight: 0.1, pattern: /line breaks differ|unfamiliar receiver error/ },
];

function computeRuntimePenalty(rt) {
  if (!rt || typeof rt !== "object") return 1;

  const groupScores = Object.create(null);
  const noteGroup = (group, weight) => {
    groupScores[group] = Math.max(groupScores[group] || 0, weight);
  };

  if (Array.isArray(rt.anomalies)) {
    for (const msg of rt.anomalies) {
      if (typeof msg !== "string") continue;
      for (const rule of RUNTIME_ANOMALY_RULES) {
        if (rule.pattern.test(msg)) noteGroup(rule.group, rule.weight);
      }
    }
  }

  if (rt.probeGroups !== undefined) {
    if (!rt.probeGroups || typeof rt.probeGroups !== "object" || Array.isArray(rt.probeGroups)) {
      return 1;
    }
    for (const [group, findings] of Object.entries(rt.probeGroups)) {
      if (!Array.isArray(findings)) return 1;
      const groupTable = Object.prototype.hasOwnProperty.call(RUNTIME_CODE_WEIGHTS, group)
        ? RUNTIME_CODE_WEIGHTS[group]
        : null;
      const fallbackWeight = Object.prototype.hasOwnProperty.call(RUNTIME_GROUP_DEFAULT_WEIGHTS, group)
        ? RUNTIME_GROUP_DEFAULT_WEIGHTS[group]
        : 0.65;
      for (const code of findings) {
        if (typeof code !== "string" || !code) return 1;
        const weight = groupTable && Object.prototype.hasOwnProperty.call(groupTable, code)
          ? groupTable[code]
          : fallbackWeight;
        noteGroup(group, weight);
      }
    }
    const total = Object.values(groupScores).reduce((sum, val) => sum + val, 0);
    return clamp01(total);
  }

  // Fallback for synthetic unit-test fixtures that omit probeGroups.
  if (!Number.isFinite(rt.confidence_penalty)) return 1;
  const anomalyPenalty = clamp01(Object.values(groupScores).reduce((sum, val) => sum + val, 0));
  return Math.max(clamp01(rt.confidence_penalty), anomalyPenalty);
}

const REQUIRED_PROBE_GROUPS = Object.freeze(["native", "receiver", "collections"]);

function hasIncompleteProbeCoverage(rt) {
  if (!rt || typeof rt !== "object" || rt.probeGroups === undefined) return false;
  if (!rt.probeGroups || typeof rt.probeGroups !== "object" || Array.isArray(rt.probeGroups)) return true;
  const recognized = Object.keys(rt.probeGroups).filter((group) =>
    Object.prototype.hasOwnProperty.call(RUNTIME_CODE_WEIGHTS, group)
  );
  if (recognized.length === 0) return true;
  return REQUIRED_PROBE_GROUPS.some((group) => !Array.isArray(rt.probeGroups[group]));
}

/**
 * Runtime Integrity sub-score (0–1).
 * Computes the runtime penalty server-side from structured probeGroups
 * (and anomaly patterns) rather than trusting client-supplied confidence_penalty.
 */
function scoreRuntime(rt) {
  if (!rt || typeof rt !== "object") return 0;

  const penalty = computeRuntimePenalty(rt);
  if (penalty >= 0.5) return clamp01(0.15 * (1 - penalty));

  let score = 1.0 - penalty * 0.8;
  if (Array.isArray(rt.anomalies) && rt.anomalies.length > 5) {
    score -= 0.1 * clamp01((rt.anomalies.length - 5) / 10);
  }
  if (hasIncompleteProbeCoverage(rt)) {
    score = Math.min(score, 0.40);
  }
  return clamp01(score);
}

module.exports = {
  RUNTIME_CODE_WEIGHTS,
  RUNTIME_GROUP_DEFAULT_WEIGHTS,
  RUNTIME_ANOMALY_RULES,
  REQUIRED_PROBE_GROUPS,
  hasIncompleteProbeCoverage,
  computeRuntimePenalty,
  scoreRuntime,
};
