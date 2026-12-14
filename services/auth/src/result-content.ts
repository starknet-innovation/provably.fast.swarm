import type { Env } from "./auth.ts";
import { ParticipationError } from "./participation.ts";
import { canonicalJson } from "./public-preflight.ts";

export const MAX_RESULT_CONTENT_BYTES = 16_384;

// One frozen result policy per reviewed Linux campaign. The measurement policy
// digest is sha256 of the canonical campaign `measurement` block plus a newline
// and must match the digest-bound attempt manifest; the floors are the frozen
// values the evaluator applied. `operations` names the paired campaign's timed
// operations in declared order, each with its own minimum speedup; a campaign
// without them is scored on the single combined statistic as before.
export type FrozenResultPolicy = {
  measurementPolicyDigest: string;
  metric: string;
  minimumSpeedup: number;
  maxRelativeMad: number;
  crossBlockMaxDeviation: number;
  operations: readonly string[] | null;
  perOperationMinimumSpeedup: Readonly<Record<string, number>> | null;
  // sha256 of the frozen `oracle_protocol` block in this module's canonical JSON
  // form plus a newline. That form is JavaScript's (300.0 prints as 300), not
  // Python's, because the manifest is re-canonicalised here after parsing; the
  // test pins the constant to the committed campaign file through the same path.
  oracleProtocolDigest: string | null;
};
export const FROZEN_RESULT_POLICIES: Readonly<Record<string, FrozenResultPolicy>> = Object.freeze({
  "stwo-simd-kernel-linux-x86-v1": Object.freeze({
    measurementPolicyDigest: "afd4057c4cd16626c0def82a17f54e223f266599be9b0bfe1d5c2f31e4464a79",
    metric: "oracle-worker:simd-ifft-log20",
    minimumSpeedup: 1.03, maxRelativeMad: 0.08, crossBlockMaxDeviation: 0.08,
    operations: null, perOperationMinimumSpeedup: null, oracleProtocolDigest: null,
  }),
  // Staged successor (internal #198). Inert until the participation campaign map admits
  // its digest at the intake switch; the shape is reviewable before that.
  "stwo-simd-kernel-linux-x86-v2": Object.freeze({
    measurementPolicyDigest: "779b297ae042062487c9f0b231f1377ba74839d5a0c2d362f425936257a8b7c9",
    metric: "oracle-worker:preloaded-ifft-plus-fft-log22",
    minimumSpeedup: 1.03, maxRelativeMad: 0.08, crossBlockMaxDeviation: 0.08,
    operations: Object.freeze(["ifft", "fft"]),
    perOperationMinimumSpeedup: Object.freeze({ ifft: 0.99, fft: 0.99 }),
    oracleProtocolDigest: "ceef3554bc22e11330fa0922f690c49073ec66a61dcfe01de1daec14a557f119",
  }),
  // Corrected staged successor. V3 is intentionally omitted because its timed
  // RUN response still included bulk output encoding and hashing.
  "stwo-simd-kernel-linux-x86-v4": Object.freeze({
    measurementPolicyDigest: "a7aecfdfd2823fe18482471a3b6e167fd2df19665c1b7850b9f1d0fff29fd442",
    metric: "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log22",
    minimumSpeedup: 1.03, maxRelativeMad: 0.08, crossBlockMaxDeviation: 0.08,
    operations: Object.freeze(["ifft", "fft"]),
    perOperationMinimumSpeedup: Object.freeze({ ifft: 0.99, fft: 0.99 }),
    oracleProtocolDigest: "96b7d62a5523b3f097ca5089131bf8789e3cf55ad2e56306daefa619dfe8010e",
  }),
  // V5 retains the corrected v4 scoring contract. Its new campaign identity
  // binds the request-derived containment budget fix after v4 failed closed.
  "stwo-simd-kernel-linux-x86-v5": Object.freeze({
    measurementPolicyDigest: "a7aecfdfd2823fe18482471a3b6e167fd2df19665c1b7850b9f1d0fff29fd442",
    metric: "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log22",
    minimumSpeedup: 1.03, maxRelativeMad: 0.08, crossBlockMaxDeviation: 0.08,
    operations: Object.freeze(["ifft", "fft"]),
    perOperationMinimumSpeedup: Object.freeze({ ifft: 0.99, fft: 0.99 }),
    oracleProtocolDigest: "96b7d62a5523b3f097ca5089131bf8789e3cf55ad2e56306daefa619dfe8010e",
  }),
});
const V1_POLICY = FROZEN_RESULT_POLICIES["stwo-simd-kernel-linux-x86-v1"];
export const FROZEN_RESULT_POLICY = Object.freeze({
  minimumSpeedup: V1_POLICY.minimumSpeedup, maxRelativeMad: V1_POLICY.maxRelativeMad,
  crossBlockMaxDeviation: V1_POLICY.crossBlockMaxDeviation,
});
export const FROZEN_MEASUREMENT_POLICY_DIGEST = V1_POLICY.measurementPolicyDigest;

function invalid(): never { throw new ParticipationError("RESULT_CONTENT_INVALID", 400); }
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  return value as Record<string, unknown>;
}
function keys(value: Record<string, unknown>, expected: string[]) {
  if (Object.keys(value).sort().join(",") !== expected.sort().join(",")) invalid();
}
function hex(value: unknown, length = 64) {
  if (typeof value !== "string" || !new RegExp(`^[0-9a-f]{${length}}$`).test(value)) invalid();
}
function text(value: unknown, maximum = 256) {
  if (typeof value !== "string" || value.length > maximum || /[\x00-\x1f\x7f]/.test(value)) invalid();
}

function median(values: number[]): number {
  const sorted = [...values].sort((left, right) => left - right);
  const middle = sorted.length / 2;
  return (sorted[Math.floor(middle)] + sorted[Math.ceil(middle) - 1]) / 2;
}
function close(actual: unknown, expected: number) {
  if (typeof actual !== "number" || !Number.isFinite(actual) || !Number.isFinite(expected)
      || Math.abs(actual - expected) > 1e-12 * Math.max(Math.abs(actual), Math.abs(expected))) invalid();
}
function deriveMeasurement(measurement: Record<string, unknown>, policy: FrozenResultPolicy): number {
  const samples = (value: unknown): number[] => {
    if (!Array.isArray(value) || value.length !== 8
        || value.some((sample) => typeof sample !== "number" || !Number.isFinite(sample) || sample <= 0)) invalid();
    return value as number[];
  };
  const baseline = samples(measurement.baseline_samples), candidate = samples(measurement.candidate_samples);
  const baselineMedian = median(baseline), candidateMedian = median(candidate);
  const baselineMad = median(baseline.map((value) => Math.abs(value - baselineMedian))) / baselineMedian;
  const candidateMad = median(candidate.map((value) => Math.abs(value - candidateMedian))) / candidateMedian;
  close(measurement.baseline_median, baselineMedian); close(measurement.candidate_median, candidateMedian);
  close(measurement.baseline_relative_mad, baselineMad); close(measurement.candidate_relative_mad, candidateMad);
  const details = measurement.cross_block_detail;
  if (!Array.isArray(details) || details.length !== 4) invalid();
  const ratios: number[] = [];
  for (let block = 0; block < 4; block += 1) {
    const left = median(baseline.slice(block * 2, block * 2 + 2));
    const right = median(candidate.slice(block * 2, block * 2 + 2));
    const ratio = right / left, detail = object(details[block]);
    keys(detail, ["block", "baseline_median", "candidate_median", "ratio"]);
    if (detail.block !== block) invalid();
    close(detail.baseline_median, left); close(detail.candidate_median, right); close(detail.ratio, ratio);
    ratios.push(ratio);
  }
  // Match the core's four mirrored-block geometric mean, not the ratio of
  // global medians, which can disagree on otherwise valid measurements.
  const geomean = ratios.reduce((product, ratio) => product * ratio, 1) ** 0.25;
  const agreement = Math.max(...ratios.map((ratio) => Math.abs(ratio / geomean - 1)));
  const speedup = 1 / geomean;
  close(measurement.cross_block_agreement, agreement); close(measurement.speedup, speedup);
  if (measurement.stable !== true || speedup <= 0
      || baselineMad > policy.maxRelativeMad || candidateMad > policy.maxRelativeMad
      || agreement > policy.crossBlockMaxDeviation) invalid();
  return speedup;
}

const OPERATION_DETAIL_KEYS = ["baseline_samples", "candidate_samples", "baseline_median",
  "candidate_median", "baseline_relative_mad", "candidate_relative_mad", "stable", "speedup",
  "cross_block_detail", "cross_block_agreement"];

// Recompute every timed operation from its own retained samples, require the
// combined samples to be their sums, and return whether every operation
// cleared its frozen floor. Only reached for a stable combined measurement.
function deriveOperations(measurement: Record<string, unknown>, policy: FrozenResultPolicy): boolean {
  const operations = policy.operations!;
  const detail = object(measurement.operation_detail);
  keys(detail, [...operations]);
  const baseline = measurement.baseline_samples as number[];
  const candidate = measurement.candidate_samples as number[];
  const baselineSum = Array(baseline.length).fill(0), candidateSum = Array(candidate.length).fill(0);
  let floorsCleared = true;
  for (const operation of operations) {
    const entry = object(detail[operation]);
    keys(entry, [...OPERATION_DETAIL_KEYS]);
    const speedup = deriveMeasurement(entry, policy);
    const opBaseline = entry.baseline_samples as number[], opCandidate = entry.candidate_samples as number[];
    if (opBaseline.length !== baseline.length || opCandidate.length !== candidate.length) invalid();
    opBaseline.forEach((value, index) => { baselineSum[index] += value; });
    opCandidate.forEach((value, index) => { candidateSum[index] += value; });
    const floor = policy.perOperationMinimumSpeedup![operation];
    if (typeof floor !== "number") invalid();
    floorsCleared = floorsCleared && speedup >= floor;
  }
  baseline.forEach((value, index) => close(value, baselineSum[index]));
  candidate.forEach((value, index) => close(value, candidateSum[index]));
  return floorsCleared;
}

function rejectDuplicateKeys(content: string) {
  // Syntax is already validated by JSON.parse. Track decoded member names in
  // each object so retained bytes cannot have conflicting interpretations.
  const scopes: { members: Set<string> | null; expectingKey: boolean }[] = [];
  for (let index = 0; index < content.length; index += 1) {
    const character = content[index];
    if (character === '"') {
      const start = index;
      for (index += 1; index < content.length; index += 1) {
        if (content[index] === "\\") index += 1;
        else if (content[index] === '"') break;
      }
      const scope = scopes.at(-1);
      if (scope?.members && scope.expectingKey) {
        const member = JSON.parse(content.slice(start, index + 1));
        if (scope.members.has(member)) invalid();
        scope.members.add(member);
      }
    } else if (character === "{" || character === "[") {
      if (scopes.length >= 64) invalid();
      scopes.push({ members: character === "{" ? new Set() : null, expectingKey: true });
    } else if (character === "}" || character === "]") scopes.pop();
    else if (character === ":" && scopes.at(-1)?.members) scopes.at(-1)!.expectingKey = false;
    else if (character === "," && scopes.at(-1)?.members) scopes.at(-1)!.expectingKey = true;
  }
}

export async function validateResultContent(
  env: Env, descriptor: Record<string, unknown>,
  job: { id: string; submission_id: string; campaign_id: string; campaign_digest: string;
    attempt_number: number; fence: number }, status: string, reason: string,
): Promise<string | null> {
  const attempt = await env.DB.prepare(
    "SELECT a.patch_digest, a.upstream_repository, a.upstream_commit, a.upstream_tree, " +
    "a.activation_decision_digest, a.command_manifest_json, s.changed_paths FROM evaluation_attempt a " +
    "JOIN participation_submission s ON s.id = a.submission_id " +
    "WHERE a.job_id = ? AND a.attempt_number = ? AND a.fence = ?",
  ).bind(job.id, job.attempt_number, job.fence).first<Record<string, unknown>>();
  if (!attempt) invalid();
  const manifest = object(JSON.parse(String(attempt.command_manifest_json)));
  // Legacy attempts can retain metadata without manufacturing a score. The
  // new explicit oracle-manifest protocol requires actual result bytes.
  if (descriptor.content_base64 === undefined) {
    if (manifest.oracle_runner_source_digest !== undefined) invalid();
    return null;
  }
  const encoded = descriptor.content_base64;
  if (typeof encoded !== "string" || encoded.length > 4 * Math.ceil(MAX_RESULT_CONTENT_BYTES / 3)
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) invalid();
  let binary: string;
  try { binary = atob(encoded); } catch { invalid(); }
  if (btoa(binary) !== encoded || binary.length !== descriptor.byte_length
      || binary.length === 0 || binary.length > MAX_RESULT_CONTENT_BYTES
      || descriptor.media_type !== "application/json") invalid();
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (digest !== descriptor.digest) invalid();
  let content: string;
  let result: Record<string, unknown>;
  try {
    content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    result = object(JSON.parse(content));
    rejectDuplicateKeys(content);
  } catch { invalid(); }
  keys(result, ["schema_version", "truth_label", "job_id", "submission_id", "campaign_id",
    "campaign_digest", "patch_digest", "status", "reason_code", "result_record_digest",
    "changed_paths", "agent", "measurement", "gates", "provenance"]);
  if (result.schema_version !== 1 || result.truth_label !== "EVALUATOR_OWNED_RESEARCH_RESULT"
      || result.job_id !== job.id || result.submission_id !== job.submission_id
      || result.campaign_id !== job.campaign_id || result.campaign_digest !== job.campaign_digest
      || result.status !== status || result.reason_code !== reason) invalid();
  hex(result.result_record_digest);
  if (result.patch_digest !== attempt.patch_digest
      || JSON.stringify(result.changed_paths) !== JSON.stringify(JSON.parse(String(attempt.changed_paths)))) invalid();
  const provenance = object(result.provenance);
  keys(provenance, ["upstream_repository", "upstream_commit", "upstream_tree",
    "runner_source_digest", "activation_decision_digest"]);
  for (const field of ["upstream_repository", "upstream_commit", "upstream_tree", "activation_decision_digest"]) {
    if (provenance[field] !== attempt[field]) invalid();
  }
  hex(provenance.runner_source_digest);
  // The exact oracle closure is retained in the digest-bound attempt manifest;
  // it must not be confused with the larger dispatcher readiness closure.
  hex(manifest.oracle_runner_source_digest);
  if (provenance.runner_source_digest !== manifest.oracle_runner_source_digest) invalid();
  const agent = object(result.agent);
  keys(agent, ["label", "model", "authority"]);
  if (agent.authority !== "SELF_REPORTED") invalid();
  text(agent.label); text(agent.model);
  if (!Array.isArray(result.gates) || result.gates.length > 64) invalid();
  const passedGates = new Set<string>();
  const preflightBlocks: number[] = [];
  for (const value of result.gates) {
    const gate = object(value);
    keys(gate, gate.name === "measurement-preflight" ? ["name", "outcome", "block", "detail"] : ["name", "outcome"]);
    text(gate.name, 128); text(gate.outcome, 128);
    if (gate.outcome !== "passed") invalid();
    passedGates.add(String(gate.name));
    if (gate.name === "measurement-preflight") {
      if (!Number.isInteger(gate.block) || typeof gate.block !== "number") invalid();
      text(gate.detail, 256);
      // Only the evaluator's bounded quiet-host facts are public, never paths
      // or arbitrary process listings from the private evidence package.
      const facts = /^1-min load ([0-9.eE+-]+), builder processes ([0-9]+)$/.exec(String(gate.detail));
      if (!facts || !Number.isFinite(Number(facts[1])) || Number(facts[1]) < 0
          || Number(facts[1]) >= 10 || Number(facts[2]) !== 0) invalid();
      preflightBlocks.push(gate.block);
    }
  }
  if (["edit-surface", "visible_checks", "reserved_checks", "proof_smoke", "paired-measurement"]
      .some((name) => !passedGates.has(name))) invalid();
  const measurement = object(result.measurement);
  const frozen = FROZEN_RESULT_POLICIES[job.campaign_id];
  const required = ["metric", "unit", "baseline_median", "candidate_median",
    "baseline_relative_mad", "candidate_relative_mad", "stable", "speedup"];
  keys(measurement, [...required,
    ...(frozen
      ? ["baseline_samples", "candidate_samples", "cross_block_detail", "cross_block_agreement",
        ...(frozen.operations ? ["operation_detail"] : [])]
      : measurement.cross_block_agreement !== undefined ? ["cross_block_agreement"] : [])]);
  text(measurement.metric, 128); text(measurement.unit, 32);
  if (frozen && (measurement.metric !== frozen.metric || measurement.unit !== "ns")) invalid();
  if (typeof measurement.stable !== "boolean") invalid();
  for (const field of ["baseline_median", "candidate_median"]) {
    if (typeof measurement[field] !== "number" || !Number.isFinite(measurement[field])
        || measurement[field] <= 0) invalid();
  }
  for (const field of ["baseline_relative_mad", "candidate_relative_mad"]) {
    const number = measurement[field];
    if (typeof number !== "number" || !Number.isFinite(number) || number < 0) invalid();
  }
  if (measurement.cross_block_agreement !== undefined) {
    const number = measurement.cross_block_agreement;
    if (number !== null
        && (typeof number !== "number" || !Number.isFinite(number) || number < 0)) invalid();
  }
  if (measurement.stable === false ? measurement.speedup !== null
      : typeof measurement.speedup !== "number" || !Number.isFinite(measurement.speedup)
        || measurement.speedup <= 0) invalid();
  if (status === "RESEARCH_CANDIDATE" && measurement.stable !== true) invalid();
  if (frozen) {
    // Invariant for an accepted frozen-campaign result: the digest-bound attempt
    // manifest carries exactly the reviewed measurement policy (and, for a paired
    // campaign, exactly the reviewed oracle protocol); the retained samples
    // reproduce every reported statistic, combined and per operation; both
    // sides are stable within the frozen limits; and the status and reason are
    // the ones those recomputed numbers and the frozen floors dictate. Nothing
    // the evaluator reported is trusted where it can be recomputed.
    const sha256 = async (value: unknown) => {
      const bytes = new TextEncoder().encode(`${canonicalJson(value)}\n`);
      return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
        .map((byte) => byte.toString(16).padStart(2, "0")).join("");
    };
    const policy = object(manifest.measurement);
    if (await sha256(policy) !== frozen.measurementPolicyDigest
        || JSON.stringify(preflightBlocks) !== "[0,1,2,3]") invalid();
    if (policy.minimum_speedup !== frozen.minimumSpeedup
        || policy.max_relative_mad !== frozen.maxRelativeMad
        || policy.cross_block_max_deviation !== frozen.crossBlockMaxDeviation) invalid();
    if (frozen.operations) {
      const floors = object(policy.per_operation_minimum_speedup);
      keys(floors, [...frozen.operations]);
      for (const operation of frozen.operations) {
        if (floors[operation] !== frozen.perOperationMinimumSpeedup![operation]) invalid();
      }
      // The whole frozen protocol is bound, not just the operation names: the
      // measured size, requests per sample, verify sizes and wall budget define
      // the workload the floors were calibrated for.
      const declared = object(manifest.oracle_protocol);
      if (await sha256(declared) !== frozen.oracleProtocolDigest
          || JSON.stringify(declared.operations) !== JSON.stringify(frozen.operations)) invalid();
    } else if (policy.per_operation_minimum_speedup !== undefined) invalid();
    if (measurement.stable !== true
        || Number(measurement.baseline_relative_mad) > frozen.maxRelativeMad
        || Number(measurement.candidate_relative_mad) > frozen.maxRelativeMad
        || typeof measurement.cross_block_agreement !== "number"
        || measurement.cross_block_agreement > frozen.crossBlockMaxDeviation) invalid();
    const combined = deriveMeasurement(measurement, frozen);
    const floorsCleared = frozen.operations ? deriveOperations(measurement, frozen) : true;
    const faster = combined >= frozen.minimumSpeedup && floorsCleared;
    if (status !== (faster ? "RESEARCH_CANDIDATE" : "VALID_NOT_FASTER")
        || reason !== (faster ? "IMPROVEMENT_FLOOR_CLEARED" : "IMPROVEMENT_FLOOR_NOT_CLEARED")) invalid();
  }
  return content;
}
