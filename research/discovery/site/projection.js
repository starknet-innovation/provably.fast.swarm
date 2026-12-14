"use strict";

(function exposeProjectionValidator(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastProjection = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  // v2 record types and DISCUSSES pass through (RESEARCH_GRAPH_V2.md).
  const nodeTypes = new Set(["HUMAN_SEED", "HUMAN_INTERVENTION", "LEAD", "EXPERIMENT", "REPRODUCTION", "FINALIST_HANDOFF", "MEMORY_CAPSULE", "SOURCE", "DISCUSSION_THREAD", "DISCUSSION_OUTCOME", "DISCUSSION_REPLY"]);
  const edgeTypes = new Set(["DERIVED_FROM", "TESTS", "SUPPORTS", "REFUTES", "REPRODUCES", "COMBINES", "INFORMED_BY", "DISCUSSES"]);
  const roles = new Set(["HUMAN", "SEEDED_EXPLORER", "OPEN_EXPLORER", "BLIND_EXPLORER", "ADVERSARIAL_FALSIFIER", "REPRODUCER", "SYNTHESIZER"]);
  const statuses = new Set(["RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"]);
  const evidenceClasses = new Set(["NO_RESEARCH_GRAPH", "UNMEASURED_RESEARCH_GRAPH", "DEMONSTRATION_FIXTURE", "RETAINED_RESEARCH_GRAPH"]);
  const attemptEvidenceClasses = new Set(["MEASURED_ATTEMPT", "DEMONSTRATION_FIXTURE"]);
  const researchCandidateReasons = new Set(["IMPROVEMENT_FLOOR_CLEARED"]);
  const validNotFasterReasons = new Set(["IMPROVEMENT_FLOOR_NOT_CLEARED"]);
  const rejectedReasons = new Set(["PATCH_APPLY_FAILED", "EDIT_SURFACE_VIOLATION", "EVALUATION_SOURCE_MUTATED", "CANDIDATE_EXECUTION_FAILED", "VISIBLE_CHECKS_FAILED", "RESERVED_CHECKS_FAILED", "PROOF_SMOKE_FAILED"]);
  const infrastructureReasons = new Set(["ATTEMPT_NOT_COMPLETED", "CHECK_RESOURCE_LIMIT", "CHECK_TOOL_FAILURE", "CHECK_INFRASTRUCTURE_FAILURE", "UNSTABLE_MEASUREMENT", "RUNNER_FAILED", "UNEXPECTED_RUNNER_FAILURE", "RUNNER_IDENTITY_CHANGED", "TOOL_IDENTITY_CHANGED", "INSUFFICIENT_DISK"]);
  const profileRunnerFiles = ["pvfast_lab/__init__.py", "pvfast_lab/__main__.py", "pvfast_lab/cli.py", "pvfast_lab/core.py", "scripts/criterion_metric.py", "scripts/lab.py", "scripts/profile_upstream.py"];
  const profileMatrix = [
    ["simd_ifft_2_20", "fft", "iffts/simd ifft/20", "iffts/simd ifft/20"],
    ["quotient_accumulation", "fri_quotients", "accumulate_numerators", "accumulate_numerators"],
    ["simd_merkle", "merkle", "simd merkle", "simd merkle"],
  ];
  const profileToolNames = ["cargo", "cargo_proxy", "python", "rustc"];
  const expectedProjectionDigest = "a664a54e120678dc1603adaadb136ae553beb66439e88acfae25a10d2ac65247";
  const recordIdPattern = /^rgr1_[0-9a-f]{64}$/;
  const sha256Pattern = /^[0-9a-f]{64}$/;

  const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const isText = (value) => typeof value === "string";
  const isFiniteNumber = (value) => typeof value === "number" && Number.isFinite(value);

  function reasonAllowed(status, reason) {
    if (status === "RESEARCH_CANDIDATE") return researchCandidateReasons.has(reason);
    if (status === "VALID_NOT_FASTER") return validNotFasterReasons.has(reason);
    if (status === "REJECTED") return rejectedReasons.has(reason);
    return infrastructureReasons.has(reason);
  }

  function validateAttemptShape(attempt) {
    if (!reasonAllowed(attempt.status, attempt.reason_code)) throw new Error("attempt reason contradicts its status");
    if (attempt.evidence_class === "DEMONSTRATION_FIXTURE" && attempt.status === "RESEARCH_CANDIDATE") throw new Error("demonstration fixture cannot be a research candidate");
    const gateNames = new Set();
    for (const gate of attempt.gates) {
      if (!isObject(gate) || !isText(gate.name) || !isText(gate.outcome) || gateNames.has(gate.name)) throw new Error("malformed or duplicate attempt gate");
      gateNames.add(gate.name);
    }
  }

  function canonicalStringMap(value) {
    return `${JSON.stringify(Object.fromEntries(Object.keys(value).sort().map((key) => [key, value[key]])))}\n`;
  }

  async function sha256Hex(value) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("SHA-256 is unavailable in this browser");
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  // The reviewed JavaScript pins the exact exporter-produced JSON bytes. This
  // assumes SHA-256 collision and second-preimage resistance and detects a data
  // file substituted independently of the application. It does not authenticate
  // a compromised origin or an attacker able to replace both code and data.
  async function verifyProjectionBytes(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (await sha256Hex(view) !== expectedProjectionDigest) throw new Error("evidence projection identity mismatch");
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(view));
    } catch (_error) {
      throw new Error("evidence projection is not canonical JSON");
    }
  }

  function sameValue(left, right) {
    if (left === right) return true;
    if (Array.isArray(left) || Array.isArray(right)) {
      return Array.isArray(left) && Array.isArray(right) && left.length === right.length
        && left.every((value, index) => sameValue(value, right[index]));
    }
    if (!isObject(left) || !isObject(right)) return false;
    const leftKeys = Object.keys(left).sort();
    const rightKeys = Object.keys(right).sort();
    return leftKeys.length === rightKeys.length
      && leftKeys.every((key, index) => key === rightKeys[index] && sameValue(left[key], right[key]));
  }

  // Render-safety invariant: every displayed relationship is revalidated from
  // one campaign-bound projection before any part of it may replace the last
  // valid view. The browser never infers a stronger evidence class.
  async function validateProjection(payload) {
    if (!isObject(payload) || payload.schema_version !== 3 || payload.truth_label !== "RESEARCH_ONLY_NOT_PROMOTED") throw new Error("unsupported evidence projection");
    if (!isText(payload.generated_at)) throw new Error("invalid projection timestamp");

    const campaign = payload.campaign;
    const policy = campaign && campaign.measurement_policy;
    const challenge = campaign && campaign.challenge;
    if (!isObject(campaign) || !isText(campaign.campaign_id) || !isText(campaign.title) || !sha256Pattern.test(campaign.digest) || !isObject(campaign.upstream) || !isText(campaign.upstream.repository) || !isText(campaign.upstream.commit) || !isText(campaign.upstream.tree)) throw new Error("malformed campaign projection");
    if (!isObject(challenge) || !isText(challenge.summary) || !isText(challenge.selection_basis) || !Array.isArray(challenge.allowed_paths)) throw new Error("malformed challenge projection");
    if (!isObject(policy) || !Number.isInteger(policy.pairs) || !isFiniteNumber(policy.minimum_speedup) || !isFiniteNumber(policy.max_relative_mad)) throw new Error("malformed measurement policy projection");

    const graph = payload.research_graph;
    if (!isObject(graph) || graph.schema_version !== 1 || graph.truth_label !== "RESEARCH_ONLY_NOT_PROMOTED") throw new Error("unsupported research graph projection");
    if (!evidenceClasses.has(graph.evidence_class) || !isText(graph.digest)) throw new Error("unknown research graph evidence class");
    if (!Array.isArray(graph.nodes) || !Array.isArray(graph.edges) || !Array.isArray(payload.attempts)) throw new Error("malformed evidence projection");
    const nodeIds = new Set();
    for (const node of graph.nodes) {
      if (!isObject(node) || !isText(node.id) || !recordIdPattern.test(node.id) || nodeIds.has(node.id)) throw new Error("invalid or duplicate research node");
      if (!nodeTypes.has(node.type) || !isObject(node.author) || !roles.has(node.author.role)) throw new Error("unknown research node type or role");
      if (!isText(node.author.actor_id) || !(node.author.model === null || isText(node.author.model)) || !Number.isInteger(node.sequence)) throw new Error("malformed research node identity");
      if (!isText(node.title) || !isText(node.summary) || !isText(node.visibility) || typeof node.redacted !== "boolean") throw new Error("malformed research node display data");
      if (!(node.payload === null || isObject(node.payload)) || (node.payload && "attempt_id" in node.payload && !isText(node.payload.attempt_id)) || !Array.isArray(node.evidence_refs)) throw new Error("malformed research node payload");
      if (node.evidence_refs.some((ref) => !isObject(ref) || !isText(ref.kind) || !isText(ref.digest) || !sha256Pattern.test(ref.digest))) throw new Error("malformed research node evidence");
      nodeIds.add(node.id);
    }
    for (const edge of graph.edges) {
      if (!isObject(edge) || !edgeTypes.has(edge.type) || !nodeIds.has(edge.source) || !nodeIds.has(edge.target)) throw new Error("unknown or dangling research edge");
      if ("note" in edge && !(edge.note === null || isText(edge.note))) throw new Error("malformed research edge note");
    }

    const attemptsById = new Map();
    for (const attempt of payload.attempts) {
      if (!isObject(attempt) || !statuses.has(attempt.status)) throw new Error("unknown attempt status");
      for (const field of ["attempt_id", "candidate_id", "agent_id", "agent_model", "reason_code", "evidence_class"]) {
        if (!isText(attempt[field])) throw new Error(`malformed attempt ${field}`);
      }
      if (attemptsById.has(attempt.attempt_id)) throw new Error("duplicate retained attempt identity");
      if (attempt.campaign_id !== campaign.campaign_id) throw new Error("attempt belongs to another campaign");
      if (!sha256Pattern.test(attempt.campaign_digest) || attempt.campaign_digest !== campaign.digest) throw new Error("attempt uses another campaign digest");
      if (!attemptEvidenceClasses.has(attempt.evidence_class)) throw new Error("unknown attempt evidence class");
      for (const field of ["record_digest", "patch_digest"]) {
        if (!sha256Pattern.test(attempt[field])) throw new Error(`malformed attempt ${field}`);
      }
      if (!Array.isArray(attempt.gates) || attempt.gates.some((gate) => !isObject(gate) || !isText(gate.outcome))) throw new Error("malformed attempt gates");
      if (!(attempt.measurement === null || isObject(attempt.measurement))) throw new Error("malformed attempt measurement");
      if (attempt.measurement && !(attempt.measurement.speedup === null || isFiniteNumber(attempt.measurement.speedup))) throw new Error("malformed attempt speedup");
      validateAttemptShape(attempt);
      attemptsById.set(attempt.attempt_id, attempt);
    }

    // Whole-proof attempts (internal #343): another campaign's results, bound only by EXPERIMENT
    // nodes. The exporter checked each contract; this checks shape and binding.
    const wholeProofById = new Map();
    const wholeProofAttempts = payload.whole_proof_attempts === undefined ? [] : payload.whole_proof_attempts;
    if (!Array.isArray(wholeProofAttempts)) throw new Error("malformed whole-proof attempts");
    for (const attempt of wholeProofAttempts) {
      // Any whole-proof season: memory (step one) or provable security at 90 or 100 bits (step two).
      if (!isObject(attempt) || !["stwo-privacy-whole-proof-internal-v1", "stwo-privacy-provable-whole-proof-v1", "stwo-privacy-provable-100-whole-proof-v1", "stwo-privacy-mainnet-whole-proof-v1"].includes(attempt.campaign_id)
          || !["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(attempt.status)
          || attempt.evidence_class !== "MEASURED_ATTEMPT") throw new Error("malformed whole-proof attempt");
      for (const field of ["attempt_id", "agent_id", "agent_model", "reason_code"]) {
        if (!isText(attempt[field])) throw new Error(`malformed whole-proof attempt ${field}`);
      }
      for (const field of ["campaign_digest", "record_digest", "patch_digest"]) {
        if (!sha256Pattern.test(attempt[field])) throw new Error(`malformed whole-proof attempt ${field}`);
      }
      const ratios = isObject(attempt.measurement)
        ? [attempt.measurement.lower95, attempt.measurement.primary_ratio, attempt.measurement.upper95] : [];
      if (ratios.length !== 3 || !ratios.every((value) => isFiniteNumber(value) && value > 0)
          || ratios[0] > ratios[1] || ratios[1] > ratios[2]) throw new Error("malformed whole-proof measurement");
      if (attemptsById.has(attempt.attempt_id) || wholeProofById.has(attempt.attempt_id)) throw new Error("duplicate retained attempt identity");
      wholeProofById.set(attempt.attempt_id, attempt);
    }

    const performance = payload.performance_summary;
    if (!isObject(performance) || !sameValue(Object.keys(performance), ["best_measured"])) throw new Error("malformed performance summary");
    const best = performance.best_measured;
    const eligibleMeasurements = payload.attempts.filter((attempt) =>
      ["RESEARCH_CANDIDATE", "VALID_NOT_FASTER"].includes(attempt.status)
      && attempt.measurement
      && attempt.measurement.stable === true
      && isFiniteNumber(attempt.measurement.speedup)
      && attempt.gates.length > 0
      && attempt.gates.every((gate) => gate.outcome === "passed")
    );
    const expectedBest = eligibleMeasurements.reduce((current, attempt) => {
      if (current === null) return attempt;
      const left = [attempt.measurement.speedup, attempt.created_at, attempt.attempt_id];
      const right = [current.measurement.speedup, current.created_at, current.attempt_id];
      for (let index = 0; index < left.length; index += 1) {
        if (left[index] > right[index]) return attempt;
        if (left[index] < right[index]) return current;
      }
      return current;
    }, null);
    if (best !== null) {
      if (!isObject(best) || !sameValue(Object.keys(best).sort(), ["attempt_id", "speedup", "status"]) || !isText(best.attempt_id) || !isFiniteNumber(best.speedup) || !statuses.has(best.status)) throw new Error("malformed best measurement");
      const source = attemptsById.get(best.attempt_id);
      if (!source || source.status !== best.status || !["RESEARCH_CANDIDATE", "VALID_NOT_FASTER"].includes(source.status) || !source.measurement || source.measurement.stable !== true || source.measurement.speedup !== best.speedup || source.gates.length === 0 || source.gates.some((gate) => gate.outcome !== "passed")) throw new Error("best measurement is not an eligible evaluator result");
      if (!expectedBest || source.attempt_id !== expectedBest.attempt_id) throw new Error("best measurement contradicts retained attempts");
    } else if (expectedBest !== null) {
      throw new Error("best measurement is missing despite eligible attempts");
    }

    const graphAttemptIds = new Set();
    const graphAttemptEvidence = new Set();
    for (const node of graph.nodes) {
      if (node.type !== "EXPERIMENT" && node.type !== "REPRODUCTION") continue;
      if (!node.payload || !isText(node.payload.attempt_id)) throw new Error("attempt-backed research node is missing its attempt");
      if (graphAttemptIds.has(node.payload.attempt_id)) throw new Error("duplicate research attempt binding");
      const attempt = attemptsById.get(node.payload.attempt_id)
        || (node.type === "EXPERIMENT" ? wholeProofById.get(node.payload.attempt_id) : undefined);
      if (!attempt) throw new Error("research graph references an unknown attempt");
      if (!sha256Pattern.test(node.payload.attempt_record_digest) || node.payload.attempt_record_digest !== attempt.record_digest) throw new Error("research node attempt digest mismatch");
      const attemptRefs = node.evidence_refs.filter((ref) => ref.kind === "ATTEMPT_RECORD");
      if (attemptRefs.length !== 1 || attemptRefs[0].digest !== attempt.record_digest) throw new Error("research node attempt evidence mismatch");
      if (node.author.actor_id !== attempt.agent_id || node.author.model !== attempt.agent_model) throw new Error("research node attempt attribution mismatch");
      graphAttemptIds.add(node.payload.attempt_id);
      graphAttemptEvidence.add(attempt.evidence_class);
    }
    if (graphAttemptEvidence.size > 1) throw new Error("research graph mixes fixture and retained attempt evidence");
    let expectedEvidenceClass;
    if (graph.nodes.length === 0) {
      if (graph.edges.length !== 0) throw new Error("empty research graph contains edges");
      expectedEvidenceClass = "NO_RESEARCH_GRAPH";
    } else if (graphAttemptIds.size === 0) {
      expectedEvidenceClass = "UNMEASURED_RESEARCH_GRAPH";
    } else {
      expectedEvidenceClass = graphAttemptEvidence.has("DEMONSTRATION_FIXTURE")
        ? "DEMONSTRATION_FIXTURE"
        : "RETAINED_RESEARCH_GRAPH";
    }
    if (graph.evidence_class !== expectedEvidenceClass) throw new Error("research graph evidence class contradicts referenced attempts");
    if (wholeProofAttempts.some((attempt) => !graphAttemptIds.has(attempt.attempt_id))) throw new Error("whole-proof attempt is not bound by the research graph");

    if (!(payload.profile === null || isObject(payload.profile))) throw new Error("malformed profile projection");
    if (payload.profile) {
      const profile = payload.profile;
      if (profile.schema_version !== 2 || profile.state !== "MEASURED_ENGINEERING_PROFILE") throw new Error("unsupported profile schema or state");
      if (profile.campaign_id !== campaign.campaign_id) throw new Error("profile belongs to another campaign");
      if (!sha256Pattern.test(profile.campaign_digest) || profile.campaign_digest !== campaign.digest) throw new Error("profile uses another campaign digest");
      if (profile.upstream_repository !== campaign.upstream.repository || profile.upstream_commit !== campaign.upstream.commit || profile.upstream_tree !== campaign.upstream.tree) throw new Error("profile uses another upstream source");
      if (!sameValue(profile.environment, policy.environment)) throw new Error("profile environment contradicts campaign");
      if (!isObject(profile.host) || !isObject(policy.host_policy) || Object.entries(policy.host_policy).some(([key, value]) => !sameValue(profile.host[key], value))) throw new Error("profile host contradicts campaign");
      if (!isObject(profile.tools) || !sameValue(Object.keys(profile.tools).sort(), profileToolNames.slice().sort())) throw new Error("malformed profile tool identity");
      for (const tool of Object.values(profile.tools)) {
        if (!isObject(tool) || !sameValue(Object.keys(tool).sort(), ["path", "sha256", "version"]) || !isText(tool.path) || tool.path.length === 0 || !sha256Pattern.test(tool.sha256) || !isText(tool.version) || tool.version.length === 0) throw new Error("malformed profile tool identity");
      }
      if (!isObject(profile.runner) || profile.runner.schema_version !== 1 || profile.runner.identity_type !== "SOURCE_FILE_SET_SHA256" || !sha256Pattern.test(profile.runner.digest) || !isObject(profile.runner.files) || !sameValue(Object.keys(profile.runner.files).sort(), profileRunnerFiles.slice().sort()) || Object.values(profile.runner.files).some((digest) => !sha256Pattern.test(digest))) throw new Error("malformed profile runner identity");
      if (await sha256Hex(canonicalStringMap(profile.runner.files)) !== profile.runner.digest) throw new Error("profile runner identity digest mismatch");
      if (!isText(profile.non_claim) || !Array.isArray(profile.measurements) || profile.measurements.length !== profileMatrix.length) throw new Error("profile measurement matrix is incomplete");
      for (let index = 0; index < profile.measurements.length; index += 1) {
        const measurement = profile.measurements[index];
        const [name, bench, filter, fragment] = profileMatrix[index];
        if (!isObject(measurement) || !isText(measurement.name) || !isText(measurement.metric) || measurement.unit !== "ns" || !isFiniteNumber(measurement.value) || measurement.value <= 0 || !isFiniteNumber(measurement.duration_seconds) || measurement.duration_seconds < 0 || !Array.isArray(measurement.command) || measurement.command.some((token) => !isText(token) || token.length === 0) || !isObject(measurement.log) || !isText(measurement.log.path) || !sha256Pattern.test(measurement.log.sha256)) throw new Error("malformed profile measurement");
        const command = measurement.command;
        const flags = command.filter((_value, commandIndex) => commandIndex >= 4 && commandIndex % 2 === 0);
        const values = command.filter((_value, commandIndex) => commandIndex >= 5 && commandIndex % 2 === 1);
        const expectedFlags = ["--worktree", "--target-dir", "--toolchain", "--bench", "--filter", "--result-fragment"];
        const safeBasename = (value) => isText(value) && value.length > 0 && value !== "." && value !== ".." && !value.includes("/") && !value.includes("\\");
        if (command.length !== 16 || command[0] !== profile.tools.python.path || !sameValue(command.slice(1, 4), ["-I", "-S", "scripts/criterion_metric.py"]) || !sameValue(flags, expectedFlags) || !safeBasename(values[0]) || !safeBasename(values[1]) || !sameValue(values.slice(2), [campaign.upstream.toolchain, bench, filter, fragment]) || measurement.name !== name || measurement.metric !== `criterion:${bench}:${fragment}`) throw new Error("profile measurement does not match the evaluator matrix");
      }
    }
    return payload;
  }

  return { validateProjection, verifyProjectionBytes };
});
