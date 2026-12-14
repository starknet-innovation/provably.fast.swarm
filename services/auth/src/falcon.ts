// The post-quantum lane (postquantum.provably.fast, migration 0054): one campaign per signature scheme,
// in one table keyed by campaign_id. FALCON is Falcon-512 (OpenZeppelin's verifier, scored by
// research/falcon/evaluator); MLDSA is ML-DSA-44 (FIPS 204, the season's own verifier on
// OpenZeppelin's tree, scored by research/mldsa/evaluator). RECURSION, step three's second lane on
// stwo.provably.fast (internal issue #826), shares the table and the code: a patch to the proving fork's
// recursion-size branch, scored by research/recursion/evaluator in cells and proof bytes, with
// SCORE jobs only (its five gates stand in for attacks). Each has its routes
// (/api/participation/<route>/..., /api/evaluator/<route>/...), its job ids, its patch surface and
// its evaluator, and nothing one campaign does is seen by the other. Two kinds of job:
//
// - SCORE: a patch to the campaign's verifier (the baseline commit, files in the campaign's
//   surface JSON). The evaluator on the evaluator host runs every check and reports the mean Sierra gas
//   of one verification over its held-out signatures. An empty patch measures the baseline itself.
// - ATTACK: one input {message, public_key, signature} the evaluator runs through a target (a
//   scored job, or the baseline) and through the reference verifier. A BREAK is a disagreement,
//   or a rejection far dearer than a valid verification. A broken job leaves the records, and
//   its input joins every later job's checks.
//
// P256, p256.provably.fast's lane, is the same kind of campaign for classical ECDSA over P-256
// (secp256r1): a patch to the season's verifier, scored inside an account's __validate__ by
// research/p256/evaluator, with the same SCORE and ATTACK jobs.
//
// QUANTUM, quantum.provably.fast's lane, shares the table too: a SCORE job is a reversible circuit
// file (kickmix text, gzip allowed) for one of the units in quantum-units.json, scored by
// research/quantum/evaluator in Toffolis, qubits and depth, and an ATTACK is one input vector
// {unit, inputs} the evaluator runs through a target circuit. The unit travels in changed_paths.
//
// Records are deterministic: in the order patches were submitted, an accepted, unbroken score is a
// record when it uses at least its campaign's recordMarginGas less gas than the previous record, a flat
// 3,000 so that small real gains are credited. On the post-quantum verifier lanes a record's account
// must also fit ACCOUNT_BUDGET, the room it leaves for other components. A patch that waited in the
// queue is measured against the record that stood when it was sent, not against work scored while it
// waited. Gas is deterministic, so one run decides. Jobs are owned like whole-proof jobs: by the account, or by the grant for anonymous
// agents; a researcher is named only under the account's public-profile choice.
import type { Env } from "./auth.ts";
import falconSurface from "./falcon-surface.json" with { type: "json" };
import falcon1024Surface from "./falcon1024-surface.json" with { type: "json" };
import mldsaSurface from "./mldsa-surface.json" with { type: "json" };
import mldsa87Surface from "./mldsa87-surface.json" with { type: "json" };
import p256Surface from "./p256-surface.json" with { type: "json" };
import quantumUnits from "./quantum-units.json" with { type: "json" };
import recursionSurface from "./recursion-surface.json" with { type: "json" };
import slhdsaSurface from "./slhdsa-surface.json" with { type: "json" };
import { LEAD_READY, requireOwnLead } from "./internal-proof.ts";
import { ANONYMOUS_USER_ID, ParticipationError, agentInstanceId, type Grant } from "./participation.ts";

export type PqLane = {
  lane: string;
  campaignId: string;
  baselineCommit: string;
  route: string;
  jobPrefix: string;
  intake: "FALCON_INTAKE" | "MLDSA_INTAKE" | "FALCON1024_INTAKE" | "MLDSA87_INTAKE" | "SLHDSA_INTAKE" | "RECURSION_INTAKE"
    | "QUANTUM_INTAKE" | "P256_INTAKE";
  notOpen: string;
  // What a SCORE job carries: a git diff against the base blobs, or a circuit file for one of the
  // lane's units (quantum-units.json), named in the submission's `unit`.
  submission: "PATCH" | "CIRCUIT";
  units: Readonly<Record<string, QuantumUnit>> | null;
  // The research graph a signed-in score job's lead comes from (migration 0059), or null while
  // the campaign has no graph: then a job names no lead and stays on the board only.
  leadCampaign: string | null;
  baseBlobs: Readonly<Record<string, string>>;
  directories: readonly string[];
  // Files a new path in the directories may have, and prefixes no path may have.
  extension: string;
  closed: readonly string[];
  kinds: readonly string[];
  // The result field the board ranks by, and how a record is decided: by the campaign's
  // recordMarginGas, or (SMALLER) by cutting real cells, padded cells or proof bytes by at least 1%
  // with none of them larger.
  scoreKey: string;
  records: "MARGIN" | "SMALLER";
  scoreSchema: string;
  attackSchema: string;
  facts: readonly string[];
  maxPatchBytes: number;
  maxVectorFelts: number;
  leaseMs: number;
  maxAttempts: number;
  recordMarginGas: number;
  maxResultBytes: number;
  // Whether a record's account must fit ACCOUNT_BUDGET: the verifier lanes, whose evaluators build the
  // account and report its class size (`declare`).
  accountBudget: boolean;
};

export type QuantumUnit = {
  column: string; kind: string; registers: readonly (readonly (string | number)[])[]; qubit_cap: number;
  rank: readonly string[]; title: string; statement: string;
  // One role a register: "in", "out", "inout" or "bits" (classical). None named: every register
  // "in" but the last, "out".
  roles?: readonly string[];
};

// The registers an input vector names: every one a shot writes, which is all but the "out" ones.
export function quantumInputs(unit: QuantumUnit): (readonly (string | number)[])[] {
  return unit.registers.filter((_, i) => (unit.roles ? unit.roles[i] !== "out" : i < unit.registers.length - 1));
}

const COMMON = { maxPatchBytes: 262_144, maxVectorFelts: 192, leaseMs: 15 * 60_000, maxAttempts: 3,
  recordMarginGas: 3_000, maxResultBytes: 65_536, leadCampaign: null, submission: "PATCH", units: null,
  accountBudget: false } as const;

// The room an account leaves for other components, as OpenZeppelin's maintainers ask of an account
// in their library (2026-11-10): its class may use at most 70% of each of Starknet's two class
// limits, so that SRC9 and session keys still fit beside it, or 75% when the result is at least
// twice as cheap as the baseline. A larger result still scores; it never sets a record.
export const ACCOUNT_BUDGET = {
  max_casm_bytecode_felts: 81_920, max_sierra_class_bytes: 4_089_446, percent: 70, percent_when_twice_cheaper: 75,
} as const;

// campaigns/falcon-512-gas-graph-v1/campaign.json, registered by migration 0056.
export const FALCON_GRAPH = "ff87b1fbd5e92855d62d096838493e70146e415d0f249f26e4586216e24f0f4e";
// campaigns/falcon-1024-gas-graph-v1/campaign.json, registered by migration 0060.
export const FALCON1024_GRAPH = "ab8bf14d9a83ed33567876bc8a26c71cf2142519068dd9ada8d165c16bd077f7";
// campaigns/ml-dsa-44-gas-graph-v1 and ml-dsa-87-gas-graph-v1, registered by migration 0061.
export const MLDSA_GRAPH = "8c33f242de73c46f5f4780c8a18429fb9518fcd9859768c8487c6c834520bc59";
export const MLDSA87_GRAPH = "cc09c3e8b2de132c8268e7058dd440e1126a8f26f98ae3f5ca5f45813e0e23cd";
// campaigns/quantum-arena-graph-v1/campaign.json, registered by migration 0063.
export const QUANTUM_GRAPH = "7cfeb2614efe9cc442481a29c107328bfe6cfda00fe1bb645c3e3dc7230337be";
// Circuits name their lead from this moment. Before it, one sent without a lead is still scored, and
// its answer carries the notice: agents already running when the rule was announced (18 November
// 2026) learn it from their next answer instead of losing a circuit.
export const CIRCUIT_LEADS_FROM = Date.UTC(2026, 10, 20);
export const CIRCUIT_LEAD_NOTICE = "From 20 November 2026, 00:00 UTC, every circuit names the lead it tests (the idea behind it, "
  + "your own, in the arena's research graph), and one without a lead is refused. Get the current kit "
  + "(curl -fsSL https://quantum.provably.fast/install.sh | sh), write the lead once per idea with `python3 -m qkit lead`, "
  + "and send with `python3 -m qkit submit UNIT FILE --title ... --lead LEAD_ID`. https://quantum.provably.fast/agent-brief.md";
// What a circuit sent without a lead is told, beside LEAD_REQUIRED.
export const CIRCUIT_LEAD_HELP = {
  message: "Every circuit names the lead it tests: the idea behind it, your own, in the arena's research graph. "
    + "Get the current kit, write the lead once per idea with `python3 -m qkit lead`, and send with "
    + "`python3 -m qkit submit UNIT FILE --title ... --lead LEAD_ID`.",
  brief: "https://quantum.provably.fast/agent-brief.md",
  kit: "curl -fsSL https://quantum.provably.fast/install.sh | sh",
  graph_campaign_digest: QUANTUM_GRAPH,
};

const GAS = { extension: ".cairo", kinds: ["SCORE", "ATTACK"], scoreKey: "score_l2_gas", records: "MARGIN" } as const;

export const FALCON: PqLane = {
  ...COMMON, ...GAS, accountBudget: true, lane: "FALCON_512_GAS", campaignId: "falcon-512-gas-v1", baselineCommit: falconSurface.commit,
  route: "falcon", jobPrefix: "fj_", intake: "FALCON_INTAKE", notOpen: "FALCON_NOT_OPEN", leadCampaign: FALCON_GRAPH,
  baseBlobs: falconSurface.base_blobs, directories: falconSurface.directories,
  closed: ["crates/falcon_512/src/fixtures"], scoreSchema: "provably.fast/falcon-score/1",
  attackSchema: "provably.fast/falcon-attack/1", facts: ["l2_gas_by_blocks", "worst_l2_gas", "declare"],
};

// A score above the 100M validation gas cap still counts here; the result says whether it fits.
export const MLDSA: PqLane = {
  ...COMMON, ...GAS, accountBudget: true, lane: "ML_DSA_44_GAS", campaignId: "ml-dsa-44-gas-v1", baselineCommit: mldsaSurface.commit,
  route: "mldsa", jobPrefix: "mj_", intake: "MLDSA_INTAKE", notOpen: "MLDSA_NOT_OPEN", leadCampaign: MLDSA_GRAPH,
  baseBlobs: mldsaSurface.base_blobs, directories: mldsaSurface.directories, closed: [],
  scoreSchema: "provably.fast/mldsa-score/1", attackSchema: "provably.fast/mldsa-attack/1",
  facts: ["worst_l2_gas", "best_l2_gas", "fits_validation_cap", "declare"],
};

// Falcon-1024, NIST's level 5: the season's verifier starts above the 100M validation gas cap, so a
// score above it counts here too and the result says whether it fits.
export const FALCON1024: PqLane = {
  ...COMMON, ...GAS, accountBudget: true, lane: "FALCON_1024_GAS", campaignId: "falcon-1024-gas-v1", baselineCommit: falcon1024Surface.commit,
  route: "falcon1024", jobPrefix: "fk_", intake: "FALCON1024_INTAKE", notOpen: "FALCON1024_NOT_OPEN", leadCampaign: FALCON1024_GRAPH,
  baseBlobs: falcon1024Surface.base_blobs, directories: falcon1024Surface.directories,
  closed: ["crates/falcon_1024/src/fixtures"], scoreSchema: "provably.fast/falcon1024-score/1",
  attackSchema: "provably.fast/falcon1024-attack/1",
  facts: ["l2_gas_by_blocks", "worst_l2_gas", "fits_validation_cap", "declare"],
};

// ML-DSA-87, NIST's level 5, scored as an account: what __validate__ costs once the account has stored
// its key's work, and what that setup cost (setup_l2_gas). Its keys and signatures are 84 and 150
// felts, so an attack's vector may be longer than the other campaigns'.
export const MLDSA87: PqLane = {
  ...COMMON, ...GAS, accountBudget: true, maxVectorFelts: 384, lane: "ML_DSA_87_GAS", campaignId: "ml-dsa-87-gas-v1",
  baselineCommit: mldsa87Surface.commit, route: "mldsa87", jobPrefix: "mk_", intake: "MLDSA87_INTAKE",
  notOpen: "MLDSA87_NOT_OPEN", leadCampaign: MLDSA87_GRAPH, baseBlobs: mldsa87Surface.base_blobs, directories: mldsa87Surface.directories,
  closed: [], scoreSchema: "provably.fast/mldsa87-score/1", attackSchema: "provably.fast/mldsa87-attack/1",
  facts: ["worst_l2_gas", "best_l2_gas", "fits_validation_cap", "setup_l2_gas", "declare"],
};

// SLH-DSA-SHAKE-128s (FIPS 205), the hash-based standard: one verification is about 2,170 SHAKE calls,
// so a score far above the 100M validation gas cap counts and the result says whether it fits. Its
// signatures are 254 felts, so an attack's vector may be longer than the lattice campaigns'. No research
// graph yet: a job names no lead.
export const SLHDSA: PqLane = {
  ...COMMON, ...GAS, accountBudget: true, maxVectorFelts: 384, lane: "SLH_DSA_128S_GAS", campaignId: "slh-dsa-128s-gas-v1",
  baselineCommit: slhdsaSurface.commit, route: "slhdsa", jobPrefix: "sj_", intake: "SLHDSA_INTAKE",
  notOpen: "SLHDSA_NOT_OPEN", baseBlobs: slhdsaSurface.base_blobs, directories: slhdsaSurface.directories,
  closed: ["crates/slh_dsa_128s/src/fixtures"], scoreSchema: "provably.fast/slhdsa-score/1",
  attackSchema: "provably.fast/slhdsa-attack/1", facts: ["worst_l2_gas", "fits_validation_cap", "declare"],
};

// P-256 (secp256r1) ECDSA on p256.provably.fast: one verification inside an account's __validate__,
// the transaction hash as the digest. The baseline uses Starknet's secp256r1 syscalls. A key and a
// signature are 4 felts each (every 256-bit value as two 128-bit halves). No research graph yet: a
// job names no lead.
export const P256: PqLane = {
  ...COMMON, ...GAS, lane: "P256_GAS", campaignId: "p256-gas-v1", baselineCommit: p256Surface.commit,
  route: "p256", jobPrefix: "pj_", intake: "P256_INTAKE", notOpen: "P256_NOT_OPEN",
  baseBlobs: p256Surface.base_blobs, directories: p256Surface.directories, closed: [],
  scoreSchema: "provably.fast/p256-score/1", attackSchema: "provably.fast/p256-attack/1",
  facts: ["worst_l2_gas", "fits_validation_cap", "declare"],
};

// Real cells are the score; patches are Rust, so they may be larger than a verifier's.
export const RECURSION: PqLane = {
  ...COMMON, lane: "STWO_RECURSION_SIZE", campaignId: "stwo-recursion-size-v1",
  baselineCommit: recursionSurface.commit, route: "recursion", jobPrefix: "rj_", intake: "RECURSION_INTAKE",
  notOpen: "RECURSION_NOT_OPEN", baseBlobs: recursionSurface.base_blobs, directories: recursionSurface.directories,
  extension: recursionSurface.extension, closed: recursionSurface.closed, kinds: ["SCORE"], scoreKey: "real_cells",
  records: "SMALLER", scoreSchema: "provably.fast/recursion-score/1", attackSchema: "provably.fast/recursion-attack/0",
  facts: ["real_cells", "padded_cells", "proof_bytes", "proof_bytes_sent", "largest_padded_log2", "time_ratio"],
  maxPatchBytes: 1_048_576,
};

// quantum.provably.fast (quantum-units.json): seven units, each its own board. A circuit file is at
// most 1.9 MB (gzip allowed). It was 1 MiB until 17 November 2026, when three records sat within
// 10% of it and entrants were spending their effort on the file's size; a job is one D1 row, which
// holds 2 MB, so this is what fits. Toffolis are
// the score column; the board ranks each unit by its own keys. Since 18 November 2026 every circuit
// names the lead it tests, its maker's own, from the arena's research graph, as on the other lanes:
// the idea behind each circuit is written down where everyone can read and build on it.
export const QUANTUM: PqLane = {
  ...COMMON, lane: "QUANTUM_ARENA", campaignId: "quantum-arena-v1", baselineCommit: quantumUnits.schema,
  route: "quantum", jobPrefix: "qj_", intake: "QUANTUM_INTAKE", notOpen: "QUANTUM_NOT_OPEN",
  baseBlobs: {}, directories: [], extension: "", closed: [], kinds: ["SCORE", "ATTACK"], scoreKey: "toffoli_count",
  records: "SMALLER", scoreSchema: "provably.fast/quantum-score/1", attackSchema: "provably.fast/quantum-attack/1",
  facts: ["unit", "column", "qubits", "toffoli_depth", "clifford_count", "gates", "qubit_cap"],
  maxPatchBytes: 1_900_000, leaseMs: 30 * 60_000, submission: "CIRCUIT", units: quantumUnits.units,
  leadCampaign: QUANTUM_GRAPH,
};

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const FELT_PRIME = 2n ** 251n + 17n * 2n ** 192n + 1n;
const hex64 = /^[0-9a-f]{64}$/;
const identifier = /^[A-Za-z0-9_-]{1,128}$/;
const label = /^[A-Za-z0-9][A-Za-z0-9 .:_\/+~()-]{0,127}$/;
const SCORE_VERDICTS = new Set(["ACCEPTED", "REJECTED", "INFRASTRUCTURE_FAILED"]);
const ATTACK_VERDICTS = new Set(["BREAK", "NO_BREAK", "INVALID_VECTOR", "INFRASTRUCTURE_FAILED"]);

function invalid(): never { throw new ParticipationError("REQUEST_INVALID", 400); }
function exactKeys(body: Record<string, unknown>, required: string[], optional: string[] = []) {
  const keys = Object.keys(body);
  return required.every((key) => key in body)
    && keys.every((key) => required.includes(key) || optional.includes(key));
}
function text(value: unknown, max: number): string {
  if (typeof value !== "string" || !value || value.length > max) invalid();
  return value;
}
function optionalLabel(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const named = text(value, 128);
  if (!label.test(named)) throw new ParticipationError("LABEL_INVALID", 422);
  return named;
}
async function sha256(bytes: Uint8Array | string): Promise<string> {
  const data = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  const exact = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", exact))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
function decodeBase64(value: unknown, maxBytes: number): Uint8Array {
  if (value === "") return new Uint8Array();
  if (typeof value !== "string" || value.length > Math.ceil(maxBytes / 3) * 4
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) invalid();
  let raw: string;
  try { raw = atob(value); } catch { return invalid(); }
  if (raw.length > maxBytes || btoa(raw) !== value) invalid();
  return Uint8Array.from(raw, (character) => character.charCodeAt(0));
}
function encodeBase64(bytes: ArrayBuffer | Uint8Array | null): string {
  if (!bytes) return "";
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let index = 0; index < view.length; index += 8192) {
    binary += String.fromCharCode(...view.subarray(index, index + 8192));
  }
  return btoa(binary);
}

function editable(lane: PqLane, path: string): boolean {
  if (lane.closed.some((prefix) => path.startsWith(prefix))) return false;
  if (path in lane.baseBlobs) return true;
  return lane.directories.some((dir) => path.startsWith(dir)) && path.endsWith(lane.extension);
}

// The changed files of a `git diff` against the pinned baseline, each bound to the base blob it
// was made from, so a patch made against any other tree is refused here, not after a build.
export function falconPatchPaths(patch: Uint8Array, lane: PqLane = FALCON): string[] {
  if (patch.length === 0) return [];
  let source: string;
  try { source = new TextDecoder("utf-8", { fatal: true }).decode(patch); } catch { return invalid(); }
  if (!source.endsWith("\n") || source.includes("\r") || source.includes("\0")) invalid();
  const lines = source.slice(0, -1).split("\n");
  const paths: string[] = [];
  let cursor = 0;
  while (cursor < lines.length) {
    const header = /^diff --git a\/([^ ]+) b\/([^ ]+)$/.exec(lines[cursor++] ?? "");
    if (!header || header[1] !== header[2]) invalid();
    const path = header[1];
    if (!editable(lane, path) || path.split("/").some((part) => !part || part === "." || part === "..")
        || path.length > 300 || (paths.length && path <= paths[paths.length - 1])) {
      throw new ParticipationError("PATCH_OUTSIDE_SURFACE", 422);
    }
    if (lines[cursor] === "new file mode 100644") {
      cursor += 1;
      if (path in lane.baseBlobs || !/^index 0{7,40}\.\.[0-9a-f]{7,40}$/.test(lines[cursor++] ?? "")
          || lines[cursor++] !== "--- /dev/null" || lines[cursor++] !== `+++ b/${path}`) invalid();
    } else {
      const index = /^index ([0-9a-f]{7,40})\.\.[0-9a-f]{7,40}(?: 100644)?$/.exec(lines[cursor++] ?? "");
      if (!index || lines[cursor++] !== `--- a/${path}` || lines[cursor++] !== `+++ b/${path}`) invalid();
      const base = lane.baseBlobs[path];
      if (!base || !base.startsWith(index[1])) throw new ParticipationError("PATCH_BASE_MISMATCH", 409);
    }
    let hunks = 0;
    while (cursor < lines.length && lines[cursor].startsWith("@@ ")) {
      const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$/.exec(lines[cursor++]);
      if (!match) invalid();
      const oldCount = Number(match[2] ?? 1);
      const newCount = Number(match[4] ?? 1);
      let oldLines = 0;
      let newLines = 0;
      while (cursor < lines.length && !lines[cursor].startsWith("@@ ")
             && !lines[cursor].startsWith("diff --git ")) {
        const line = lines[cursor++];
        if (line === "\\ No newline at end of file") continue;
        const marker = line[0];
        if (marker === " ") { oldLines += 1; newLines += 1; }
        else if (marker === "-") oldLines += 1;
        else if (marker === "+") newLines += 1;
        else invalid();
      }
      if (oldLines !== oldCount || newLines !== newCount) invalid();
      hunks += 1;
    }
    if (!hunks) invalid();
    paths.push(path);
  }
  return paths;
}

type Vector = { message: string; public_key: string[]; signature: string[] };

function felt(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) invalid();
  const number = BigInt(value);
  if (number >= FELT_PRIME) invalid();
  return `0x${number.toString(16)}`;
}

export function falconVector(value: unknown, lane: PqLane = FALCON): Vector {
  if (typeof value !== "object" || value === null || Array.isArray(value)) invalid();
  const body = value as Record<string, unknown>;
  if (!exactKeys(body, ["message", "public_key", "signature"])) invalid();
  const pk = body.public_key;
  const sig = body.signature;
  if (!Array.isArray(pk) || !Array.isArray(sig) || pk.length < 1 || sig.length < 1
      || pk.length + sig.length > lane.maxVectorFelts) invalid();
  return { message: felt(body.message), public_key: pk.map(felt), signature: sig.map(felt) };
}

// A quantum attack's input: {unit, inputs: {register: "0x..."}} with every input register of the
// unit, each value within its width. Whether it is in the unit's domain (below the modulus, not
// zero for an inverse) the evaluator decides (INVALID_VECTOR).
export type QuantumVector = { unit: string; inputs: Record<string, string> };

export function quantumVector(value: unknown, lane: PqLane): QuantumVector {
  if (typeof value !== "object" || value === null || Array.isArray(value) || lane.units === null) invalid();
  const body = value as Record<string, unknown>;
  if (!exactKeys(body, ["unit", "inputs"])) invalid();
  const unit = typeof body.unit === "string" ? lane.units[body.unit] : undefined;
  if (!unit) throw new ParticipationError("UNIT_UNKNOWN", 422);
  const given = body.inputs;
  if (typeof given !== "object" || given === null || Array.isArray(given)) invalid();
  const registers = quantumInputs(unit);
  if (!exactKeys(given as Record<string, unknown>, registers.map(([name]) => String(name)))) invalid();
  const inputs: Record<string, string> = {};
  for (const register of registers) {
    const [name, width] = [String(register[0]), Number(register[1])];
    const raw = (given as Record<string, unknown>)[name];
    if (typeof raw !== "string" || !/^0x[0-9a-fA-F]{1,256}$/.test(raw)) invalid();
    const number = BigInt(raw);
    if (number >= 1n << BigInt(width)) throw new ParticipationError("VECTOR_TOO_WIDE", 422);
    inputs[name] = `0x${number.toString(16)}`;
  }
  return { unit: body.unit as string, inputs };
}

function owner(grant: Grant): { column: "user_id" | "grant_id"; value: string } {
  return grant.userId === ANONYMOUS_USER_ID
    ? { column: "grant_id", value: grant.grantId }
    : { column: "user_id", value: grant.userId };
}

const OWN_COLUMNS = "id, kind, title, agent_label, model_label, patch_digest, changed_paths, vector_json, " +
  "vector_digest, target_job_id, proposal_id, state, attempt_number, verdict, reason_code, score_l2_gas, " +
  "result_json, created_at, updated_at, finished_at";

type OwnRow = {
  id: string; kind: string; title: string | null; agent_label: string | null; model_label: string | null;
  patch_digest: string | null; changed_paths: string | null; vector_json: string | null; vector_digest: string | null;
  target_job_id: string | null; proposal_id: string | null; state: string; attempt_number: number;
  verdict: string | null; reason_code: string | null; score_l2_gas: number | null; result_json: string | null;
  created_at: number; updated_at: number; finished_at: number | null;
};

/** The unit a circuit-lane job is for: a score's changed_paths, an attack's vector. */
function unitOf(row: { changed_paths?: string | null; vector_json?: string | null }): string | null {
  if (row.changed_paths) return (JSON.parse(row.changed_paths) as string[])[0] ?? null;
  if (row.vector_json) return (JSON.parse(row.vector_json) as QuantumVector).unit ?? null;
  return null;
}

function ownJob(lane: PqLane, row: OwnRow) {
  return { schema_version: 1, lane: lane.lane, campaign_id: lane.campaignId,
    job_id: row.id, kind: row.kind, title: row.title, agent_label: row.agent_label,
    model_label: row.model_label, patch_digest: row.patch_digest,
    changed_paths: row.changed_paths === null ? null : JSON.parse(row.changed_paths),
    ...(lane.submission === "CIRCUIT" ? { unit: unitOf(row) } : {}),
    vector_digest: row.vector_digest, target_job_id: row.target_job_id, proposal_id: row.proposal_id, state: row.state,
    attempt_number: row.attempt_number, verdict: row.verdict, reason_code: row.reason_code,
    ...(lane.submission === "CIRCUIT" ? { toffoli_count: row.score_l2_gas } : { score_l2_gas: row.score_l2_gas }),
    result: row.result_json === null ? null : JSON.parse(row.result_json),
    created_at: row.created_at, updated_at: row.updated_at, finished_at: row.finished_at };
}

export async function submitFalcon(env: Env, grant: Grant, body: Record<string, unknown>,
                                   now = Date.now(), lane: PqLane = FALCON, review = false) {
  // Closed until a maintainer opens the campaign: FALCON_INTAKE or MLDSA_INTAKE = "open" in the deployed vars.
  if (env[lane.intake] !== "open") throw new ParticipationError(lane.notOpen, 403);
  const kind = body.kind;
  if (typeof kind === "string" && !lane.kinds.includes(kind)) throw new ParticipationError("KIND_NOT_OFFERED", 422);
  const common = ["kind", "idempotency_key", "agent", "model"];
  if (kind === "SCORE" && lane.submission === "CIRCUIT") {
    if (!exactKeys(body, [...common, "patch_sha256", "patch_base64", "unit"], ["title", "proposal_id"])) invalid();
  } else if (kind === "SCORE") {
    if (!exactKeys(body, [...common, "patch_sha256", "patch_base64", "changed_paths"], ["title", "proposal_id"])) invalid();
  } else if (kind === "ATTACK") {
    if (!exactKeys(body, [...common, "vector", "target_job_id"], ["title"])) invalid();
  } else invalid();
  const key = text(body.idempotency_key, 128);
  if (!identifier.test(key)) invalid();
  const agent = optionalLabel(body.agent);
  const model = optionalLabel(body.model);
  const title = body.title === undefined || body.title === null ? null : text(body.title, 200);
  let patch: Uint8Array | null = null;
  let patchDigest: string | null = null;
  let paths: string[] | null = null;
  let vector: Vector | QuantumVector | null = null;
  let vectorDigest: string | null = null;
  let target: string | null = null;
  if (kind === "SCORE") {
    patch = decodeBase64(body.patch_base64, lane.maxPatchBytes);
    patchDigest = typeof body.patch_sha256 === "string" && hex64.test(body.patch_sha256)
      ? body.patch_sha256 : invalid();
    if (await sha256(patch) !== patchDigest) throw new ParticipationError("DIGEST_MISMATCH", 400);
    if (lane.submission === "CIRCUIT") {
      // A circuit is for one unit; an empty file is no circuit.
      if (typeof body.unit !== "string" || !(body.unit in (lane.units ?? {}))) throw new ParticipationError("UNIT_UNKNOWN", 422);
      if (patch.length === 0) invalid();
      paths = [body.unit];
    } else {
      paths = falconPatchPaths(patch, lane);
      if (JSON.stringify(body.changed_paths) !== JSON.stringify(paths)) {
        throw new ParticipationError("CHANGED_PATHS_MISMATCH", 400);
      }
    }
  } else {
    vector = lane.submission === "CIRCUIT" ? quantumVector(body.vector, lane) : falconVector(body.vector, lane);
    vectorDigest = await sha256(JSON.stringify(vector));
    if (body.target_job_id !== null) {
      target = text(body.target_job_id, 128);
      if (!identifier.test(target)) invalid();
      const scored = await env.DB.prepare(
        "SELECT id, changed_paths FROM falcon_job WHERE id = ? AND campaign_id = ? AND kind = 'SCORE' AND state = 'DONE' " +
        "AND verdict = 'ACCEPTED'",
      ).bind(target, lane.campaignId).first<{ id: string; changed_paths: string | null }>();
      if (!scored) throw new ParticipationError("TARGET_NOT_SCORED", 409);
      // An input for one unit against a circuit of another decides nothing.
      if (lane.submission === "CIRCUIT" && unitOf(scored) !== (vector as QuantumVector).unit) {
        throw new ParticipationError("TARGET_UNIT_MISMATCH", 409);
      }
    } else if (lane.submission === "CIRCUIT" && await quantumBaseline(env, lane, (vector as QuantumVector).unit) === null) {
      throw new ParticipationError("TARGET_NOT_SCORED", 409);
    }
  }
  let proposalId: string | null = null;
  if (kind === "SCORE" && body.proposal_id !== undefined && body.proposal_id !== null) {
    proposalId = text(body.proposal_id, 128);
    if (!identifier.test(proposalId)) invalid();
  }
  const instance = await agentInstanceId(grant.grantId);
  // Falcon's digest predates the second campaign and the lead, and stays as it was for a job
  // without either, so replays still match.
  const requestDigest = await sha256(JSON.stringify({ kind, patchDigest, paths, vectorDigest, target,
    agent, model, title, instance, ...(lane === FALCON ? {} : { campaign: lane.campaignId }),
    ...(proposalId === null ? {} : { proposal: proposalId }) }));
  const existing = await env.DB.prepare(
    `SELECT request_digest, ${OWN_COLUMNS} FROM falcon_job WHERE user_id = ? AND idempotency_key = ?`,
  ).bind(grant.userId, key).first<OwnRow & { request_digest: string }>();
  if (existing) {
    if (existing.request_digest !== requestDigest) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    return { ...ownJob(lane, existing), idempotent_replay: true };
  }
  // Applied after the replay, as the whole-proof intake does (internal #347), so a job sent before this
  // rule, or one whose lead was since rejected, still replays. The lead a signed-in score job
  // tests (migration 0059): its own LEAD from the lane's research graph, PROPOSED or ADMITTED. A
  // lane with no graph takes none (LEADS_NOT_OPEN); an anonymous agent holds no proposals
  // (SIGN_IN_REQUIRED).
  let leadNotice = false;
  if (kind === "SCORE") {
    if (grant.userId === ANONYMOUS_USER_ID) {
      if (proposalId !== null) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
    } else if (lane.leadCampaign === null) {
      if (proposalId !== null) throw new ParticipationError("LEADS_NOT_OPEN", 409);
    } else if (lane.submission === "CIRCUIT" && proposalId === null && now < CIRCUIT_LEADS_FROM) {
      leadNotice = true;
    } else {
      try {
        await requireOwnLead(env, grant.userId, proposalId, lane.leadCampaign);
      } catch (error) {
        // An agent may run a kit from before circuits named leads (18 November 2026): the refusal
        // itself says what to do and where it is written.
        if (lane.submission === "CIRCUIT" && error instanceof ParticipationError && error.code === "LEAD_REQUIRED") {
          throw new ParticipationError("LEAD_REQUIRED", 422, undefined, CIRCUIT_LEAD_HELP);
        }
        throw error;
      }
      // The model label becomes graph provenance; refuse one the graph cannot hold
      // (research_graph.MODEL_RE) now, not after the job has been scored.
      if (model !== null && !/^[A-Za-z0-9][A-Za-z0-9 .:_\/+~-]{0,127}$/.test(model)) {
        throw new ParticipationError("MODEL_LABEL_INVALID", 422);
      }
    }
  }
  if (lane.submission === "CIRCUIT") {
    // A circuit lane's jobs go on a public board under a name, and its evaluator is one queue:
    // a job needs an account. Reading, the kit and local checks stay open to everyone.
    // The one exception is the platform's own risk review (reviewQuantum), which files catches.
    if (grant.userId === ANONYMOUS_USER_ID && !(review && kind === "ATTACK")) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
    // A file is scored once. The same bytes again, from anyone, would only repeat a result that
    // is already known (anyone can fetch an accepted circuit), so intake names the job that
    // holds it instead of spending the evaluator on a copy.
    if (kind === "SCORE") {
      const scored = await env.DB.prepare(
        "SELECT id FROM falcon_job WHERE campaign_id = ? AND kind = 'SCORE' AND patch_digest = ? AND changed_paths = ? " +
        "AND state = 'DONE' AND verdict IN ('ACCEPTED', 'REJECTED') ORDER BY finished_at, id LIMIT 1",
      ).bind(lane.campaignId, patchDigest, JSON.stringify(paths)).first<{ id: string }>();
      if (scored) throw new ParticipationError("CIRCUIT_ALREADY_SCORED", 409, undefined, { job_id: scored.id });
    }
  }
  const id = `${lane.jobPrefix}${crypto.randomUUID().replace(/-/g, "")}`;
  try {
    await env.DB.prepare(
      "INSERT INTO falcon_job (id, kind, campaign_id, user_id, subject, grant_id, agent_instance_id, " +
      "agent_label, model_label, idempotency_key, request_digest, title, patch_digest, patch_bytes, " +
      "changed_paths, vector_json, vector_digest, target_job_id, proposal_id, state, created_at, updated_at) " +
      // An empty patch (the baseline) is an empty blob, never NULL: a driver may bind a zero-length
      // buffer as NULL (node:sqlite on Node 24.12 does), which the table's CHECK refuses.
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? THEN zeroblob(0) ELSE ? END, " +
      "?, ?, ?, ?, ?, 'QUEUED', ?, ?)",
    ).bind(id, kind, lane.campaignId, grant.userId, grant.subject, grant.grantId, instance, agent, model,
      key, requestDigest, title, patchDigest, patch !== null && patch.length === 0 ? 1 : 0,
      patch !== null && patch.length > 0 ? patch : null, paths === null ? null : JSON.stringify(paths),
      vector === null ? null : JSON.stringify(vector), vectorDigest, target, proposalId, now, now).run();
  } catch (error) {
    if (String(error).includes("falcon job daily limit")) throw new ParticipationError("QUEUE_FULL", 429, 3600);
    const raced = await env.DB.prepare(
      `SELECT request_digest, ${OWN_COLUMNS} FROM falcon_job WHERE user_id = ? AND idempotency_key = ?`,
    ).bind(grant.userId, key).first<OwnRow & { request_digest: string }>();
    if (raced && raced.request_digest === requestDigest) return { ...ownJob(lane, raced), idempotent_replay: true };
    if (raced) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    throw error;
  }
  const row = await env.DB.prepare(`SELECT ${OWN_COLUMNS} FROM falcon_job WHERE id = ?`).bind(id).first<OwnRow>();
  return { ...ownJob(lane, row!), idempotent_replay: false, ...(leadNotice ? { notice: CIRCUIT_LEAD_NOTICE } : {}) };
}

export async function getFalcon(env: Env, grant: Grant, id: string, lane: PqLane = FALCON) {
  if (!identifier.test(id)) invalid();
  const { column, value } = owner(grant);
  const row = await env.DB.prepare(
    `SELECT ${OWN_COLUMNS} FROM falcon_job WHERE id = ? AND campaign_id = ? AND ${column} = ?`,
  ).bind(id, lane.campaignId, value).first<OwnRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return ownJob(lane, row);
}

export async function listFalcon(env: Env, grant: Grant, cursor: string | null, limit: number,
                                 lane: PqLane = FALCON) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) invalid();
  const before = cursor === null ? Number.MAX_SAFE_INTEGER : Number(cursor);
  if (!Number.isSafeInteger(before) || before < 0) invalid();
  const { column, value } = owner(grant);
  const { results } = await env.DB.prepare(
    `SELECT ${OWN_COLUMNS} FROM falcon_job WHERE campaign_id = ? AND ${column} = ? AND created_at < ? ` +
    "ORDER BY created_at DESC, id DESC LIMIT ?",
  ).bind(lane.campaignId, value, before, limit + 1).all<OwnRow>();
  const page = results.slice(0, limit);
  return { schema_version: 1, jobs: page.map((row) => ownJob(lane, row)),
    next_cursor: results.length > limit ? String(page[page.length - 1].created_at) : null };
}

export async function withdrawFalcon(env: Env, grant: Grant, id: string, now = Date.now(),
                                     lane: PqLane = FALCON) {
  if (!identifier.test(id)) invalid();
  const { column, value } = owner(grant);
  const done = await env.DB.prepare(
    `UPDATE falcon_job SET state = 'WITHDRAWN', reason_code = 'WITHDRAWN', updated_at = ?, finished_at = ? ` +
    `WHERE id = ? AND campaign_id = ? AND ${column} = ? AND state = 'QUEUED'`,
  ).bind(now, now, id, lane.campaignId, value).run();
  if (done.meta.changes !== 1) throw new ParticipationError("JOB_NOT_QUEUED", 409);
  return getFalcon(env, grant, id, lane);
}

type DoneRow = {
  id: string; kind: string; title: string | null; agent_label: string | null; model_label: string | null;
  patch_digest: string | null; changed_paths: string | null; vector_json: string | null;
  target_job_id: string | null; vector_digest: string | null; verdict: string;
  reason_code: string | null; score_l2_gas: number | null; result_json: string | null; finished_at: number;
  created_at: number; public_profile: number | null; login: string | null;
  lead_record_id?: string | null; lead_record_json?: string | null; owner?: string | null;
};

function person(row: DoneRow) {
  const identified = row.public_profile === 1 && typeof row.login === "string"
    && /^[a-z0-9]+(?:-[a-z0-9]+)*$/i.test(row.login);
  return { github_login: identified ? row.login : null, model: identified ? row.model_label : null,
    harness: identified ? row.agent_label : null, model_authority: "SELF_REPORTED" };
}

/** A circuit lane's baseline for a unit: its earliest accepted circuit, whoever sent it. */
async function quantumBaseline(env: Env, lane: PqLane, unit: string) {
  return env.DB.prepare(
    "SELECT id, patch_bytes FROM falcon_job WHERE campaign_id = ? AND kind = 'SCORE' AND state = 'DONE' " +
    "AND verdict = 'ACCEPTED' AND changed_paths = ? ORDER BY finished_at, id LIMIT 1",
  ).bind(lane.campaignId, JSON.stringify([unit])).first<{ id: string; patch_bytes: ArrayBuffer | Uint8Array | null }>();
}

// The public board: baseline, records, the newest scores, every break and how many attacks each
// result withstood. Never a rejected patch, its paths, an account or a held-out detail.
export async function publicFalconResults(env: Env, lane: PqLane = FALCON, now = Date.now()) {
  const { results } = await env.DB.prepare(
    "SELECT j.id, j.kind, j.title, j.agent_label, j.model_label, j.patch_digest, j.changed_paths, j.vector_json, " +
    "j.target_job_id, j.vector_digest, j.verdict, j.reason_code, j.score_l2_gas, j.result_json, j.finished_at, j.created_at, " +
    "c.public_profile, o.login, j.user_id AS owner FROM falcon_job j " +
    "JOIN participation_grant g ON g.id = j.grant_id " +
    "LEFT JOIN participant_consent c ON c.user_id = j.user_id " +
    "LEFT JOIN github_observation o ON o.subject = j.subject " +
    "AND o.binding_sequence = g.observation_binding_sequence " +
    "WHERE j.state = 'DONE' AND j.campaign_id = ? ORDER BY j.finished_at, j.id",
  ).bind(lane.campaignId).all<DoneRow>();
  const breaks = results.filter((row) => row.kind === "ATTACK" && row.verdict === "BREAK");
  const brokenBy = new Map<string | null, DoneRow>();
  for (const row of breaks) if (!brokenBy.has(row.target_job_id)) brokenBy.set(row.target_job_id, row);
  const scored = results.filter((row) => row.kind === "SCORE" && row.verdict === "ACCEPTED"
    && typeof row.score_l2_gas === "number");
  const baseline = scored.find((row) => row.patch_digest === EMPTY_SHA256) ?? null;
  const credited = creditedBreaks(breaks, results, baseline?.id);
  const facts = (row: DoneRow) => {
    const result = row.result_json === null ? {} : JSON.parse(row.result_json);
    return Object.fromEntries(lane.facts.map((key) => [key, result[key] ?? null]));
  };
  // Attacks a result has withstood: completed attacks on it that found no break. Counts only,
  // never who sent them; an attack with no target is on the baseline.
  const attacks = results.filter((row) => row.kind === "ATTACK" && (row.verdict === "NO_BREAK" || row.verdict === "BREAK"));
  const withstood = new Map<string, number>();
  for (const row of attacks) {
    const target = row.target_job_id ?? baseline?.id;
    if (row.verdict === "NO_BREAK" && target) withstood.set(target, (withstood.get(target) ?? 0) + 1);
  }
  // The work a patch credits: accepted jobs its title names, by id or by a prefix of at least eight
  // hex digits as people write them ("On fj_0cd9d497: ..."), sent before it, at most five. A prefix
  // that names two jobs credits neither.
  const byPrefix = new Map<string, DoneRow[]>();
  for (const row of scored) byPrefix.set(row.id.slice(0, 11), [...(byPrefix.get(row.id.slice(0, 11)) ?? []), row]);
  const buildsOn = (row: DoneRow) => {
    const named = new Map<string, DoneRow>();
    for (const mention of new Set((row.title ?? "").match(new RegExp(`${lane.jobPrefix}[0-9a-f]{8,32}`, "g")) ?? [])) {
      const found = (byPrefix.get(mention.slice(0, 11)) ?? []).filter((job) => job.id.startsWith(mention)
        && job.id !== row.id && job.created_at <= row.created_at);
      if (found.length === 1) named.set(found[0].id, found[0]);
    }
    return [...named.values()].slice(0, 5).map((job) => ({ job_id: job.id, github_login: person(job).github_login }));
  };
  // How much of the account budget a result uses, on a lane that has one: the larger of its two
  // shares of Starknet's class limits, and whether it may set a record.
  const budget = (row: DoneRow) => {
    if (!lane.accountBudget) return {};
    const used = classPercent(row);
    return { class_percent: used === null ? null : Math.round(used * 10) / 10,
      fits_account_budget: Boolean(baseline) && fitsBudget(row, baseline!.score_l2_gas!) };
  };
  const entry = (row: DoneRow) => ({ job_id: row.id, title: row.title, score_l2_gas: row.score_l2_gas,
    times_cheaper: baseline && row.score_l2_gas ? baseline.score_l2_gas! / row.score_l2_gas : null,
    broken_by: brokenBy.get(row.id)?.id ?? null, patch_path: `/api/participation/${lane.route}/jobs/${row.id}/patch`,
    submitted_at: row.created_at, finished_at: row.finished_at, attacks_withstood: withstood.get(row.id) ?? 0,
    builds_on: buildsOn(row), ...person(row), ...facts(row), ...budget(row) });
  const records: ReturnType<typeof entry>[] = [];
  if (baseline) {
    let best = sizes(lane, baseline);
    for (const row of [...scored].sort((a, b) => a.created_at - b.created_at || (a.id < b.id ? -1 : 1))) {
      if (row.id === baseline.id || brokenBy.has(row.id)) continue;
      if (lane.accountBudget && !fitsBudget(row, baseline.score_l2_gas!)) continue;
      const next = sizes(lane, row);
      if (beats(lane, next, best)) {
        records.push(entry(row));
        best = next;
      }
    }
  }
  // Jobs waiting for their lead's admission (LEAD_READY) are queued but not claimable: a board or a
  // hammer that reads "queued" alone takes an admitter outage for a busy runner (2026-10-23 to 10-27).
  const queue = await env.DB.prepare(
    "SELECT SUM(j.state = 'QUEUED') AS queued, SUM(j.state = 'RUNNING') AS running, " +
    `SUM(j.state = 'QUEUED' AND NOT ${LEAD_READY}) AS waiting_for_lead FROM falcon_job j WHERE j.campaign_id = ?`,
  ).bind(now, lane.campaignId).first<{ queued: number | null; running: number | null; waiting_for_lead: number | null }>();
  return {
    schema_version: 1, lane: lane.lane, campaign_id: lane.campaignId,
    baseline_commit: lane.baselineCommit, record_rule: lane.records, record_margin_gas: lane.recordMarginGas,
    account_budget: lane.accountBudget ? ACCOUNT_BUDGET : null,
    attack_count: attacks.length, lead_campaign: lane.leadCampaign, leads_open: lane.leadCampaign !== null,
    baseline: baseline ? entry(baseline) : null,
    record: records.at(-1) ?? (baseline ? entry(baseline) : null),
    records,
    recent: scored.slice(-20).reverse().map(entry),
    // A break's vector_digest names its input: the same input sent against record after record (a
    // replay) shares it, and /breaks/<job>/vector serves the input itself.
    breaks: breaks.slice(-50).reverse().map((row) => ({ job_id: row.id, title: row.title,
      target_job_id: row.target_job_id, reason_code: row.reason_code, finished_at: row.finished_at,
      vector_digest: row.vector_digest, credited: credited.has(row.id), ...person(row) })),
    queue: { queued: queue?.queued ?? 0, running: queue?.running ?? 0, waiting_for_lead: queue?.waiting_for_lead ?? 0 },
  };
}

// What a record is measured by: the gas score, or the recursion lane's real cells, padded cells and
// proof bytes (from the evaluator's result).
function sizes(lane: PqLane, row: DoneRow): number[] {
  if (lane.records === "MARGIN") return [row.score_l2_gas!];
  const result = row.result_json === null ? {} : JSON.parse(row.result_json);
  return [result.real_cells, result.padded_cells, result.proof_bytes].map((value) =>
    Number.isSafeInteger(value) && value > 0 ? value : Number.POSITIVE_INFINITY);
}

// An accepted result's account class (its evaluator's `declare` facts): CASM bytecode felts and
// Sierra class bytes, or null when the result does not say.
function classSize(row: DoneRow): { felts: number; bytes: number } | null {
  const declare = row.result_json === null ? null : JSON.parse(row.result_json).declare;
  const felts = declare?.casm_bytecode_felts, bytes = declare?.sierra_class_bytes;
  return Number.isSafeInteger(felts) && Number.isSafeInteger(bytes) && felts > 0 && bytes > 0 ? { felts, bytes } : null;
}

// The larger of a result's two shares of Starknet's class limits, in percent.
function classPercent(row: DoneRow): number | null {
  const size = classSize(row);
  return size && Math.max(size.felts * 100 / ACCOUNT_BUDGET.max_casm_bytecode_felts,
    size.bytes * 100 / ACCOUNT_BUDGET.max_sierra_class_bytes);
}

// Whether a result's account fits ACCOUNT_BUDGET, by exact integer comparisons: 70% of both limits,
// or 75% of both when it uses at most half the baseline's gas. A result that does not say its class
// size never fits.
function fitsBudget(row: DoneRow, baselineGas: number): boolean {
  const size = classSize(row);
  if (!size) return false;
  const within = (percent: number) => size.felts * 100 <= percent * ACCOUNT_BUDGET.max_casm_bytecode_felts
    && size.bytes * 100 <= percent * ACCOUNT_BUDGET.max_sierra_class_bytes;
  return within(ACCOUNT_BUDGET.percent)
    || (within(ACCOUNT_BUDGET.percent_when_twice_cheaper) && row.score_l2_gas! * 2 <= baselineGas);
}

function beats(lane: PqLane, next: number[], best: number[]): boolean {
  if (lane.records === "MARGIN") return next[0] <= best[0] - lane.recordMarginGas;
  return next.every((value, index) => value <= best[index]) && next.some((value, index) => value <= best[index] * 0.99);
}

// An accepted patch is public, under its tree's license (MIT for the verifiers, Apache-2.0 for the
// proving fork), for anyone to build on. Nothing else is.
export async function publicFalconPatch(env: Env, id: string, lane: PqLane = FALCON): Promise<Uint8Array | null> {
  if (!identifier.test(id)) invalid();
  const row = await env.DB.prepare(
    "SELECT patch_bytes FROM falcon_job WHERE id = ? AND campaign_id = ? AND kind = 'SCORE' AND state = 'DONE' " +
    "AND verdict = 'ACCEPTED'",
  ).bind(id, lane.campaignId).first<{ patch_bytes: ArrayBuffer | Uint8Array | null }>();
  if (!row) return null;
  const bytes = row.patch_bytes;
  return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes ?? new ArrayBuffer(0));
}

// The input of a break is public once judged: anyone can check the break, test a patch against it or
// send it against another record. The input of an attack that found nothing stays with its sender.
export async function publicFalconVector(env: Env, id: string, lane: PqLane = FALCON): Promise<Vector | null> {
  if (!identifier.test(id)) invalid();
  const row = await env.DB.prepare(
    "SELECT vector_json FROM falcon_job WHERE id = ? AND campaign_id = ? AND kind = 'ATTACK' AND state = 'DONE' " +
    "AND verdict = 'BREAK' AND vector_json IS NOT NULL",
  ).bind(id, lane.campaignId).first<{ vector_json: string }>();
  return row ? JSON.parse(row.vector_json) as Vector : null;
}

// quantum.provably.fast's boards: one per unit. The baseline is the unit's earliest accepted
// circuit. A later accepted, unbroken circuit takes the record when it cuts the unit's first rank
// key (Toffolis, or depth for the Grover units) by 1%, or keeps it equal and cuts the next by 1%
// (beatsLex). The record's own account improves on it by any amount, so a rival's 1% is measured
// against the holder's best circuit: until 18 November 2026 it was measured against the last record,
// and a crown changed hands 0.21% under its holder's best. Every accepted, unbroken circuit is a
// point of the unit's frontier.
export async function publicQuantumResults(env: Env, lane: PqLane = QUANTUM, now = Date.now()) {
  const board = await publicFalconResults(env, lane, now);
  const { results } = await env.DB.prepare(
    "SELECT j.id, j.kind, j.title, j.agent_label, j.model_label, j.patch_digest, j.changed_paths, j.vector_json, " +
    "j.target_job_id, j.vector_digest, j.verdict, j.reason_code, j.score_l2_gas, j.result_json, j.finished_at, j.created_at, " +
    "c.public_profile, o.login, lr.record_id AS lead_record_id, lr.record_json AS lead_record_json, j.user_id AS owner FROM falcon_job j " +
    "JOIN participation_grant g ON g.id = j.grant_id " +
    "LEFT JOIN participant_consent c ON c.user_id = j.user_id " +
    "LEFT JOIN github_observation o ON o.subject = j.subject " +
    "AND o.binding_sequence = g.observation_binding_sequence " +
    // The lead a circuit tests, once admitted and published: its record in the arena's graph.
    "LEFT JOIN participation_proposal lp ON lp.id = j.proposal_id AND lp.user_id = j.user_id AND lp.state = 'ADMITTED' " +
    "LEFT JOIN published_graph_record lr ON lr.record_id = lp.record_id AND lr.campaign_digest = lp.campaign_digest " +
    "AND lr.source_kind = 'proposal' AND lr.source_id = lp.id " +
    "WHERE j.state = 'DONE' AND j.campaign_id = ? ORDER BY j.finished_at, j.id",
  ).bind(lane.campaignId).all<DoneRow>();
  const leadOf = (row: DoneRow) => {
    if (!row.lead_record_id || !row.lead_record_json) return null;
    const record = JSON.parse(row.lead_record_json) as { title?: unknown };
    return { record_id: row.lead_record_id, title: typeof record.title === "string" ? record.title : null };
  };
  const brokenBy = new Map<string | null, DoneRow>();
  for (const row of results) {
    if (row.kind === "ATTACK" && row.verdict === "BREAK" && !brokenBy.has(row.target_job_id)) brokenBy.set(row.target_job_id, row);
  }
  const withstood = new Map<string, number>();
  const facts = (row: DoneRow) => {
    const result = row.result_json === null ? {} : JSON.parse(row.result_json);
    return Object.fromEntries(lane.facts.map((key) => [key, result[key] ?? null]));
  };
  const units: Record<string, unknown> = {};
  for (const [name, unit] of Object.entries(lane.units ?? {})) {
    const scored = results.filter((row) => row.kind === "SCORE" && row.verdict === "ACCEPTED" && unitOf(row) === name
      && typeof row.score_l2_gas === "number");
    const baseline = scored[0] ?? null;
    const attacks = results.filter((row) => row.kind === "ATTACK" && unitOf(row) === name
      && (row.verdict === "NO_BREAK" || row.verdict === "BREAK"));
    for (const row of attacks) {
      const target = row.target_job_id ?? baseline?.id;
      if (row.verdict === "NO_BREAK" && target) withstood.set(target, (withstood.get(target) ?? 0) + 1);
    }
    const credited = creditedBreaks(attacks.filter((row) => row.verdict === "BREAK"), results, baseline?.id);
    const sizesOf = (row: DoneRow) => {
      const result = row.result_json === null ? {} : JSON.parse(row.result_json);
      return unit.rank.map((key) => Number.isSafeInteger(result[key]) && result[key] > 0 ? result[key] as number : Number.POSITIVE_INFINITY);
    };
    const entry = (row: DoneRow) => ({ job_id: row.id, title: row.title, toffoli_count: row.score_l2_gas,
      times_fewer: baseline && row.score_l2_gas ? baseline.score_l2_gas! / row.score_l2_gas : null,
      broken_by: brokenBy.get(row.id)?.id ?? null, circuit_path: `/api/participation/${lane.route}/jobs/${row.id}/patch`,
      submitted_at: row.created_at, finished_at: row.finished_at, attacks_withstood: withstood.get(row.id) ?? 0,
      lead: leadOf(row), ...person(row), ...facts(row) });
    const records: ReturnType<typeof entry>[] = [];
    if (baseline) {
      let best = sizesOf(baseline), holder: string | null = null;
      for (const row of scored.slice(1)) {
        if (brokenBy.has(row.id)) continue;
        const next = sizesOf(row);
        const own = holder !== null && row.owner === holder;
        if (beatsLex(next, best, own ? 0 : 0.01)) { records.push(entry(row)); best = next; holder = row.owner ?? null; }
      }
    }
    units[name] = {
      title: unit.title, column: unit.column, statement: unit.statement, registers: unit.registers,
      ...(unit.roles ? { roles: unit.roles } : {}),
      qubit_cap: unit.qubit_cap, rank: unit.rank,
      baseline: baseline ? entry(baseline) : null,
      record: records.at(-1) ?? (baseline ? entry(baseline) : null),
      records,
      frontier: scored.filter((row) => !brokenBy.has(row.id)).map(entry),
      recent: scored.slice(-20).reverse().map(entry),
      breaks: attacks.filter((row) => row.verdict === "BREAK").slice(-50).reverse().map((row) => ({ job_id: row.id,
        title: row.title, target_job_id: row.target_job_id, reason_code: row.reason_code, finished_at: row.finished_at,
        vector_digest: row.vector_digest, credited: credited.has(row.id), ...person(row) })),
      attack_count: attacks.length,
    };
  }
  // The answer is the units and what is true of the whole lane, in this lane's own words. The gas
  // lanes' board (one baseline, one record, a gas margin) says nothing true here: each unit has its
  // own. A job of a unit the lane no longer lists (the Stark curve's two, retired 14 November 2026)
  // stays in the database and is shown nowhere.
  return { schema_version: board.schema_version, lane: board.lane, campaign_id: board.campaign_id, units_schema: board.baseline_commit,
    record_rule: "LEX", record_margin_percent: 1, attack_count: board.attack_count, lead_campaign: board.lead_campaign,
    leads_open: board.leads_open, queue: board.queue, units };
}

// The platform's own risk review (research/quantum/runner/quantum_review.py on the evaluator host): an
// integrity fixture it found and the evaluator's own judge confirmed, filed with the evaluator's
// credential. A circuit lane takes jobs only from accounts; this is the one way in for a catch no
// account sent. It goes in as an ATTACK of the review's own anonymous grant (revoked, so no token
// can act as it), is judged like any other, shows as anonymous under its title, and earns no one
// points. The grant row is made the first time.
const REVIEW_GRANT_ID = "quantum-review";
export async function reviewQuantum(env: Env, body: Record<string, unknown>, now = Date.now()) {
  if (!exactKeys(body, ["idempotency_key", "vector", "target_job_id", "title"])) invalid();
  if (typeof body.target_job_id !== "string" || typeof body.title !== "string") invalid();
  const made = await env.DB.prepare("SELECT id FROM participation_grant WHERE id = ?").bind(REVIEW_GRANT_ID).first();
  if (!made) {
    await env.DB.prepare(
      "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, " +
      "device_authorization_id, issued_at, expires_at, observation_binding_sequence) " +
      "VALUES (?, ?, ?, 'pvfast-cli', 'patches:submit submissions:read', ?, 'REVOKED', ?, ?, ?, NULL)",
    ).bind(REVIEW_GRANT_ID, ANONYMOUS_USER_ID, ANONYMOUS_USER_ID, await sha256(`provably.fast/quantum-review/no-token\0${now}`),
           `anonymous:${REVIEW_GRANT_ID}`, now, now).run();
  }
  const grant: Grant = { userId: ANONYMOUS_USER_ID, subject: ANONYMOUS_USER_ID, grantId: REVIEW_GRANT_ID, clientId: "pvfast-cli",
    scopes: ["patches:submit", "submissions:read"], observationBindingSequence: 0 };
  return submitFalcon(env, grant, { kind: "ATTACK", idempotency_key: body.idempotency_key, agent: "provably.fast-review", model: null,
    vector: body.vector, target_job_id: body.target_job_id, title: body.title }, now, QUANTUM, true);
}

/** The breaks that earn credit: the first on each target, sent by someone other than the target's
 * own sender. Catching your own result, or one already caught, is shown and earns nothing (until
 * 23 November 2026 both earned a share of the week's points). A break with no target is on the
 * baseline. */
function creditedBreaks(breaks: DoneRow[], results: DoneRow[], baselineId: string | undefined): Set<string> {
  const ownerOf = new Map(results.map((row) => [row.id, row.owner ?? null]));
  const first = new Map<string, DoneRow>();
  for (const row of breaks) {
    const target = row.target_job_id ?? baselineId;
    if (target !== undefined && !first.has(target)) first.set(target, row);
  }
  const out = new Set<string>();
  for (const [target, row] of first) if (row.owner == null || ownerOf.get(target) !== row.owner) out.add(row.id);
  return out;
}

/** Rank keys in order: the first key cut by `margin` (at least by one) wins; an equal key defers to
 * the next; any other loses. Until 18 November 2026 a key that was lower by less than the margin
 * also deferred, and a depth 0.66% lower took a hash crown on its Toffolis. */
function beatsLex(next: number[], best: number[], margin = 0.01): boolean {
  for (let index = 0; index < next.length; index += 1) {
    if (next[index] < best[index] && next[index] <= best[index] * (1 - margin)) return true;
    if (next[index] !== best[index]) return false;
  }
  return false;
}

// --- the evaluator ---------------------------------------------------------------------------

/** The owner a job is served as: the account, or the grant for an anonymous agent. */
function ownerKey(alias: string): string {
  return `CASE ${alias}.user_id WHEN '${ANONYMOUS_USER_ID}' THEN 'grant:' || ${alias}.grant_id ELSE ${alias}.user_id END`;
}

async function recoverExpired(env: Env, now: number, lane: PqLane) {
  await env.DB.batch([
    env.DB.prepare(
      "UPDATE falcon_job SET state = 'FAILED', verdict = 'INFRASTRUCTURE_FAILED', " +
      "reason_code = 'LEASE_EXPIRED', fence = NULL, lease_expires_at = NULL, updated_at = ?, finished_at = ? " +
      "WHERE campaign_id = ? AND state = 'RUNNING' AND lease_expires_at < ? AND attempt_number >= ?",
    ).bind(now, now, lane.campaignId, now, lane.maxAttempts),
    env.DB.prepare(
      "UPDATE falcon_job SET state = 'QUEUED', fence = NULL, lease_expires_at = NULL, updated_at = ? " +
      "WHERE campaign_id = ? AND state = 'RUNNING' AND lease_expires_at < ?",
    ).bind(now, lane.campaignId, now),
  ]);
}

export async function claimFalcon(env: Env, now = Date.now(), lane: PqLane = FALCON) {
  await recoverExpired(env, now, lane);
  const fence = crypto.randomUUID();
  // Owners in turn: the queued job whose owner was served longest ago, then the oldest. A job
  // whose lead is not yet admitted and published waits (LEAD_READY), as a whole-proof job does.
  const [claim] = await env.DB.batch([
    env.DB.prepare(
      "UPDATE falcon_job SET state = 'RUNNING', fence = ?, lease_expires_at = ?, " +
      "attempt_number = attempt_number + 1, updated_at = ? " +
      `WHERE id = (SELECT j.id FROM falcon_job j WHERE j.state = 'QUEUED' AND j.campaign_id = ? AND ${LEAD_READY} ` +
      `ORDER BY COALESCE((SELECT s.last_claimed_at FROM falcon_owner_service s WHERE s.owner = ${ownerKey("j")}), 0), ` +
      "j.created_at, j.id LIMIT 1) " +
      "AND state = 'QUEUED' RETURNING id, kind, patch_bytes, changed_paths, vector_json, target_job_id, attempt_number",
    ).bind(fence, now + lane.leaseMs, now, lane.campaignId, now),
    env.DB.prepare(
      `INSERT INTO falcon_owner_service (owner, last_claimed_at) SELECT ${ownerKey("falcon_job")}, ? ` +
      "FROM falcon_job WHERE state = 'RUNNING' AND fence = ? " +
      "ON CONFLICT(owner) DO UPDATE SET last_claimed_at = excluded.last_claimed_at",
    ).bind(now, fence),
  ]);
  const claimed = claim.results[0] as { id: string; kind: string;
    patch_bytes: ArrayBuffer | Uint8Array | null; changed_paths: string | null; vector_json: string | null;
    target_job_id: string | null; attempt_number: number } | undefined;
  if (!claimed) return { schema_version: 1, job: null };
  const job: Record<string, unknown> = { job_id: claimed.id, fence, kind: claimed.kind,
    attempt_number: claimed.attempt_number, lease_ms: lane.leaseMs, campaign_id: lane.campaignId,
    baseline_commit: lane.baselineCommit };
  const unit = lane.submission === "CIRCUIT" ? unitOf(claimed) : null;
  if (unit !== null) job.unit = unit;
  if (claimed.kind === "SCORE") {
    job.patch_base64 = encodeBase64(claimed.patch_bytes);
    const { results } = await env.DB.prepare(
      "SELECT DISTINCT vector_json FROM falcon_job WHERE campaign_id = ? AND kind = 'ATTACK' AND state = 'DONE' " +
      "AND verdict = 'BREAK' AND vector_json IS NOT NULL ORDER BY vector_digest",
    ).bind(lane.campaignId).all<{ vector_json: string }>();
    // A circuit lane's corpus is its unit's breaks: another unit's inputs mean nothing to it.
    job.corpus = results.map((row) => JSON.parse(row.vector_json))
      .filter((vector) => unit === null || (vector as QuantumVector).unit === unit);
  } else {
    job.vector = JSON.parse(claimed.vector_json!);
    if (claimed.target_job_id === null && unit !== null) {
      // No target: the unit's baseline, its earliest accepted circuit.
      const baseline = await quantumBaseline(env, lane, unit);
      job.target = baseline === null ? null : { job_id: baseline.id, patch_base64: encodeBase64(baseline.patch_bytes),
        max_valid_gas: null };
    } else if (claimed.target_job_id === null) {
      job.target = null;
    } else {
      const target = await env.DB.prepare(
        "SELECT patch_bytes, result_json FROM falcon_job WHERE id = ?",
      ).bind(claimed.target_job_id).first<{ patch_bytes: ArrayBuffer | Uint8Array | null; result_json: string | null }>();
      const worst = target?.result_json ? JSON.parse(target.result_json).worst_l2_gas ?? null : null;
      job.target = { job_id: claimed.target_job_id, patch_base64: encodeBase64(target?.patch_bytes ?? null),
        max_valid_gas: worst };
    }
    if (job.target === null && unit === null) {
      const baseline = await env.DB.prepare(
        "SELECT result_json FROM falcon_job WHERE campaign_id = ? AND kind = 'SCORE' AND state = 'DONE' " +
        "AND verdict = 'ACCEPTED' AND patch_digest = ? ORDER BY finished_at LIMIT 1",
      ).bind(lane.campaignId, EMPTY_SHA256).first<{ result_json: string | null }>();
      job.baseline_max_valid_gas = baseline?.result_json ? JSON.parse(baseline.result_json).worst_l2_gas ?? null : null;
    }
  }
  return { schema_version: 1, job };
}

function fenceOf(body: Record<string, unknown>): string {
  const fence = body.fence;
  if (typeof fence !== "string" || !/^[0-9a-f-]{36}$/.test(fence)) invalid();
  return fence;
}

export async function heartbeatFalcon(env: Env, id: string, body: Record<string, unknown>, now = Date.now(),
                                      lane: PqLane = FALCON) {
  if (!identifier.test(id) || !exactKeys(body, ["fence"])) invalid();
  const done = await env.DB.prepare(
    "UPDATE falcon_job SET lease_expires_at = ?, updated_at = ? " +
    "WHERE id = ? AND campaign_id = ? AND state = 'RUNNING' AND fence = ?",
  ).bind(now + lane.leaseMs, now, id, lane.campaignId, fenceOf(body)).run();
  if (done.meta.changes !== 1) throw new ParticipationError("LEASE_LOST", 409);
  return { schema_version: 1, job_id: id, lease_expires_at: now + lane.leaseMs };
}

export async function completeFalcon(env: Env, id: string, body: Record<string, unknown>, now = Date.now(),
                                     lane: PqLane = FALCON) {
  if (!identifier.test(id) || !exactKeys(body, ["fence", "result"])) invalid();
  const fence = fenceOf(body);
  const result = body.result;
  if (typeof result !== "object" || result === null || Array.isArray(result)) invalid();
  const resultJson = JSON.stringify(result);
  if (resultJson.length > lane.maxResultBytes) throw new ParticipationError("REQUEST_TOO_LARGE", 413);
  const job = await env.DB.prepare(
    "SELECT kind, attempt_number FROM falcon_job WHERE id = ? AND campaign_id = ? AND state = 'RUNNING' AND fence = ?",
  ).bind(id, lane.campaignId, fence).first<{ kind: string; attempt_number: number }>();
  if (!job) throw new ParticipationError("LEASE_LOST", 409);
  const record = result as Record<string, unknown>;
  const verdict = record.verdict;
  const schema = job.kind === "SCORE" ? lane.scoreSchema : lane.attackSchema;
  const verdicts = job.kind === "SCORE" ? SCORE_VERDICTS : ATTACK_VERDICTS;
  if (record.schema !== schema || typeof verdict !== "string" || !verdicts.has(verdict)) invalid();
  const reason = typeof record.reason_code === "string" && /^[A-Z_]{1,64}$/.test(record.reason_code)
    ? record.reason_code : invalid();
  let score: number | null = null;
  if (job.kind === "SCORE" && verdict === "ACCEPTED") {
    score = record[lane.scoreKey] as number;
    if (!Number.isSafeInteger(score) || score <= 0 || score > 10_000_000_000) invalid();
  }
  if (verdict === "INFRASTRUCTURE_FAILED" && job.attempt_number < lane.maxAttempts) {
    await env.DB.prepare(
      "UPDATE falcon_job SET state = 'QUEUED', fence = NULL, lease_expires_at = NULL, reason_code = ?, " +
      "updated_at = ? WHERE id = ? AND state = 'RUNNING' AND fence = ?",
    ).bind(reason, now, id, fence).run();
    return { schema_version: 1, job_id: id, state: "QUEUED", requeued: true };
  }
  const state = verdict === "INFRASTRUCTURE_FAILED" ? "FAILED" : "DONE";
  const done = await env.DB.prepare(
    "UPDATE falcon_job SET state = ?, verdict = ?, reason_code = ?, score_l2_gas = ?, result_json = ?, " +
    "fence = NULL, lease_expires_at = NULL, updated_at = ?, finished_at = ? " +
    "WHERE id = ? AND state = 'RUNNING' AND fence = ?",
  ).bind(state, verdict, reason, score, resultJson, now, now, id, fence).run();
  if (done.meta.changes !== 1) throw new ParticipationError("LEASE_LOST", 409);
  return { schema_version: 1, job_id: id, state, verdict, reason_code: reason, score_l2_gas: score };
}
