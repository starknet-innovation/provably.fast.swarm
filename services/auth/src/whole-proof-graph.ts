// Whole-proof (Challenge 2) results as research graph experiments (internal #343).
//
// A signed-in whole-proof job names the admitted lead it tests (migration 0030). Once the
// evaluator measures it MEASURED_IMPROVEMENT or VALID_NOT_FASTER, the admitter asks this
// module to publish one EXPERIMENT for it. The Worker builds the record itself from D1:
// the maintainer never supplies a title, a finding, an author or an edge. The record
// keeps the graph's research campaign; its attempt is the job's evaluator result, which
// names the whole-proof contract it was measured under, and that contract must be one the
// Worker pins (active or retired by a rotation), so every frontier it names is in the
// published frontier history. The public results feed serves each published job's result
// so the site import can check the binding (research_graph.py, whole_proof_graph.py).
// A job whose patch is already in the frontier it was measured under publishes nothing: it
// measured that frontier against itself, so it leaves its lead without a verdict.
import type { Env } from "./auth.ts";
import { contractObjective, type Objective, SEASONS } from "./seasons.ts";
import {
  ACTIVE_INTERNAL_CONTRACT, contractOrUnavailable, EARLIER_INTERNAL_CONTRACTS,
} from "./internal-proof.ts";
import {
  ParticipationError, publicationSnapshot, recordBiomes, requireGraphCampaign,
} from "./participation.ts";
import { contributorOf, researchRecordId, sha256Text, snapshotId } from "./graph-record.ts";

const RESULT_DOMAIN = "provably.fast/internal-result/v1";
const MEASURED = "('MEASURED_IMPROVEMENT','VALID_NOT_FASTER')";
const PAGE = 100;
const hex64 = /^[0-9a-f]{64}$/;
const jobId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type Score = { primary_ratio: number; lower95: number; upper95: number;
  peak_memory_bytes?: number; frontier_peak_memory_bytes?: number };
type Source = {
  id: string; subject: string; model_label: string | null; campaign_digest: string;
  policy_digest: string; source_map_digest: string; scorer_digest: string;
  state: string; reason_code: string; result_json: string; result_digest: string;
  created_at: number; patch_digest: string; lead_decided_at: number;
  proposal_record_id: string; lead_record_json: string;
};

function corrupt(): never { throw new ParticipationError("INTAKE_CORRUPT", 500); }

// The frontier (commit, and its time as a share of the unmodified prover's) of the pinned
// contract (active or retired by a rotation) a job was scored under, matched on all four
// digests as the leaderboard matches them; null when no pinned contract has that identity.
export async function contractFrontier(job: Pick<Source, "campaign_digest" | "policy_digest"
  | "source_map_digest" | "scorer_digest">): Promise<{ commit: string; ratio: number } | null> {
  const active = await contractOrUnavailable(ACTIVE_INTERNAL_CONTRACT).catch(() => null);
  const pinned = [...EARLIER_INTERNAL_CONTRACTS, ...(active ? [active] : [])].find((contract) =>
    contract.campaignDigest === job.campaign_digest && contract.policyDigest === job.policy_digest
    && contract.sourceMapDigest === job.source_map_digest
    && contract.scorerDigest === job.scorer_digest);
  return pinned?.frontier ?? null;
}

// The promotion rules, as whole_proof_graph.better_score and promote_frontier.check_score
// apply them. Memory season, smaller first: a job beats the frontier when its peak is at most
// 99% of the frontier's in the same job and it proves no slower than the unmodified prover
// (upper95 times the frontier's own ratio to the unmodified prover is at most 1). Time season:
// the slow end of its interval is at most 0.99 of the frontier's time and its peak at most
// 1.01 of the frontier's.
export function wholeProofBetterScore(score: Score, frontierRatio: number, objective: Objective = "memory") {
  const { peak_memory_bytes: peak, frontier_peak_memory_bytes: frontierPeak } = score;
  if (peak === undefined || frontierPeak === undefined) return false;
  if (objective === "time") return score.upper95 <= 0.99 && peak / frontierPeak <= 1.01;
  return peak / frontierPeak <= 0.99 && score.upper95 * frontierRatio <= 1;
}

// The verdict edge an experiment draws to its lead (whole_proof_graph.verdict).
export function wholeProofSupports(state: string, score: Score, frontierRatio: number,
                                   objective: Objective = "memory") {
  if (objective === "time") return wholeProofBetterScore(score, frontierRatio, objective);
  return state === "MEASURED_IMPROVEMENT" || wholeProofBetterScore(score, frontierRatio, objective);
}

// Byte-identical to whole_proof_graph.experiment_text: one patch against one frontier.
export function wholeProofExperimentText(state: string, score: Score, frontier: string,
                                         frontierRatio: number, objective: Objective = "memory") {
  let measured = `The evaluator measured ${score.primary_ratio.toFixed(4)} of frontier `
    + `${frontier.slice(0, 8)}'s time (95% CI ${score.lower95.toFixed(4)}-${score.upper95.toFixed(4)})`;
  if (score.peak_memory_bytes !== undefined && score.frontier_peak_memory_bytes !== undefined) {
    measured += ` and a peak of ${(score.peak_memory_bytes / 2 ** 30).toFixed(2)} GiB against its `
      + `${(score.frontier_peak_memory_bytes / 2 ** 30).toFixed(2)} GiB in the same job`;
  }
  if (objective === "time") {
    if (wholeProofBetterScore(score, frontierRatio, objective)) {
      return { summary: "The whole proof was measured faster than the frontier in no more memory.",
        finding: `${measured}; the slow end of its interval was at least 1% faster than that `
          + "frontier and its peak stayed within the frontier's." };
    }
    const { peak_memory_bytes: peak, frontier_peak_memory_bytes: frontierPeak } = score;
    if (peak !== undefined && frontierPeak !== undefined && peak / frontierPeak > 1.01
        && score.upper95 <= 0.99) {
      return { summary: "The whole proof was faster but needed more memory than the frontier.",
        finding: `${measured}; it was faster, but its peak was above that frontier's, which `
          + "this season does not allow." };
    }
    return { summary: "The whole proof stayed valid but was not measured faster than the frontier.",
      finding: `${measured}; it was not at least 1% faster than that frontier, which says `
        + "nothing about other frontiers." };
  }
  if (state === "MEASURED_IMPROVEMENT") {
    return { summary: "The whole proof was measured faster than the frontier.",
      finding: `${measured}; every session was at least 1% faster than that frontier.` };
  }
  if (wholeProofBetterScore(score, frontierRatio)) {
    return { summary: "The whole proof needed less memory than the frontier.",
      finding: `${measured}; it needed at least 1% less memory than that frontier and proved `
        + "no slower than the unmodified prover." };
  }
  return { summary: "The whole proof stayed valid but was not measured faster than the frontier.",
    finding: `${measured}; it was not at least 1% faster than that frontier, which says `
      + "nothing about other frontiers." };
}

const hostedAgent = async (id: string) => `hosted-agent-${(await sha256Text(id)).slice(0, 24)}`;

// The patches already in a frontier: those of every promotion up to it in the published history,
// one first-parent chain from the pinned base (whole_proof_graph.patch_in_frontier). Job 0a5943be
// resubmitted the patch promoted as 55720f34, was timed against 55720f34 itself and refuted its
// own lead (2026-10-11).
function frontierPatches(commit: string): ReadonlySet<string> {
  for (const season of SEASONS) {
    const patches = new Set<string>();
    for (const entry of season.frontiers) {
      if (entry.patch_sha256 !== null) patches.add(entry.patch_sha256);
      if (entry.commit === commit) return patches;
    }
  }
  return new Set();
}

async function patchInFrontier(job: Source): Promise<boolean> {
  const frontier = await contractFrontier(job);
  return frontier !== null && frontierPatches(frontier.commit).has(job.patch_digest);
}

// When a job's attempt began: its intake, or, for a job sent before its lead was admitted,
// its first claim, which waits for the admission (internal-proof.ts LEAD_READY). The graph
// requires an attempt to postdate the lead's admission (research_graph.py). A job sent after
// the admission keeps its intake time, so every row already published is unchanged.
const ATTEMPT_AT = "(CASE WHEN p.decided_at IS NULL OR j.created_at > p.decided_at THEN j.created_at "
  + "ELSE (SELECT MIN(e.recorded_at) FROM internal_proof_event e WHERE e.job_id = j.id "
  + "AND e.reason_code = 'EVALUATOR_CLAIMED') END)";

// A measured job that names an admitted, published lead whose decision predates its attempt.
const SOURCE_SQL = "SELECT j.rowid AS cursor, j.id, j.subject, j.model_label, j.campaign_digest, "
  + "j.policy_digest, j.source_map_digest, j.scorer_digest, j.state, j.reason_code, "
  + `j.result_json, j.result_digest, ${ATTEMPT_AT} AS created_at, j.patch_digest, `
  + "p.decided_at AS lead_decided_at, "
  + "p.record_id AS proposal_record_id, g.record_json AS lead_record_json "
  + "FROM internal_proof_job j "
  + "JOIN participation_proposal p ON p.id = j.proposal_id AND p.user_id = j.user_id "
  + `AND p.state = 'ADMITTED' AND p.decided_at IS NOT NULL AND p.decided_at < ${ATTEMPT_AT} `
  + "JOIN published_graph_record g ON g.record_id = p.record_id "
  + "AND g.source_kind = 'proposal' AND g.source_id = p.id AND g.campaign_digest = p.campaign_digest "
  + `WHERE j.state IN ${MEASURED} AND j.result_json IS NOT NULL AND j.record_id IS NULL `
  + "AND g.campaign_digest = ?";

// Owner export: measured, lead-bound jobs not yet in the graph, paged by insertion
// order so a job the admitter leaves for a human never hides later ones, and without
// the jobs whose patch is already in their frontier. Ids, digests and the evaluator
// result only; never patch bytes.
export async function wholeProofCandidates(env: Env, graphCampaign: string, cursor = 0) {
  const { results } = await env.DB.prepare(
    `${SOURCE_SQL} AND j.rowid > ? ORDER BY j.rowid LIMIT ?`,
  ).bind(graphCampaign, cursor, PAGE).all<Source & { cursor: number }>();
  const candidates = [];
  for (const row of results) if (!await patchInFrontier(row)) candidates.push(row);
  return { schema_version: 1, kind: "whole-proof", rows: candidates.map((row) => ({
    job_id: row.id, subject: row.subject, campaign_digest: row.campaign_digest,
    state: row.state, reason_code: row.reason_code, result_json: row.result_json,
    result_digest: row.result_digest, created_at: row.created_at,
    model_label: row.model_label, patch_digest: row.patch_digest,
    proposal_record_id: row.proposal_record_id, proposal_admitted_at: row.lead_decided_at,
  })), next_cursor: results.length === PAGE ? results[results.length - 1].cursor : null };
}

async function checkedScore(row: Source): Promise<Score> {
  if (!jobId.test(row.id) || !hex64.test(row.result_digest)
      || await sha256Text(`${RESULT_DOMAIN}\0${row.result_json}`) !== row.result_digest) corrupt();
  let score: Record<string, unknown>;
  try { score = JSON.parse(row.result_json); } catch { corrupt(); }
  const ratios = [score.lower95, score.primary_ratio, score.upper95];
  if (!ratios.every((value) => typeof value === "number" && Number.isFinite(value) && value > 0)
      || (ratios as number[]).some((value, index) => index > 0 && value < (ratios as number[])[index - 1])
      || (row.state === "MEASURED_IMPROVEMENT" && Number(score.upper95) >= 1)
      || ["peak_memory_bytes", "frontier_peak_memory_bytes"].some((key) => key in score
        && !(Number.isSafeInteger(score[key]) && Number(score[key]) > 0))) corrupt();
  return score as Score;
}

export async function admitWholeProofExperiment(env: Env, body: Record<string, unknown>) {
  const valid = Object.keys(body).sort().join(",")
      === "campaign_digest,expected_snapshot_id,job_id,result_digest"
    && typeof body.campaign_digest === "string" && hex64.test(body.campaign_digest)
    && (body.expected_snapshot_id === null
      || (typeof body.expected_snapshot_id === "string" && hex64.test(body.expected_snapshot_id)))
    && typeof body.job_id === "string" && jobId.test(body.job_id)
    && typeof body.result_digest === "string" && hex64.test(body.result_digest);
  if (!valid) throw new ParticipationError("REQUEST_INVALID", 400);
  const campaign = body.campaign_digest as string;
  const expected = body.expected_snapshot_id as string | null;
  await requireGraphCampaign(env, campaign);
  const state = await publicationSnapshot(env, campaign);
  if ((state?.snapshot_id ?? null) !== expected) throw new ParticipationError("SNAPSHOT_STALE", 409);
  const source = await env.DB.prepare(`${SOURCE_SQL} AND j.id = ? AND j.result_digest = ?`)
    .bind(campaign, body.job_id, body.result_digest).first<Source>();
  if (!source) throw new ParticipationError("EXPERIMENT_SOURCE_CONFLICT", 409);
  // Only a contract the Worker pins names a frontier the published history holds.
  const frontier = await contractFrontier(source);
  if (frontier === null) throw new ParticipationError("CONTRACT_UNKNOWN", 409);
  if (frontierPatches(frontier.commit).has(source.patch_digest)) {
    throw new ParticipationError("PATCH_IN_FRONTIER", 409);
  }
  const score = await checkedScore(source);
  let lead: Record<string, unknown>;
  try { lead = JSON.parse(source.lead_record_json); } catch { corrupt(); }
  if (lead.record_id !== source.proposal_record_id || lead.record_type !== "LEAD"
      || lead.campaign_digest !== campaign || typeof lead.campaign_id !== "string"
      || typeof lead.title !== "string") corrupt();
  const sequence = state?.sequence ?? 0;
  let title = `Experiment: ${lead.title}`;
  if ([...title].length > 160) title = [...title].slice(0, 157).join("").trimEnd() + "...";
  const objective = contractObjective(source.campaign_digest) ?? "memory";
  const text = wholeProofExperimentText(source.state, score, frontier.commit, frontier.ratio, objective);
  const model = source.model_label || "self-reported model unavailable";
  const timestamp = new Date().toISOString();
  const record: Record<string, unknown> = {
    schema_version: 2, record_id: "", campaign_id: lead.campaign_id, campaign_digest: campaign,
    sequence, created_at: timestamp, admitted_at: timestamp, record_type: "EXPERIMENT", title,
    summary: text.summary,
    author: { contributor: contributorOf(source.subject), role: "OPEN_EXPLORER",
      provenance: { instance_id: await hostedAgent(source.id), agent: null,
        model: { value: model, assurance: "SELF_REPORTED" }, harness: null } },
    visibility: "CAMPAIGN", island_id: null,
    // Inherited from the lead it tests, never chosen (internal #350).
    biomes: recordBiomes(lead),
    parents: [
      { edge_type: "TESTS", record_id: source.proposal_record_id, note: null },
      // Faster, or a better score, supports the lead; whole_proof_graph.verdict.
      { edge_type: wholeProofSupports(source.state, score, frontier.ratio, objective) ? "SUPPORTS" : "REFUTES",
        record_id: source.proposal_record_id, note: null },
    ],
    evidence_refs: [{ kind: "ATTEMPT_RECORD", digest: source.result_digest,
      label: "evaluator-owned whole-proof result" }],
    payload: { attempt_id: source.id, attempt_record_digest: source.result_digest,
      finding: text.finding, submitter_note: null },
  };
  const recordId = await researchRecordId(record);
  record.record_id = recordId;
  const snapshot = await snapshotId(campaign, state?.snapshot_id ?? null, [{
    sequence: sequence + 1, record_id: recordId, source_kind: null, source_id: null, record,
  }]);
  const now = Date.now();
  const results = await env.DB.batch([
    // The job claim comes first and is guarded by the snapshot, so a concurrent
    // publication or a second admission turns every later write into a no-op.
    env.DB.prepare(
      "UPDATE internal_proof_job SET record_id = ? WHERE id = ? AND record_id IS NULL "
      + `AND result_digest = ? AND state IN ${MEASURED} AND ((? IS NULL AND NOT EXISTS `
      + "(SELECT 1 FROM publication_state WHERE campaign_digest = ?)) OR EXISTS (SELECT 1 FROM "
      + "publication_state WHERE campaign_digest = ? AND snapshot_id = ?))",
    ).bind(recordId, source.id, source.result_digest, expected, campaign, campaign, expected),
    env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, "
      + "published_at) SELECT ?, ?, ?, ?, ? WHERE changes() = 1",
    ).bind(sequence + 1, recordId, campaign, JSON.stringify(record), now),
    env.DB.prepare(
      "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
      + "SELECT ?, ?, ?, ? WHERE changes() = 1 "
      + "ON CONFLICT(campaign_digest) DO UPDATE SET "
      + "snapshot_id = excluded.snapshot_id, sequence = excluded.sequence, "
      + "published_at = excluded.published_at",
    ).bind(campaign, snapshot, sequence + 1, now),
  ]);
  if (results.length !== 3 || results.some((row) => row.meta.changes !== 1)) {
    throw new ParticipationError("EXPERIMENT_SOURCE_CONFLICT", 409);
  }
  return { schema_version: 1, job_id: source.id, record_id: recordId, published: 1,
    snapshot_id: snapshot, sequence: sequence + 1 };
}

// Public: the evaluator result behind every published whole-proof EXPERIMENT, in
// publication order. The same fields the leaderboard already publishes, plus the job id,
// the contract digest and the exact result bytes, so anyone can recompute the digest the
// record binds. Never the patch, its paths or the account.
// One campaign's graph (internal #461): the requested or default campaign.
export async function wholeProofGraphResults(env: Env, campaign: string | null, cursor: number) {
  if (!Number.isSafeInteger(cursor) || cursor < 0) throw new ParticipationError("REQUEST_INVALID", 400);
  const { results } = await env.DB.prepare(
    "SELECT g.sequence, j.id AS job_id, j.campaign_digest, j.state, j.reason_code, j.result_json, "
    + `j.result_digest, ${ATTEMPT_AT} AS created_at, j.model_label, j.patch_digest `
    + "FROM internal_proof_job j JOIN published_graph_record g ON g.record_id = j.record_id "
    + "LEFT JOIN participation_proposal p ON p.id = j.proposal_id AND p.user_id = j.user_id "
    + `WHERE g.campaign_digest = ? AND g.sequence > ? AND j.state IN ${MEASURED} `
    + "ORDER BY g.sequence LIMIT ?",
  ).bind(campaign, cursor, PAGE).all<Record<string, unknown> & { sequence: number }>();
  return { schema_version: 1, truth_label: "EVALUATOR_RESULTS_OF_PUBLISHED_EXPERIMENTS",
    rows: results.map(({ sequence: _, ...row }) => row),
    next_cursor: results.length === PAGE ? results[results.length - 1].sequence : null };
}
