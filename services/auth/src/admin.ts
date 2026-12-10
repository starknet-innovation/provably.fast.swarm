// Maintainer-only publication routes (CONTRACT §4). Authenticated by a
// separately provisioned owner secret in constant time, never a participant
// grant, never requestable through the device flow, and the routes refuse to
// exist (404) when the secret is not configured so an unprovisioned Worker
// cannot be probed into revealing whether admin exists.
import type { Env } from "./auth.ts";
import {
  agentInstanceId,
  createRerunSubmission,
  EVALUATION_POLICY,
  IDENTITY_DIGEST_VERSION,
  leadParents,
  PARTICIPATION_PREFIX,
  ParticipationError,
  proposalBiomes,
  publicationSnapshot,
  recordBiomes,
  requireActiveBiomes,
  requireGraphCampaign,
  retireBiomeClaim,
  syncBiomeRegistry,
} from "./participation.ts";
import { FROZEN_RESULT_POLICIES } from "./result-content.ts";
import { moderateBulletin, publishOutcome, suspendBulletinWrites } from "./bulletin.ts";
import { admitDiscussion, discussionCandidates } from "./discussion.ts";
import { contributorOf, researchRecordId, sha256Text, snapshotId } from "./graph-record.ts";
import { admitWholeProofExperiment, wholeProofCandidates } from "./whole-proof-graph.ts";
import { rejectLeadJobs } from "./internal-proof.ts";

const MAX_ADMIN_BODY_BYTES = 1_048_576;
// A maintainer export page: up to EXPORT_PAGE_ROWS rows (two for submissions, which carry their
// patch bytes), cut to whole rows within EXPORT_PAGE_BYTES, since the maintainer client reads at
// most 1 MiB of a response (remote_maintain._request). The lead admitters read each export from
// its start every cycle: at two rows a page they sent about 242,000 requests a day by 2026-10-15.
const EXPORT_PAGE_ROWS = 100;
const SUBMISSION_EXPORT_PAGE_ROWS = 2;
const EXPORT_PAGE_BYTES = 768 * 1024;

// One export page: the rows that fit, and the cursor after the last of them when the query may
// have more (it filled its limit) or the byte budget cut it. Always at least one row, so the
// cursor moves.
export function exportPage(
  kind: string, rows: Record<string, unknown>[], limit: number, budget = EXPORT_PAGE_BYTES,
) {
  const encoder = new TextEncoder();
  let bytes = 0;
  let kept = 0;
  for (const row of rows) {
    const size = encoder.encode(JSON.stringify(row)).length + 1;
    if (kept > 0 && bytes + size > budget) break;
    bytes += size;
    kept += 1;
  }
  const page = rows.slice(0, kept);
  const more = kept < rows.length || rows.length === limit;
  return { schema_version: 1, kind, rows: page,
    next_cursor: more && page.length ? page[page.length - 1].sequence : null };
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [left, right] = await Promise.all([a, b].map(async (value) =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))));
  let mismatch = 0;
  for (let index = 0; index < left.length; index += 1) {
    mismatch |= left[index] ^ right[index];
  }
  return mismatch === 0;
}

export async function requireAdmin(env: Env, request: Request): Promise<string> {
  const secret = (env as Env & { PARTICIPATION_PUBLISH_SECRET?: string })
    .PARTICIPATION_PUBLISH_SECRET;
  if (!secret || secret.length < 32) {
    throw new ParticipationError("NOT_FOUND", 404);
  }
  const header = request.headers.get("X-Maintainer-Token") ?? "";
  if (!header || !(await constantTimeEqual(header, secret))) {
    throw new ParticipationError("AUTHENTICATION_REQUIRED", 401);
  }
  // This is a private pseudonymous audit identifier, not authentication
  // material. It is safe only because the separately provisioned maintainer
  // secret has high entropy and the input is domain-separated. The digest may
  // be retained in evaluator-private events but must never enter public APIs.
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(`provably.fast/maintainer/v1\0${secret}`),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export type MaintainerPublishBody = {
  campaign_digest: string;
  expected_snapshot_id: string | null;
  records: {
    record_id: string;
    source_kind: "proposal" | "submission";
    source_id: string;
    record: Record<string, unknown>;
  }[];
};

type MaintainerAdmitLeadBody = {
  campaign_digest: string;
  expected_snapshot_id: string | null;
  proposal_id: string;
  record_id: string;
  record: Record<string, unknown>;
};

type MaintainerAdmitExperimentBody = {
  campaign_digest: string;
  expected_snapshot_id: string | null;
  submission_id: string;
  result_digest: string;
};

async function requestBody(request: Request): Promise<Record<string, unknown>> {
  try {
    const declared = Number(request.headers.get("Content-Length") ?? "0");
    if (Number.isFinite(declared) && declared > MAX_ADMIN_BODY_BYTES) {
      throw new ParticipationError("REQUEST_TOO_LARGE", 413);
    }
    if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json") {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const reader = request.body?.getReader();
    if (!reader) throw new ParticipationError("REQUEST_INVALID", 400);
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_ADMIN_BODY_BYTES) {
          throw new ParticipationError("REQUEST_TOO_LARGE", 413);
        }
        chunks.push(value);
      }
    } finally {
      await reader.cancel().catch(() => undefined);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    const body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
    return body as Record<string, unknown>;
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
}

function bytesToBase64(value: unknown): string {
  // D1 returns BLOB columns as ArrayBuffer in production workerd and as a
  // plain Array under local dev (wrangler --local). Every accepted shape
  // must contain integer bytes 0-255; anything else is a corrupt stored
  // representation and must surface as INTAKE_CORRUPT, never as coerced
  // base64 reaching the maintainer export.
  let bytes: Uint8Array | null = null;
  if (value instanceof Uint8Array) {
    bytes = value;
  } else if (value instanceof ArrayBuffer) {
    bytes = new Uint8Array(value);
  } else if (Array.isArray(value)) {
    if (!value.every((entry): entry is number =>
      typeof entry === "number" && Number.isInteger(entry)
      && entry >= 0 && entry <= 255)) {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    bytes = Uint8Array.from(value as number[]);
  }
  if (!bytes) throw new ParticipationError("INTAKE_CORRUPT", 500);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function exportedAgentInstance(row: Record<string, unknown>): Promise<string | null> {
  const version = row.identity_digest_version;
  if (version === null || version === undefined) return null;
  if (version !== IDENTITY_DIGEST_VERSION
      || typeof row.grant_id !== "string" || row.grant_id.length === 0) {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  return agentInstanceId(row.grant_id);
}

function parsedPlacement(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  try { return JSON.parse(String(value)); } catch { return null; }
}

function exactKeys(value: unknown, keys: string[]): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value as Record<string, unknown>).sort().join(",") === [...keys].sort().join(",");
}

type MeasuredState = "RESEARCH_CANDIDATE" | "VALID_NOT_FASTER";
type ReproductionResult = "REPRODUCED" | "NOT_REPRODUCED" | "INCONCLUSIVE";
const isMeasuredState = (value: unknown): value is MeasuredState =>
  value === "RESEARCH_CANDIDATE" || value === "VALID_NOT_FASTER";
const isReproductionResult = (value: unknown): value is ReproductionResult =>
  value === "REPRODUCED" || value === "NOT_REPRODUCED" || value === "INCONCLUSIVE";

// The v1 reproduction relation for two checked, stable measured results,
// mirroring research_graph.py (same outcome and reason, same patch, then
// reproduction_measurements_match). The Worker derives it only to refuse a
// maintainer claim that contradicts the retained evidence; Python computes and
// validates the graph first (internal #272).
function reproductionVerdict(subject: Record<string, unknown>, rerun: Record<string, unknown>,
                             maxRelativeMad: number): Exclude<ReproductionResult, "INCONCLUSIVE"> {
  const left = subject.measurement as Record<string, unknown>;
  const right = rerun.measurement as Record<string, unknown>;
  const leftSpeedup = left.speedup as number;
  const rightSpeedup = right.speedup as number;
  const matches = subject.status === rerun.status
    && subject.reason_code === rerun.reason_code
    && subject.patch_digest === rerun.patch_digest
    && left.metric === right.metric && left.unit === right.unit
    && left.stable === true && right.stable === true
    && Math.abs(rightSpeedup - leftSpeedup) / leftSpeedup <= 2 * maxRelativeMad;
  return matches ? "REPRODUCED" : "NOT_REPRODUCED";
}

// Shared by admit-experiment and admit-reproduction: the retained terminal
// result content must be exactly the evaluator's sanitized result for this
// job, submission and campaign, with a stable measurement on the frozen metric.
async function checkedTerminalResult(source: {
  job_id: string; campaign_id: string; evaluation_state: string; content_json: string;
}, body: { submission_id: string; campaign_digest: string; result_digest: string },
expectedModel: string) {
  if (!isMeasuredState(source.evaluation_state)) throw new ParticipationError("INTAKE_CORRUPT", 500);
  let result: Record<string, unknown>;
  try {
    result = JSON.parse(source.content_json) as Record<string, unknown>;
  } catch {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  const agent = result.agent as Record<string, unknown>;
  const measurement = result.measurement as Record<string, unknown>;
  const policy = typeof result.campaign_id === "string"
    ? FROZEN_RESULT_POLICIES[result.campaign_id] : undefined;
  if (!exactKeys(result, ["schema_version", "truth_label", "job_id", "submission_id",
        "campaign_id", "campaign_digest", "patch_digest", "status", "reason_code",
        "result_record_digest", "changed_paths", "agent", "measurement", "gates", "provenance"])
      || result.schema_version !== 1
      || result.truth_label !== "EVALUATOR_OWNED_RESEARCH_RESULT"
      || result.job_id !== source.job_id
      || result.submission_id !== body.submission_id
      || result.campaign_id !== source.campaign_id
      || result.campaign_digest !== body.campaign_digest
      || result.status !== source.evaluation_state
      || result.reason_code !== (source.evaluation_state === "RESEARCH_CANDIDATE"
        ? "IMPROVEMENT_FLOOR_CLEARED" : "IMPROVEMENT_FLOOR_NOT_CLEARED")
      || await sha256Text(source.content_json) !== body.result_digest
      || typeof result.result_record_digest !== "string"
      || !/^[0-9a-f]{64}$/.test(result.result_record_digest)
      || !agent || typeof agent !== "object" || Array.isArray(agent)
      || !exactKeys(agent, ["label", "model", "authority"])
      || agent.model !== expectedModel || agent.authority !== "SELF_REPORTED"
      || !measurement || typeof measurement !== "object" || Array.isArray(measurement)
      || typeof measurement.metric !== "string" || measurement.metric.length === 0
      || typeof measurement.speedup !== "number" || !Number.isFinite(measurement.speedup)
      || measurement.speedup <= 0 || measurement.stable !== true
      || !policy || measurement.metric !== policy.metric) {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  return { result, measurement: measurement as { metric: string; speedup: number },
    policy, recordDigest: result.result_record_digest as string };
}

async function contentDigest(domain: string, value: unknown): Promise<string> {
  const canonical = (item: unknown): string => {
    if (item === null || typeof item === "boolean" || typeof item === "number"
        || typeof item === "string") return JSON.stringify(item);
    if (Array.isArray(item)) return `[${item.map(canonical).join(",")}]`;
    if (typeof item === "object") {
      return `{${Object.keys(item as Record<string, unknown>).sort().map((key) =>
        `${JSON.stringify(key)}:${canonical((item as Record<string, unknown>)[key])}`).join(",")}}`;
    }
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  };
  const bytes = new TextEncoder().encode(`${domain}\0${canonical(value)}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hostedAuthor(subject: unknown, role: string, instanceId: string, model: string) {
  return {
    contributor: contributorOf(subject), role,
    provenance: { instance_id: instanceId, agent: null,
      model: { value: model, assurance: "SELF_REPORTED" }, harness: null },
  };
}

const hostedAgentId = async (submissionId: string) =>
  `hosted-agent-${(await sha256Text(submissionId)).slice(0, 24)}`;

// The person a stored record names: a v2 contributor, or a v1 github- actor.
function ownedBy(record: Record<string, unknown>, subject: unknown): boolean {
  const author = record.author as Record<string, unknown>;
  const v2 = record.schema_version === 2;
  return exactKeys(author, v2 ? ["contributor", "provenance", "role"] : ["actor_id", "model", "role"])
    && author[v2 ? "contributor" : "actor_id"] === `github-${subject}`;
}

// A maintainer-built record (admit-lead, publish) must be v2, name its intake's
// owner as contributor, and carry the executor the server derives for that
// intake: the grant's agt_ instance for a proposal, the hosted executor for a
// submission. A v1 record after the cutover is refused, never stored. No
// attestation path exists yet, so every provenance label must be null or
// SELF_REPORTED; a stronger claim is refused rather than published.
async function requireServerIdentity(record: Record<string, unknown>, kind: "proposal" | "submission",
  sourceId: string, owner: Record<string, unknown>) {
  const author = record.author as Record<string, unknown> | null;
  const provenance = author && typeof author === "object" && !Array.isArray(author)
    ? author.provenance as Record<string, unknown> | null : null;
  if (record.schema_version !== 2) throw new ParticipationError("RECORD_SCHEMA_RETIRED", 409);
  const contributor = contributorOf(owner.subject);
  const instance = kind === "proposal" ? await exportedAgentInstance(owner) : await hostedAgentId(sourceId);
  if (!provenance || typeof provenance !== "object" || Array.isArray(provenance)
      || author!.contributor !== contributor
      || provenance.instance_id !== instance) {
    throw new ParticipationError("AUTHOR_MISMATCH", 409);
  }
  for (const field of ["agent", "model", "harness"]) {
    const label = provenance[field] as Record<string, unknown> | null;
    if (label !== null && (typeof label !== "object" || Array.isArray(label)
        || label.assurance !== "SELF_REPORTED")) {
      throw new ParticipationError("ASSURANCE_UNSUPPORTED", 409);
    }
  }
}

export async function adminRoute(request: Request, env: Env, path: string): Promise<Response | null> {
  if (!path.startsWith(`${PARTICIPATION_PREFIX}/admin/`)) return null;
  const maintainerDigest = await requireAdmin(env, request);
  const respond = (value: unknown, status = 200) => Response.json(value, { status });
  // Admin boundary invariant: only the separately provisioned maintainer
  // principal reaches these exact routes. Every body is bounded and typed.
  // Publication is append-only and may reference only intake already admitted
  // under the same campaign and canonical record id. This boundary publishes
  // research records; it never evaluates, executes, scores, or promotes code.
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/admit-lead`) {
    const body = await requestBody(request) as MaintainerAdmitLeadBody;
    const valid = exactKeys(body, ["campaign_digest", "expected_snapshot_id", "proposal_id",
      "record_id", "record"])
      && typeof body.campaign_digest === "string"
      && /^[0-9a-f]{64}$/.test(body.campaign_digest)
      && (body.expected_snapshot_id === null
        || (typeof body.expected_snapshot_id === "string"
          && /^[0-9a-f]{64}$/.test(body.expected_snapshot_id)))
      && typeof body.proposal_id === "string"
      && /^[A-Za-z0-9_-]{1,128}$/.test(body.proposal_id)
      && typeof body.record_id === "string"
      && /^[A-Za-z0-9_-]{1,128}$/.test(body.record_id)
      && body.record && typeof body.record === "object" && !Array.isArray(body.record)
      && body.record.record_id === body.record_id
      && body.record.campaign_digest === body.campaign_digest;
    if (!valid) throw new ParticipationError("REQUEST_INVALID", 400);

    await requireGraphCampaign(env, body.campaign_digest);
    const state = await publicationSnapshot(env, body.campaign_digest);
    if ((state?.snapshot_id ?? null) !== body.expected_snapshot_id) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    const proposal = await env.DB.prepare(
      "SELECT subject, grant_id, identity_digest_version, body FROM participation_proposal "
      + "WHERE id = ? AND campaign_digest = ? AND state = 'PROPOSED'",
    ).bind(body.proposal_id, body.campaign_digest).first<Record<string, unknown>>();
    if (!proposal) throw new ParticipationError("ADMISSION_STATE_CONFLICT", 409);
    await requireServerIdentity(body.record, "proposal", body.proposal_id, proposal);
    // The published citations are the ones intake checked (internal #346): the same
    // edges in the same order. Key order is not compared, because a replay
    // from the admitter's ledger arrives with sorted keys.
    const proposalBody = JSON.parse(String(proposal.body));
    // A proposal becomes a record of its own kind: LEAD or SOURCE (internal #348).
    if (body.record.record_type !== proposalBody.kind) {
      throw new ParticipationError("RECORD_TYPE_MISMATCH", 409);
    }
    const proposed = leadParents(proposalBody.parents);
    const recorded = body.record.parents;
    if (!Array.isArray(recorded) || recorded.length !== proposed.length
        || proposed.some((edge, index) => {
          const actual = recorded[index];
          return actual === null || typeof actual !== "object" || Array.isArray(actual)
            || Object.keys(actual).length !== 3
            || actual.edge_type !== edge.edge_type || actual.record_id !== edge.record_id
            || actual.note !== edge.note;
        })) {
      throw new ParticipationError("CITATION_MISMATCH", 409);
    }
    // The published tags are the ones intake checked (internal #350): the proposal's
    // own, or a combination lead's union, recomputed from the same published
    // records. A tag whose biome retired since intake is refused here too;
    // the admitter has already checked it against the map ledger.
    const tags = await proposalBiomes(env, body.campaign_digest, proposalBody.kind, proposalBody, proposed);
    if (!Array.isArray(body.record.biomes) || JSON.stringify(body.record.biomes) !== JSON.stringify(tags)) {
      throw new ParticipationError("BIOMES_MISMATCH", 409);
    }
    await requireActiveBiomes(env, body.campaign_digest, tags);
    const startSequence = state?.sequence ?? 0;
    if (body.record.sequence !== startSequence) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    const snapshot = await snapshotId(body.campaign_digest, state?.snapshot_id ?? null, [{
      sequence: startSequence + 1,
      record_id: body.record_id,
      source_kind: "proposal",
      source_id: body.proposal_id,
      record: body.record,
    }]);
    const now = Date.now();
    const expectedSnapshot = body.expected_snapshot_id;
    const results = await env.DB.batch([
      // Repeat the snapshot predicate inside the transaction. A concurrent
      // publication makes this and both changes()-guarded writes no-ops.
      env.DB.prepare(
        "UPDATE participation_proposal SET state = 'ADMITTED', record_id = ?, "
        + "decision_reason = NULL, decided_at = ? "
        + "WHERE id = ? AND campaign_digest = ? AND state = 'PROPOSED' AND ("
        + "(? IS NULL AND NOT EXISTS (SELECT 1 FROM publication_state WHERE campaign_digest = ?)) OR "
        + "EXISTS (SELECT 1 FROM publication_state "
        + "WHERE campaign_digest = ? AND snapshot_id = ?))",
      ).bind(body.record_id, now, body.proposal_id, body.campaign_digest,
        expectedSnapshot, body.campaign_digest, body.campaign_digest, expectedSnapshot),
      env.DB.prepare(
        "INSERT INTO published_graph_record "
        + "(sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
        + "SELECT ?, ?, 'proposal', ?, ?, ?, ? WHERE changes() = 1",
      ).bind(startSequence + 1, body.record_id, body.proposal_id,
        body.campaign_digest, JSON.stringify(body.record), now),
      env.DB.prepare(
        "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
        + "SELECT ?, ?, ?, ? WHERE changes() = 1 "
        + "ON CONFLICT(campaign_digest) DO UPDATE SET "
        + "snapshot_id = excluded.snapshot_id, sequence = excluded.sequence, "
        + "published_at = excluded.published_at",
      ).bind(body.campaign_digest, snapshot, startSequence + 1, now),
    ]);
    if (results.length !== 3 || results.some((result) => result.meta.changes !== 1)) {
      throw new ParticipationError("ADMISSION_STATE_CONFLICT", 409);
    }
    return respond({ schema_version: 1, proposal_id: body.proposal_id,
      record_id: body.record_id, state: "ADMITTED", published: 1,
      snapshot_id: snapshot, sequence: startSequence + 1 });
  }
  // Maintainer-created hosted re-run (internal #272 step 2a). Participant requests come
  // with the /reruns route (step 3); both share createRerunSubmission and the
  // database guard. The job waits in MANUAL_REVIEW_REQUIRED for the usual
  // evaluation-decision and evaluation-queue routes.
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/rerun`) {
    const body = await requestBody(request);
    if (!exactKeys(body, ["subject_record_id", "requester_github_user_id"])
        || typeof body.subject_record_id !== "string"
        || !/^rgr1_[0-9a-f]{64}$/.test(body.subject_record_id)
        || typeof body.requester_github_user_id !== "string"
        || !/^[1-9][0-9]{0,15}$/.test(body.requester_github_user_id)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const requester = await env.DB.prepare(
      'SELECT a."userId" AS user_id, a."accountId" AS subject, '
      + "(SELECT MAX(binding_sequence) FROM github_observation o WHERE o.subject = a.\"accountId\") AS binding "
      + 'FROM account a WHERE a."providerId" = \'github\' AND a."accountId" = ?',
    ).bind(body.requester_github_user_id).first<{ user_id: string; subject: string; binding: number | null }>();
    if (!requester || !Number.isSafeInteger(requester.binding)) {
      throw new ParticipationError("IDENTITY_OBSERVATION_REQUIRED", 409);
    }
    return respond(await createRerunSubmission(env, {
      userId: requester.user_id, subject: requester.subject,
      grantId: "maintainer-rerun", clientId: "maintainer",
      observationBindingSequence: requester.binding as number, actorDigest: maintainerDigest,
    }, body.subject_record_id), 201);
  }

  // Publish a terminal hosted re-run as a REPRODUCTION of its subject's
  // EXPERIMENT (internal #272). Graph semantics stay Python's: the maintainer computes
  // `result` with research_graph's reproduction relation and validates the
  // graph before calling; the Worker checks shape, binds the retained result
  // exactly as admit-experiment does, and publishes atomically.
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/admit-reproduction`) {
    const body = await requestBody(request) as MaintainerAdmitExperimentBody & { result: unknown };
    const valid = exactKeys(body, ["campaign_digest", "expected_snapshot_id", "submission_id",
      "result_digest", "result"])
      && typeof body.campaign_digest === "string" && /^[0-9a-f]{64}$/.test(body.campaign_digest)
      && (body.expected_snapshot_id === null
        || (typeof body.expected_snapshot_id === "string"
          && /^[0-9a-f]{64}$/.test(body.expected_snapshot_id)))
      && typeof body.submission_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(body.submission_id)
      && typeof body.result_digest === "string" && /^[0-9a-f]{64}$/.test(body.result_digest)
      && isReproductionResult(body.result);
    if (!valid || !isReproductionResult(body.result)) throw new ParticipationError("REQUEST_INVALID", 400);
    const claimed: ReproductionResult = body.result;
    await requireGraphCampaign(env, body.campaign_digest);
    const state = await publicationSnapshot(env, body.campaign_digest);
    if ((state?.snapshot_id ?? null) !== body.expected_snapshot_id) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    const source = await env.DB.prepare(
      "SELECT s.model_label, s.subject, t.id AS subject_submission_id, t.record_id AS subject_record_id, "
      + "t.model_label AS subject_model_label, g.record_json AS subject_record_json, "
      + "j.id AS job_id, j.campaign_id, j.created_at AS attempt_created_at, "
      + "j.state AS evaluation_state, r.content_json, tj.id AS subject_job_id, "
      + "tj.campaign_id AS subject_campaign_id, tj.created_at AS subject_attempt_created_at, "
      + "tj.state AS subject_state, tj.result_digest AS subject_result_digest, "
      + "tr.content_json AS subject_content_json "
      + "FROM participation_submission s "
      + "JOIN participation_submission t ON t.id = s.rerun_of_submission_id "
      + "AND t.state = 'ADMITTED' AND t.record_id IS NOT NULL "
      + "JOIN published_graph_record g ON g.record_id = t.record_id "
      + "AND g.source_kind = 'submission' AND g.source_id = t.id "
      + "AND g.campaign_digest = s.campaign_digest "
      + "JOIN evaluation_job tj ON tj.submission_id = t.id "
      + "AND tj.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
      + "JOIN evaluation_result_content tr ON tr.job_id = tj.id "
      + "AND tr.attempt_number = tj.attempt_number AND tr.fence = tj.fence "
      + "AND tr.digest = tj.result_digest "
      + "JOIN evaluation_job j ON j.submission_id = s.id "
      + "JOIN evaluation_result_content r ON r.job_id = j.id "
      + "AND r.attempt_number = j.attempt_number AND r.fence = j.fence "
      + "AND r.digest = j.result_digest "
      + "WHERE s.id = ? AND s.campaign_digest = ? AND s.state = 'AWAITING_REVIEW' "
      + "AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') AND j.result_digest = ?",
    ).bind(body.submission_id, body.campaign_digest, body.result_digest).first<{
      model_label: string | null; subject: string; subject_submission_id: string; subject_record_id: string;
      subject_model_label: string | null; subject_record_json: string; job_id: string;
      campaign_id: string; attempt_created_at: number; evaluation_state: string; content_json: string;
      subject_job_id: string; subject_campaign_id: string; subject_attempt_created_at: number;
      subject_state: string; subject_result_digest: string; subject_content_json: string;
    }>();
    if (!source) throw new ParticipationError("REPRODUCTION_SOURCE_CONFLICT", 409);
    let subjectRecord: Record<string, unknown>;
    try {
      subjectRecord = JSON.parse(source.subject_record_json) as Record<string, unknown>;
    } catch {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    if (subjectRecord.record_id !== source.subject_record_id
        || subjectRecord.record_type !== "EXPERIMENT"
        || subjectRecord.campaign_digest !== body.campaign_digest
        || typeof subjectRecord.title !== "string") {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    const expectedAgent = await hostedAgentId(body.submission_id);
    const expectedModel = source.model_label || "self-reported model unavailable";
    const { result, measurement, policy, recordDigest } = await checkedTerminalResult(source, body, expectedModel);
    // The subject's retained result gets the same binding checks, and the
    // re-run must strictly postdate it.
    const subject = await checkedTerminalResult({
      job_id: source.subject_job_id, campaign_id: source.subject_campaign_id,
      evaluation_state: source.subject_state, content_json: source.subject_content_json,
    }, { submission_id: source.subject_submission_id, campaign_digest: body.campaign_digest,
      result_digest: source.subject_result_digest },
    source.subject_model_label || "self-reported model unavailable");
    if (source.attempt_created_at <= source.subject_attempt_created_at
        || subject.result.campaign_id !== result.campaign_id) {
      throw new ParticipationError("REPRODUCTION_SOURCE_CONFLICT", 409);
    }
    // Refuse any claim the retained evidence contradicts.
    if (claimed !== reproductionVerdict(subject.result, result, policy.maxRelativeMad)) {
      throw new ParticipationError("REPRODUCTION_VERDICT_MISMATCH", 409);
    }
    const startSequence = state?.sequence ?? 0;
    let title = `Re-run: ${String(subjectRecord.title).replace(/^Experiment: /, "")}`;
    if ([...title].length > 160) title = [...title].slice(0, 157).join("").trimEnd() + "...";
    const timestamp = new Date().toISOString();
    // The record is never refused for naming the experiment's contributor:
    // independence is derived from the two contributors
    // (research_graph.reproduction_is_independent), and a same-person re-run
    // is a re-measurement (internal #345). An author may re-run their own submission
    // once, outside the two slots kept for others (migration 0025).
    const record: Record<string, unknown> = {
      schema_version: 2,
      record_id: "",
      campaign_id: result.campaign_id,
      campaign_digest: body.campaign_digest,
      sequence: startSequence,
      created_at: timestamp,
      admitted_at: timestamp,
      record_type: "REPRODUCTION",
      title,
      summary: "The evaluator re-built and re-measured the published experiment's retained patch.",
      author: hostedAuthor(source.subject, "REPRODUCER", expectedAgent, expectedModel),
      visibility: "CAMPAIGN",
      island_id: null,
      // Inherited from the experiment it re-runs, never chosen (internal #350).
      biomes: recordBiomes(subjectRecord),
      parents: [{ edge_type: "REPRODUCES", record_id: source.subject_record_id, note: null }],
      evidence_refs: [{
        kind: "ATTEMPT_RECORD", digest: recordDigest, label: "evaluator-owned terminal result",
      }],
      payload: {
        subject_record_id: source.subject_record_id,
        attempt_id: source.job_id,
        attempt_record_digest: recordDigest,
        result: claimed,
        method: "HOSTED_RERUN: a participant-requested fresh build and measurement of the "
          + "subject's retained patch under the frozen campaign. Never independent for "
          + "FINALIST_HANDOFF.",
        finding: `The re-run measured ${measurement.speedup.toFixed(4)}x on ${measurement.metric} `
          + `(${source.evaluation_state}); the reproduction relation found ${claimed}.`,
      },
    };
    const recordId = await researchRecordId(record);
    record.record_id = recordId;
    const snapshot = await snapshotId(body.campaign_digest, state?.snapshot_id ?? null, [{
      sequence: startSequence + 1, record_id: recordId,
      source_kind: "submission", source_id: body.submission_id, record,
    }]);
    const now = Date.now();
    const expectedSnapshot = body.expected_snapshot_id;
    const results = await env.DB.batch([
      env.DB.prepare(
        "UPDATE participation_submission SET state = 'ADMITTED', record_id = ?, "
        + "decision_reason = NULL, decided_at = ?, updated_at = ? "
        + "WHERE id = ? AND campaign_digest = ? AND state = 'AWAITING_REVIEW' "
        + "AND rerun_of_submission_id = ? "
        + "AND EXISTS (SELECT 1 FROM evaluation_job j JOIN evaluation_result_content r "
        + "ON r.job_id = j.id AND r.attempt_number = j.attempt_number "
        + "AND r.fence = j.fence AND r.digest = j.result_digest "
        + "WHERE j.submission_id = participation_submission.id "
        + "AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
        + "AND j.result_digest = ?) AND ((? IS NULL AND NOT EXISTS "
        + "(SELECT 1 FROM publication_state WHERE campaign_digest = ?)) OR EXISTS "
        + "(SELECT 1 FROM publication_state "
        + "WHERE campaign_digest = ? AND snapshot_id = ?))",
      ).bind(recordId, now, now, body.submission_id, body.campaign_digest,
        source.subject_submission_id, body.result_digest, expectedSnapshot,
        body.campaign_digest, body.campaign_digest, expectedSnapshot),
      env.DB.prepare(
        "INSERT INTO published_graph_record "
        + "(sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
        + "SELECT ?, ?, 'submission', ?, ?, ?, ? WHERE changes() = 1",
      ).bind(startSequence + 1, recordId, body.submission_id,
        body.campaign_digest, JSON.stringify(record), now),
      env.DB.prepare(
        "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
        + "SELECT ?, ?, ?, ? WHERE changes() = 1 "
        + "ON CONFLICT(campaign_digest) DO UPDATE SET "
        + "snapshot_id = excluded.snapshot_id, sequence = excluded.sequence, "
        + "published_at = excluded.published_at",
      ).bind(body.campaign_digest, snapshot, startSequence + 1, now),
    ]);
    if (results.length !== 3 || results.some((row) => row.meta.changes !== 1)) {
      throw new ParticipationError("REPRODUCTION_SOURCE_CONFLICT", 409);
    }
    return respond({ schema_version: 1, submission_id: body.submission_id,
      record_id: recordId, state: "ADMITTED", published: 1,
      snapshot_id: snapshot, sequence: startSequence + 1 });
  }

  if (request.method === "POST"
      && path === `${PARTICIPATION_PREFIX}/admin/admit-whole-proof-experiment`) {
    return respond(await admitWholeProofExperiment(env, await requestBody(request)));
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/admit-experiment`) {
    const body = await requestBody(request) as MaintainerAdmitExperimentBody;
    const valid = exactKeys(body, ["campaign_digest", "expected_snapshot_id", "submission_id",
      "result_digest"])
      && typeof body.campaign_digest === "string"
      && /^[0-9a-f]{64}$/.test(body.campaign_digest)
      && (body.expected_snapshot_id === null
        || (typeof body.expected_snapshot_id === "string"
          && /^[0-9a-f]{64}$/.test(body.expected_snapshot_id)))
      && typeof body.submission_id === "string"
      && /^[A-Za-z0-9_-]{1,128}$/.test(body.submission_id)
      && typeof body.result_digest === "string"
      && /^[0-9a-f]{64}$/.test(body.result_digest);
    if (!valid) throw new ParticipationError("REQUEST_INVALID", 400);

    await requireGraphCampaign(env, body.campaign_digest);
    const state = await publicationSnapshot(env, body.campaign_digest);
    if ((state?.snapshot_id ?? null) !== body.expected_snapshot_id) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    const source = await env.DB.prepare(
      "SELECT s.proposal_id, s.model_label, s.subject, p.record_id AS proposal_record_id, "
      + "p.decided_at AS lead_decided_at, j.id AS job_id, j.campaign_id, "
      + "j.created_at AS attempt_created_at, "
      + "j.state AS evaluation_state, j.result_digest, r.content_json, "
      + "g.record_json AS lead_record_json, s.submitter_note "
      + "FROM participation_submission s "
      + "JOIN participation_proposal p ON p.id = s.proposal_id "
      + "AND p.campaign_digest = s.campaign_digest AND p.state = 'ADMITTED' "
      + "AND p.decided_at IS NOT NULL "
      + "JOIN published_graph_record g ON g.record_id = p.record_id "
      + "AND g.source_kind = 'proposal' AND g.source_id = p.id "
      + "AND g.campaign_digest = p.campaign_digest "
      + "JOIN evaluation_job j ON j.submission_id = s.id "
      + "AND j.created_at > p.decided_at "
      + "JOIN evaluation_result_content r ON r.job_id = j.id "
      + "AND r.attempt_number = j.attempt_number AND r.fence = j.fence "
      + "AND r.digest = j.result_digest "
      + "WHERE s.id = ? AND s.campaign_digest = ? AND s.state = 'AWAITING_REVIEW' "
      + "AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
      + "AND j.result_digest = ?",
    ).bind(body.submission_id, body.campaign_digest, body.result_digest).first<{
      proposal_id: string; model_label: string | null; subject: string; proposal_record_id: string;
      lead_decided_at: number; job_id: string; campaign_id: string; attempt_created_at: number;
      evaluation_state: string; result_digest: string; content_json: string;
      lead_record_json: string; submitter_note: string | null;
    }>();
    if (!source) throw new ParticipationError("EXPERIMENT_SOURCE_CONFLICT", 409);
    let lead: Record<string, unknown>;
    try {
      lead = JSON.parse(source.lead_record_json) as Record<string, unknown>;
    } catch {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    const expectedAgent = await hostedAgentId(body.submission_id);
    const expectedModel = source.model_label || "self-reported model unavailable";
    const { result, measurement, policy } = await checkedTerminalResult(source, body, expectedModel);
    const claimEdge = source.evaluation_state === "RESEARCH_CANDIDATE" ? "SUPPORTS" : "REFUTES";
    if (source.attempt_created_at <= source.lead_decided_at
        || lead.record_id !== source.proposal_record_id
        || lead.record_type !== "LEAD"
        || lead.campaign_digest !== body.campaign_digest
        || typeof lead.title !== "string") {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    const startSequence = state?.sequence ?? 0;
    let title = `Experiment: ${lead.title}`;
    if ([...title].length > 160) {
      title = [...title].slice(0, 157).join("").trimEnd() + "...";
    }
    const speedup = measurement.speedup.toFixed(4);
    const floor = policy.minimumSpeedup.toFixed(4);
    const cleared = source.evaluation_state === "RESEARCH_CANDIDATE";
    const timestamp = new Date().toISOString();
    const record: Record<string, unknown> = {
      schema_version: 2,
      record_id: "",
      campaign_id: result.campaign_id,
      campaign_digest: body.campaign_digest,
      sequence: startSequence,
      created_at: timestamp,
      admitted_at: timestamp,
      record_type: "EXPERIMENT",
      title,
      summary: cleared
        ? "The evaluator measured a stable result that cleared the frozen floor."
        : "The change stayed valid but did not clear the frozen speedup floor.",
      author: hostedAuthor(source.subject, "OPEN_EXPLORER", expectedAgent, expectedModel),
      visibility: "CAMPAIGN",
      island_id: null,
      // Inherited from the lead it tests, never chosen (internal #350); the admitter's
      // pre-check (remote_maintain.build_experiment_record) does the same.
      biomes: recordBiomes(lead),
      parents: [
        { edge_type: "TESTS", record_id: source.proposal_record_id, note: null },
        { edge_type: claimEdge, record_id: source.proposal_record_id, note: null },
      ],
      evidence_refs: [{
        kind: "ATTEMPT_RECORD", digest: result.result_record_digest,
        label: "evaluator-owned terminal result",
      }],
      payload: {
        attempt_id: source.job_id,
        attempt_record_digest: result.result_record_digest,
        finding: `The evaluator measured ${speedup}x on ${measurement.metric}; `
          + `the frozen ${floor}x improvement floor was ${cleared ? "cleared" : "not cleared"}.`,
        // Self-reported by the submitter (internal #347), kept apart from the finding.
        submitter_note: source.submitter_note,
      },
    };
    const recordId = await researchRecordId(record);
    record.record_id = recordId;
    const snapshot = await snapshotId(body.campaign_digest, state?.snapshot_id ?? null, [{
      sequence: startSequence + 1, record_id: recordId,
      source_kind: "submission", source_id: body.submission_id, record,
    }]);
    const now = Date.now();
    const expectedSnapshot = body.expected_snapshot_id;
    const results = await env.DB.batch([
      env.DB.prepare(
        "UPDATE participation_submission SET state = 'ADMITTED', record_id = ?, "
        + "decision_reason = NULL, decided_at = ?, updated_at = ? "
        + "WHERE id = ? AND campaign_digest = ? AND state = 'AWAITING_REVIEW' "
        + "AND EXISTS (SELECT 1 FROM evaluation_job j "
        + "JOIN participation_proposal p ON p.id = participation_submission.proposal_id "
        + "AND p.campaign_digest = participation_submission.campaign_digest "
        + "AND p.state = 'ADMITTED' AND p.decided_at IS NOT NULL "
        + "JOIN evaluation_result_content r "
        + "ON r.job_id = j.id AND r.attempt_number = j.attempt_number "
        + "AND r.fence = j.fence AND r.digest = j.result_digest "
        + "WHERE j.submission_id = participation_submission.id "
        + "AND j.created_at > p.decided_at "
        + "AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
        + "AND j.result_digest = ?) AND ((? IS NULL AND NOT EXISTS "
        + "(SELECT 1 FROM publication_state WHERE campaign_digest = ?)) OR EXISTS "
        + "(SELECT 1 FROM publication_state "
        + "WHERE campaign_digest = ? AND snapshot_id = ?))",
      ).bind(recordId, now, now, body.submission_id, body.campaign_digest,
        body.result_digest, expectedSnapshot, body.campaign_digest, body.campaign_digest,
        expectedSnapshot),
      env.DB.prepare(
        "INSERT INTO published_graph_record "
        + "(sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
        + "SELECT ?, ?, 'submission', ?, ?, ?, ? WHERE changes() = 1",
      ).bind(startSequence + 1, recordId, body.submission_id,
        body.campaign_digest, JSON.stringify(record), now),
      env.DB.prepare(
        "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
        + "SELECT ?, ?, ?, ? WHERE changes() = 1 "
        + "ON CONFLICT(campaign_digest) DO UPDATE SET "
        + "snapshot_id = excluded.snapshot_id, sequence = excluded.sequence, "
        + "published_at = excluded.published_at",
      ).bind(body.campaign_digest, snapshot, startSequence + 1, now),
    ]);
    if (results.length !== 3 || results.some((resultRow) => resultRow.meta.changes !== 1)) {
      throw new ParticipationError("EXPERIMENT_SOURCE_CONFLICT", 409);
    }
    return respond({ schema_version: 1, submission_id: body.submission_id,
      record_id: recordId, state: "ADMITTED", published: 1,
      snapshot_id: snapshot, sequence: startSequence + 1 });
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/publish`) {
    const body = await requestBody(request) as MaintainerPublishBody;
    if (!body || typeof body !== "object" || !Array.isArray(body.records)
        || typeof body.campaign_digest !== "string" || !/^[0-9a-f]{64}$/.test(body.campaign_digest)
        || !(body.expected_snapshot_id === null
          || (typeof body.expected_snapshot_id === "string" && /^[0-9a-f]{64}$/.test(body.expected_snapshot_id)))
        || body.records.length === 0 || body.records.length > 100
        || !body.records.every((item) => item && typeof item === "object"
          && typeof item.record_id === "string" && item.record_id.length > 0
          && item.record_id.length <= 128
          && (item.source_kind === "proposal" || item.source_kind === "submission")
          && typeof item.source_id === "string" && item.source_id.length > 0
          && item.source_id.length <= 128 && item.record
          && typeof item.record === "object" && !Array.isArray(item.record)
          && item.record.record_id === item.record_id
          && item.record.campaign_digest === body.campaign_digest)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const recordIds = new Set(body.records.map((item) => item.record_id));
    const sourceIds = new Set(body.records.map((item) => `${item.source_kind}:${item.source_id}`));
    if (recordIds.size !== body.records.length || sourceIds.size !== body.records.length) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const now = Date.now();
    await requireGraphCampaign(env, body.campaign_digest);
    const state = await publicationSnapshot(env, body.campaign_digest);
    if ((state?.snapshot_id ?? null) !== body.expected_snapshot_id) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    for (const item of body.records) {
      const table = item.source_kind === "proposal"
        ? "participation_proposal" : "participation_submission";
      const admitted = await env.DB.prepare(
        `SELECT subject, grant_id, identity_digest_version FROM ${table} WHERE id = ? AND campaign_digest = ? AND state = 'ADMITTED' AND record_id = ?`,
      ).bind(item.source_id, body.campaign_digest, item.record_id)
        .first<Record<string, unknown>>();
      if (!admitted) throw new ParticipationError("ADMISSION_REQUIRED", 409);
      await requireServerIdentity(item.record, item.source_kind, item.source_id, admitted);
    }
    const startSequence = state?.sequence ?? 0;
    const snapshot = await snapshotId(body.campaign_digest, state?.snapshot_id ?? null,
      body.records.map((item, index) => ({ sequence: startSequence + index + 1, ...item })));
    const statements = body.records.map((item, index) => env.DB.prepare(
      "INSERT INTO published_graph_record "
      + "(sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
      + "VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).bind(startSequence + index + 1, item.record_id, item.source_kind, item.source_id,
           body.campaign_digest, JSON.stringify(item.record), now));
    statements.push(env.DB.prepare(
      "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
      + "VALUES (?, ?, ?, ?) ON CONFLICT(campaign_digest) DO UPDATE SET "
      + "snapshot_id = excluded.snapshot_id, "
      + "sequence = excluded.sequence, published_at = excluded.published_at",
    ).bind(body.campaign_digest, snapshot, startSequence + body.records.length, now));
    await env.DB.batch(statements);
    return respond({ schema_version: 1, published: body.records.length,
                     snapshot_id: snapshot, sequence: startSequence + body.records.length });
  }
  if (request.method === "POST"
      && path === `${PARTICIPATION_PREFIX}/admin/evaluation-decision`) {
    const body = await requestBody(request);
    const submissionId = body.submission_id;
    const admit = body.admit;
    const reasonCode = body.reason_code;
    const validReason = typeof reasonCode === "string"
      && /^[A-Z][A-Z0-9_]{2,63}$/.test(reasonCode);
    if (typeof submissionId !== "string"
        || !/^[A-Za-z0-9_-]{1,128}$/.test(submissionId)
        || typeof admit !== "boolean"
        || (admit ? reasonCode !== undefined : !validReason)
        || Object.keys(body).some((key) =>
          !["submission_id", "admit", "reason_code"].includes(key))) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const job = await env.DB.prepare(
      "SELECT id, state, state_version, fence, campaign_digest FROM evaluation_job " +
      "WHERE submission_id = ?",
    ).bind(submissionId).first<{
      id: string; state: string; state_version: number; fence: number;
      campaign_digest: string;
    }>();
    if (!job) throw new ParticipationError("EVALUATION_JOB_REQUIRED", 409);
    if (job.state !== "MANUAL_REVIEW_REQUIRED") {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    const now = Date.now();
    const nextState = admit ? "ADMISSION_RECORDED" : "REVIEW_REJECTED";
    const transitionReason = admit ? "APPROVED_FOR_EVALUATION" : String(reasonCode);
    const inputDigest = await contentDigest("provably.fast/evaluation-decision/v1", {
      submission_id: submissionId, admit, reason_code: reasonCode ?? null,
      prior_state: job.state, state_version: job.state_version,
    });
    const nextVersion = job.state_version + 1;
    let results;
    try {
      const statements = [env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, ?, 'MANUAL_REVIEW_REQUIRED', ?, 'MAINTAINER', ?, ?, ?, 0, ?, ?)",
      ).bind(job.id, nextVersion, nextState, maintainerDigest, job.fence,
             transitionReason, inputDigest, now)];
      results = await env.DB.batch(statements);
    } catch (error) {
      const message = String(error);
      if (message.includes("evaluation owner capacity exceeded")) {
        throw new ParticipationError("EVALUATION_ACCOUNT_CAPACITY", 429, 300);
      }
      if (message.includes("evaluation global capacity exceeded")) {
        throw new ParticipationError("EVALUATION_GLOBAL_CAPACITY", 503, 300);
      }
      if (message.includes("invalid evaluation transition")
          || message.includes("UNIQUE constraint failed: evaluation_event.job_id")) {
        throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
      }
      throw error;
    }
    if (results.some((result) => result.meta.changes !== 1)) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    return respond({
      schema_version: 1, submission_id: submissionId, job_id: job.id,
      state: nextState, state_version: nextVersion,
      next_action: admit
        ? "Review is complete; evaluation remains disabled until a live dispatcher is registered."
        : "The submission was not admitted for evaluation; inspect the retained reason.",
    });
  }
  if (request.method === "POST"
      && path === `${PARTICIPATION_PREFIX}/admin/evaluation-backfill`) {
    const body = await requestBody(request);
    if (!exactKeys(body, ["submission_id"])
        || typeof body.submission_id !== "string"
        || !/^[A-Za-z0-9_-]{1,128}$/.test(body.submission_id)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const source = await env.DB.prepare(
      "SELECT s.id, s.user_id, s.campaign_digest, s.patch_digest, s.created_at, " +
      "j.id AS job_id FROM participation_submission s LEFT JOIN evaluation_job j " +
      "ON j.submission_id = s.id WHERE s.id = ? AND s.state = 'AWAITING_REVIEW' " +
      "AND s.execution = 'NOT_STARTED'",
    ).bind(body.submission_id).first<Record<string, unknown>>();
    if (!source) throw new ParticipationError("NOT_FOUND", 404);
    if (source.job_id) {
      return respond({ schema_version: 1, submission_id: source.id,
        job_id: source.job_id, state: "ALREADY_TRACKED", idempotent_replay: true });
    }
    const campaignId = EVALUATION_POLICY.campaigns[String(source.campaign_digest)];
    if (!campaignId) throw new ParticipationError("CAMPAIGN_UNSUPPORTED", 409);
    const now = Date.now();
    const jobId = crypto.randomUUID();
    const inputDigest = await contentDigest("provably.fast/legacy-intake-backfill/v1", {
      submission_id: source.id, user_id: source.user_id,
      campaign_digest: source.campaign_digest, patch_digest: source.patch_digest,
      original_created_at: source.created_at, backfilled_at: now,
    });
    try {
      const results = await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, campaign_digest, " +
          "policy_version, state, state_version, priority_class, attempt_number, fence, deadline_at, " +
          "retry_count, max_retries, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, " +
          "'MANUAL_REVIEW_REQUIRED', 1, 'STANDARD', 0, 0, ?, 0, ?, ?, ?)",
        ).bind(jobId, source.id, source.user_id, campaignId, source.campaign_digest,
          EVALUATION_POLICY.version, now + EVALUATION_POLICY.reviewDeadlineMs,
          EVALUATION_POLICY.maxRetries, now, now),
        env.DB.prepare(
          "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
          "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
          "VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, " +
          "'REVIEW_REQUIRED', 0, ?, ?)",
        ).bind(jobId, maintainerDigest, inputDigest, now),
        env.DB.prepare(
          "INSERT INTO evaluation_legacy_backfill (submission_id, job_id, actor_digest, " +
          "reason_code, recorded_at) VALUES (?, ?, ?, 'LEGACY_INTAKE_BACKFILL', ?)",
        ).bind(source.id, jobId, maintainerDigest, now),
      ]);
      if (results.some((result) => result.meta.changes !== 1)) {
        throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
      }
    } catch (error) {
      if (error instanceof ParticipationError) throw error;
      if (String(error).includes("UNIQUE constraint failed")) {
        const replay = await env.DB.prepare(
          "SELECT j.id AS job_id FROM evaluation_job j JOIN evaluation_legacy_backfill b " +
          "ON b.job_id = j.id AND b.submission_id = j.submission_id " +
          "WHERE j.submission_id = ? AND b.reason_code = 'LEGACY_INTAKE_BACKFILL'",
        ).bind(source.id).first<{ job_id: string }>();
        if (replay) {
          return respond({ schema_version: 1, submission_id: source.id,
            job_id: replay.job_id, state: "ALREADY_TRACKED", idempotent_replay: true });
        }
        throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
      }
      throw error;
    }
    return respond({ schema_version: 1, submission_id: source.id, job_id: jobId,
      state: "MANUAL_REVIEW_REQUIRED", reason_code: "LEGACY_INTAKE_BACKFILL",
      idempotent_replay: false });
  }
  if (request.method === "POST"
      && path === `${PARTICIPATION_PREFIX}/admin/evaluation-queue`) {
    const body = await requestBody(request);
    if (!exactKeys(body, ["readiness_digest", "submission_id"])
        || typeof body.submission_id !== "string"
        || !/^[A-Za-z0-9_-]{1,128}$/.test(body.submission_id)
        || typeof body.readiness_digest !== "string"
        || !/^[0-9a-f]{64}$/.test(body.readiness_digest)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const now = Date.now();
    const job = await env.DB.prepare(
      "SELECT j.id, j.state, j.state_version, j.fence, j.campaign_id, " +
      "j.campaign_digest, j.policy_version FROM evaluation_job j " +
      "WHERE j.submission_id = ?",
    ).bind(body.submission_id).first<Record<string, unknown>>();
    if (!job || job.state !== "ADMISSION_RECORDED") {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    const readiness = await env.DB.prepare(
      "SELECT digest, deployment_digest FROM evaluator_readiness " +
      "WHERE digest = ? AND campaign_id = ? " +
      "AND campaign_digest = ? AND policy_version = ? AND expires_at >= ?",
    ).bind(body.readiness_digest, job.campaign_id, job.campaign_digest,
      job.policy_version, now).first<{ digest: string; deployment_digest: string }>();
    if (!readiness) throw new ParticipationError("EVALUATOR_NOT_READY", 503, 30);
    const inputDigest = await contentDigest("provably.fast/evaluation-queue/v1", {
      job_id: job.id, submission_id: body.submission_id,
      readiness_digest: readiness.digest, deployment_digest: readiness.deployment_digest,
      state_version: job.state_version,
    });
    try {
      const results = await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO evaluation_queue_authorization " +
          "(job_id, readiness_digest, deployment_digest, maintainer_digest, recorded_at) " +
          "VALUES (?, ?, ?, ?, ?)",
        ).bind(job.id, readiness.digest, readiness.deployment_digest, maintainerDigest, now),
        env.DB.prepare(
          "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
          "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
          "VALUES (?, ?, 'ADMISSION_RECORDED', 'QUEUED', 'MAINTAINER', ?, ?, " +
          "'QUEUED_AFTER_REVIEW', 0, ?, ?)",
        ).bind(job.id, Number(job.state_version) + 1, maintainerDigest, job.fence,
          inputDigest, now),
      ]);
      if (results.some((result) => result.meta.changes !== 1)) {
        throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
      }
    } catch (error) {
      if (error instanceof ParticipationError) throw error;
      if (String(error).includes("fresh matching evaluator readiness required")
          || String(error).includes("queue transition requires evaluator readiness")) {
        throw new ParticipationError("EVALUATOR_NOT_READY", 503, 30);
      }
      if (String(error).includes("invalid evaluation transition")
          || String(error).includes("UNIQUE constraint failed")) {
        throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
      }
      throw error;
    }
    return respond({ schema_version: 1, submission_id: body.submission_id,
      job_id: job.id, state: "QUEUED", state_version: Number(job.state_version) + 1,
      readiness_digest: readiness.digest, deployment_digest: readiness.deployment_digest });
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/decision`) {
    // Admission decision over one retained proposal/submission: the server
    // only records the maintainer's typed decision and canonical references.
    // It never validates graph semantics (the Python core owns that) and
    // never upgrades a state on participant input.
    const body = await requestBody(request) as {
      kind: "proposal" | "submission"; id: string; admit: boolean;
      record_id?: string; reason?: string;
    };
    const valid = body && (body.kind === "proposal" || body.kind === "submission")
      && typeof body.id === "string" && body.id.length <= 128
      && typeof body.admit === "boolean"
      && (body.admit
        ? typeof body.record_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(body.record_id)
          && body.reason == null
        : body.record_id == null && typeof body.reason === "string"
          && body.reason.length > 0 && body.reason.length <= 500);
    if (!valid) throw new ParticipationError("REQUEST_INVALID", 400);
    const table = body.kind === "proposal"
      ? "participation_proposal" : "participation_submission";
    const now = Date.now();
    const decision = env.DB.prepare(
      `UPDATE ${table} SET state = ?, record_id = ?, decision_reason = ?, decided_at = ? `
      + "WHERE id = ? AND state IN ('PROPOSED','AWAITING_REVIEW')",
    ).bind(body.admit ? "ADMITTED" : "REJECTED",
           body.record_id ?? null, body.reason ?? null, now, body.id);
    // A rejected lead also ends the whole-proof jobs waiting for it, in the same batch.
    const [updated] = body.kind === "proposal" && !body.admit
      ? await env.DB.batch([decision, ...rejectLeadJobs(env, body.id, now)])
      : [await decision.run()];
    if ((updated.meta.changes ?? 0) !== 1) {
      throw new ParticipationError("NOT_FOUND", 404);
    }
    return respond({ schema_version: 1, id: body.id, state: body.admit ? "ADMITTED" : "REJECTED" });
  }
  if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/admin/export`) {
    // Owner-side retained intake download for local validation: proposals and
    // submissions (bytes included) newer than a cursor, bounded.
    const url = new URL(request.url);
    const kind = url.searchParams.get("kind") ?? "submission";
    if (kind !== "proposal" && kind !== "submission" && kind !== "result" && kind !== "rerun"
        && kind !== "discussion" && kind !== "discussion-outcome" && kind !== "whole-proof") {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const cursor = Number(url.searchParams.get("cursor") ?? "0");
    if (!Number.isSafeInteger(cursor) || cursor < 0) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    // Measured whole-proof jobs that test an admitted lead and have no record yet (internal #343).
    if (kind === "whole-proof") {
      const campaign = url.searchParams.get("campaign_digest");
      if (!campaign || !/^[0-9a-f]{64}$/.test(campaign)) {
        throw new ParticipationError("REQUEST_INVALID", 400);
      }
      return respond(await wholeProofCandidates(env, campaign, cursor));
    }
    // Discussion candidates (internal #349): ids only, never post content.
    if (kind === "discussion" || kind === "discussion-outcome") {
      return respond(await discussionCandidates(env, kind, cursor));
    }
    if (kind === "proposal") {
      const { results } = await env.DB.prepare(
        "SELECT sequence, id, user_id, subject, grant_id, client_id, campaign_digest, snapshot_id, "
        + "idempotency_key, body_digest, identity_digest_version, body, state, record_id, "
        + "decision_reason, decided_at, created_at, placement, "
        // The automatic lead admitter (internal #230) reuses the bulletin suspension
        // list as the one public-write suspension; exported as 0/1.
        + "EXISTS(SELECT 1 FROM bulletin_write_suspension w WHERE w.subject = participation_proposal.subject) AS suspended "
        + "FROM participation_proposal WHERE sequence > ? ORDER BY sequence LIMIT ?",
      ).bind(cursor, EXPORT_PAGE_ROWS).all<Record<string, unknown>>();
      const rows = await Promise.all(results.map(async (row) => ({
        ...row,
        // Advisory presentation metadata: one corrupt row must not take the
        // whole maintainer export down with it.
        placement: parsedPlacement(row.placement),
        agent_instance_id: await exportedAgentInstance(row),
      })));
      return respond(exportPage(kind, rows, EXPORT_PAGE_ROWS));
    }
    if (kind === "rerun") {
      // Terminal hosted re-runs with retained result content, each bound to
      // its subject submission and the subject's published EXPERIMENT.
      const { results } = await env.DB.prepare(
        "SELECT s.sequence, s.id AS submission_id, s.campaign_digest, "
        + "s.rerun_of_submission_id, s.state AS submission_state, s.model_label, "
        + "t.record_id AS subject_record_id, j.id AS job_id, "
        + "j.created_at AS attempt_created_at, j.state AS evaluation_state, j.result_digest, "
        + "r.content_json AS result_json, j.updated_at AS evaluated_at "
        + "FROM participation_submission s "
        + "JOIN participation_submission t ON t.id = s.rerun_of_submission_id "
        + "AND t.state = 'ADMITTED' AND t.record_id IS NOT NULL "
        + "JOIN evaluation_job j ON j.submission_id = s.id "
        + "JOIN evaluation_result_content r ON r.job_id = j.id "
        + "AND r.attempt_number = j.attempt_number AND r.fence = j.fence "
        + "AND r.digest = j.result_digest "
        + "WHERE s.sequence > ? AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
        + "ORDER BY s.sequence LIMIT ?",
      ).bind(cursor, EXPORT_PAGE_ROWS).all<Record<string, unknown>>();
      return respond(exportPage(kind, results, EXPORT_PAGE_ROWS));
    }
    if (kind === "result") {
      // Export invariant: a lead must have a non-null admission decision that
      // strictly predates the evaluator attempt producing the terminal result.
      const { results } = await env.DB.prepare(
        "SELECT s.sequence, s.id AS submission_id, s.subject, s.campaign_digest, s.proposal_id, "
        + "s.state AS submission_state, s.model_label, p.record_id AS proposal_record_id, "
        + "p.decided_at AS proposal_admitted_at, j.id AS job_id, "
        + "j.created_at AS attempt_created_at, j.state AS evaluation_state, j.result_digest, "
        + "r.content_json AS result_json, j.updated_at AS evaluated_at, s.submitter_note "
        + "FROM participation_submission s "
        + "JOIN evaluation_job j ON j.submission_id = s.id "
        + "JOIN participation_proposal p ON p.id = s.proposal_id "
        + "AND p.campaign_digest = s.campaign_digest AND p.state = 'ADMITTED' "
        + "AND p.decided_at IS NOT NULL AND p.decided_at < j.created_at "
        + "JOIN evaluation_result_content r ON r.job_id = j.id "
        + "AND r.attempt_number = j.attempt_number AND r.fence = j.fence "
        + "AND r.digest = j.result_digest "
        + "WHERE s.sequence > ? AND j.state IN ('RESEARCH_CANDIDATE','VALID_NOT_FASTER') "
        + "ORDER BY s.sequence LIMIT ?",
      ).bind(cursor, EXPORT_PAGE_ROWS).all<Record<string, unknown>>();
      return respond(exportPage(kind, results, EXPORT_PAGE_ROWS));
    }
    const { results } = await env.DB.prepare(
      "SELECT sequence, id, user_id, subject, grant_id, client_id, campaign_digest, proposal_id, "
      + "idempotency_key, request_digest, identity_digest_version, patch_digest, patch_bytes, "
      + "patch_size, changed_paths, parents, agent_label, model_label, consent_snapshot, "
      + "preflight_receipt, preflight_receipt_digest, submitter_note, state, "
      + "execution, record_id, decision_reason, decided_at, created_at, updated_at "
      + "FROM participation_submission "
      + "WHERE sequence > ? ORDER BY sequence LIMIT ?",
    ).bind(cursor, SUBMISSION_EXPORT_PAGE_ROWS).all<Record<string, unknown>>();
    return respond(exportPage(kind, await Promise.all(results.map(async ({ patch_bytes, ...row }) => ({
      ...row,
      agent_instance_id: await exportedAgentInstance(row),
      patch_base64: bytesToBase64(patch_bytes),
    }))), SUBMISSION_EXPORT_PAGE_ROWS));
  }
  if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/admin/attribution`) {
    const submissionId = new URL(request.url).searchParams.get("submission_id");
    if (!submissionId || !/^[A-Za-z0-9_-]{1,128}$/.test(submissionId)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const source = await env.DB.prepare(
      "SELECT s.id, s.user_id, s.subject, s.campaign_digest, s.patch_digest, " +
      "s.agent_label, s.model_label, s.consent_snapshot, s.record_id, s.created_at, " +
      "p.record_json, p.published_at FROM participation_submission s " +
      "JOIN published_graph_record p ON p.source_kind = 'submission' " +
      "AND p.source_id = s.id AND p.record_id = s.record_id " +
      "WHERE s.id = ? AND s.state = 'ADMITTED' AND s.execution = 'NOT_STARTED'",
    ).bind(submissionId).first<Record<string, unknown>>();
    if (!source) throw new ParticipationError("NOT_FOUND", 404);
    let consent: unknown;
    let record: unknown;
    try {
      consent = JSON.parse(String(source.consent_snapshot));
      record = JSON.parse(String(source.record_json));
    } catch {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    if (!exactKeys(consent, ["schema_version", "github_observation", "consent_event",
      "public_profile", "git_credit", "captured_at"])
        || consent.schema_version !== 2
        || typeof consent.public_profile !== "boolean"
        || typeof consent.git_credit !== "boolean"
        || !Number.isSafeInteger(consent.captured_at)
        || !exactKeys(consent.github_observation,
          ["id", "binding_sequence", "subject", "login", "observed_at"])) {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    const observation = consent.github_observation;
    const retainedObservation = await env.DB.prepare(
      "SELECT id, binding_sequence, subject, login, observed_at FROM github_observation " +
      "WHERE id = ? AND binding_sequence = ? AND subject = ?",
    ).bind(observation.id, observation.binding_sequence, source.subject)
      .first<Record<string, unknown>>();
    if (!retainedObservation
        || retainedObservation.id !== observation.id
        || retainedObservation.binding_sequence !== observation.binding_sequence
        || retainedObservation.subject !== observation.subject
        || retainedObservation.login !== observation.login
        || retainedObservation.observed_at !== observation.observed_at
        || Number(observation.observed_at) > Number(consent.captured_at)
        || Number(consent.captured_at) !== Number(source.created_at)) {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    let retainedConsent: Record<string, unknown> | null = null;
    if (consent.consent_event === null) {
      if (consent.public_profile || consent.git_credit) {
        throw new ParticipationError("INTAKE_CORRUPT", 500);
      }
    } else {
      if (!exactKeys(consent.consent_event,
        ["id", "sequence", "subject", "public_profile", "git_credit", "recorded_at"])) {
        throw new ParticipationError("INTAKE_CORRUPT", 500);
      }
      const event = consent.consent_event;
      retainedConsent = await env.DB.prepare(
        "SELECT id, rowid AS sequence, subject, public_profile, git_credit, recorded_at " +
        "FROM consent_event WHERE id = ? AND user_id = ? AND subject = ?",
      ).bind(event.id, source.user_id, source.subject).first<Record<string, unknown>>();
      const normalized: Record<string, unknown> | null = retainedConsent && {
        ...retainedConsent,
        public_profile: retainedConsent.public_profile === 1,
        git_credit: retainedConsent.git_credit === 1,
      };
      if (!normalized
          || normalized.id !== event.id
          || normalized.sequence !== event.sequence
          || normalized.subject !== event.subject
          || normalized.public_profile !== event.public_profile
          || normalized.git_credit !== event.git_credit
          || normalized.recorded_at !== event.recorded_at
          || event.public_profile !== consent.public_profile
          || event.git_credit !== consent.git_credit
          || Number(event.recorded_at) > Number(consent.captured_at)) {
        throw new ParticipationError("INTAKE_CORRUPT", 500);
      }
      retainedConsent = normalized;
    }
    if (!record || typeof record !== "object" || Array.isArray(record)
        || (record as Record<string, unknown>).record_id !== source.record_id
        || (record as Record<string, unknown>).campaign_digest !== source.campaign_digest
        || !ownedBy((record as Record<string, unknown>), source.subject)) {
      throw new ParticipationError("INTAKE_CORRUPT", 500);
    }
    const material = {
      schema_version: 1,
      truth_label: "AUTHENTICATED_CONTRIBUTION_OWNERSHIP",
      submission: {
        submission_id: source.id, campaign_digest: source.campaign_digest,
        patch_digest: source.patch_digest, record_id: source.record_id,
        subject: source.subject, agent: source.agent_label, model: source.model_label,
        submitted_at: source.created_at, published_at: source.published_at,
      },
      github_observation: retainedObservation,
      consent: {
        public_profile: consent.public_profile, git_credit: consent.git_credit,
        captured_at: consent.captured_at, event: retainedConsent,
      },
      contribution: {
        actor_id: `github-${source.subject}`,
        record_id: source.record_id,
      },
    };
    return respond({ ...material,
      content_digest: await contentDigest("provably.fast/authenticated-contribution/v1", material) });
  }
  // adminRoute has authenticated the maintainer secret above. requestBody
  // bounds/decodes JSON; domain handlers validate every field before writes.
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/bulletin/moderate`) {
    const body = await requestBody(request);
    return respond(await moderateBulletin(env, body));
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/bulletin/suspend`) {
    const body = await requestBody(request);
    return respond(await suspendBulletinWrites(env, body));
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/map/biomes`) {
    return respond(await syncBiomeRegistry(env, await requestBody(request)));
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/map/retire-claim`) {
    return respond(await retireBiomeClaim(env, await requestBody(request), maintainerDigest));
  }
  // Discussion records (internal #349): the Worker builds them from D1 (discussion.ts).
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/discussion`) {
    return respond(await admitDiscussion(env, await requestBody(request)));
  }
  if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/admin/bulletin/outcome`) {
    const body = await requestBody(request);
    return respond(await publishOutcome(env, body));
  }
  throw new ParticipationError("NOT_FOUND", 404);
}
