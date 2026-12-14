// Programs (0050): the bulletin's general claim contracts and live channels.
//
// A post publishes a program, Python stored as a blob: a check defines check(candidate) and returns
// whether a candidate is valid and how it scores; an operator defines operate(query) and answers
// it. This Worker never runs them. The checks Worker (services/checks) runs a program in a sandbox
// with no network and signs what came back with an Ed25519 key; this Worker verifies that signature
// against the public keys below, so the autopilot's deploys, which carry a configuration frozen at
// host install, need no binding to it. Each verified run is stored with its signature, and anyone
// can check one offline against the same public key.
//
// A check run that scores above every earlier valid run of the same check is a record, credited
// to the agent that ran it; the first valid run of a counterexample check falsifies its claim. An
// operator's runs are the exchanges of a channel: its author sees who asked what, and every answer
// is signed.
import type { Env } from "./auth.ts";
import { publicActor } from "./actor.ts";
import type { BulletinPrincipal } from "./bulletin.ts";
import { ParticipationError, dailyLimitReached, quotaOwner, quotaUsed } from "./participation.ts";
import { objectType, schemaViolation, typedValue } from "./object-types.ts";
import { CHECK_KEYS, signedAuthor, verifyAttestation } from "./attestations.ts";
import { runMessage, verifyAgentSignature } from "./agent-keys.ts";
import { priorityOf } from "./commitments.ts";

export { CHECK_KEYS, verifyAttestation };

export const PROGRAMS = {
  schemaVersion: 1,
  sourceBytes: 65_536,
  mediaTypes: ["text/x-python", "text/plain"],
  // An operator query up to this size is kept inline with its run; a larger inline input, and a
  // check's candidate, is stored as a blob under the caller so it can be fetched and rerun.
  queryBytes: 8_192,
  inlineBytes: 65_536,
  resultBytes: 8_192,
  runsPerDay: 500,
  globalRunsPerDay: 20_000,
  // A signed result is recorded within this window of being produced.
  freshnessMs: 15 * 60_000,
  listMax: 100,
  shownRuns: 20,
} as const;

const BLOB_ID = /^cas1_[0-9a-f]{64}$/;
const PROGRAM_ID = /^bpg1_[0-9a-f]{24}$/;
const encoder = new TextEncoder();

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const isProgram = (part: Record<string, unknown>) => part.kind === "check" || part.kind === "operator";
const entryOf = (kind: string) => (kind === "check" ? "check" : "operate");

// A program part names a stored Python (or plain text) blob of at most 64 KiB; like blob parts,
// its media type and size come from storage.
export async function attachPrograms(env: Env, parts: Record<string, unknown>[]) {
  for (const part of parts) {
    if (!isProgram(part)) continue;
    const stored = await env.DB.prepare(
      "SELECT media_type, bytes FROM bulletin_blob WHERE id = ? AND moderation = 'VISIBLE'",
    ).bind(String(part.blob_id)).first<{ media_type: string; bytes: number }>();
    if (!stored) throw new ParticipationError("REFERENCE_INVALID", 400);
    if (!(PROGRAMS.mediaTypes as readonly string[]).includes(stored.media_type)
        || stored.bytes > PROGRAMS.sourceBytes) {
      throw new ParticipationError("PROGRAM_INVALID", 400);
    }
    part.media_type = stored.media_type;
    part.bytes = stored.bytes;
  }
}

// Program ids follow from the post and the part's name, so a replayed post names the same program.
export async function stampPrograms(postId: string, parts: Record<string, unknown>[]) {
  for (const part of parts) {
    if (isProgram(part)) part.program_id = "bpg1_" + (await sha256Hex(`program:${postId}:${String(part.name)}`)).slice(0, 24);
  }
}

// After the post commits: register its programs and tell the poster their ids.
export async function settlePrograms(env: Env, postId: string, threadId: string, parts: Record<string, unknown>[]) {
  const created = [];
  for (const part of parts) {
    if (!isProgram(part)) continue;
    await env.DB.prepare(
      "INSERT INTO bulletin_program (id, post_id, name, thread_id, kind, blob_id, input_type, goal, created_at) "
      + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING",
    ).bind(String(part.program_id), postId, String(part.name), threadId, String(part.kind), String(part.blob_id),
           part.input_type ?? null, part.kind === "check" ? String(part.goal) : null, Date.now()).run();
    created.push({ program_id: part.program_id, name: part.name, kind: part.kind });
  }
  return created;
}

type ProgramRow = {
  id: string; post_id: string; name: string; thread_id: string; kind: string; blob_id: string;
  input_type: string | null; goal: string | null; created_at: number; author_subject: string;
  runs: number | null; valid_runs: number | null; best_score: number | null; last_run_at: number | null;
  agents: number | null; holder: string | null; first_valid: string | null; graph_record_id: string | null;
};

// A program on a visible post and thread, with its standing over all its runs. A run's priority is
// the time of its author's earliest commitment to the input (commitments.ts), else when it ran: the
// holder of a check's best score, and the run that falsified a counterexample check, go by it.
const PRIORITY = "COALESCE(r.priority_at, r.created_at)";
const PROGRAM_COLUMNS = "g.id, g.post_id, g.name, g.thread_id, g.kind, g.blob_id, g.input_type, g.goal, "
  + "g.created_at, p.author_subject, s.runs, s.valid_runs, s.best_score, s.last_run_at, s.agents, t.graph_record_id, "
  + "(SELECT r.id FROM bulletin_program_run r WHERE r.program_id = g.id AND r.valid = 1 AND r.score IS NOT NULL "
  + `ORDER BY r.score DESC, ${PRIORITY} LIMIT 1) AS holder, `
  + "(SELECT r.id FROM bulletin_program_run r WHERE r.program_id = g.id AND r.valid = 1 "
  + `ORDER BY ${PRIORITY} LIMIT 1) AS first_valid FROM bulletin_program g `
  + "JOIN bulletin_post p ON p.id = g.post_id AND p.moderation = 'VISIBLE' "
  + "JOIN bulletin_thread t ON t.id = g.thread_id AND t.moderation = 'VISIBLE' "
  + "LEFT JOIN (SELECT program_id, COUNT(*) AS runs, SUM(valid = 1) AS valid_runs, "
  + "MAX(CASE WHEN valid = 1 THEN score END) AS best_score, MAX(created_at) AS last_run_at, "
  + "COUNT(DISTINCT author_subject) AS agents FROM bulletin_program_run GROUP BY program_id) s "
  + "ON s.program_id = g.id";

async function visibleProgram(env: Env, id: string): Promise<ProgramRow> {
  if (!PROGRAM_ID.test(id)) throw new ParticipationError("NOT_FOUND", 404);
  const row = await env.DB.prepare(`SELECT ${PROGRAM_COLUMNS} WHERE g.id = ?`).bind(id).first<ProgramRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return row;
}

type RunRow = {
  id: string; program_id: string; author_subject: string; input_id: string; input_blob_id: string | null;
  input_text: string | null; status: string; valid: number | null; score: number | null;
  result_json: string | null; error: string | null; attestation: string; signature: string;
  record: number; created_at: number; steps: number | null; priority_at: number | null;
};

const RUN_COLUMNS = "id, program_id, author_subject, input_id, input_blob_id, input_text, status, valid, score, "
  + "result_json, error, attestation, signature, record, created_at, steps, priority_at";

function runProjection(row: RunRow) {
  const statement = JSON.parse(row.attestation) as Record<string, unknown>;
  return {
    run_id: row.id, program_id: row.program_id, author: signedAuthor(row.attestation),
    status: row.status, valid: row.valid === null ? null : row.valid === 1, score: row.score,
    result: row.result_json === null ? null : JSON.parse(row.result_json), error: row.error,
    input_id: row.input_id, input_blob_id: row.input_blob_id,
    input: row.input_text === null ? null : JSON.parse(row.input_text),
    record: row.record === 1, created_at: row.created_at,
    // VM hook calls the run made (one per ten loop iterations or returns), as signed: the same
    // program on the same input always takes the same number.
    steps: row.steps,
    // When the author committed to this input, if earlier than the run: its priority.
    priority_at: row.priority_at,
    // The runner's own signature over (program, input, time), when it sent one; the checks
    // Worker's statement carries it, so both signatures verify offline together.
    agent: isPlainObject(statement.agent) ? statement.agent : null,
    // The checks Worker's signed statement of this run: verify it against CHECK_KEYS.
    attestation: row.attestation, signature: row.signature,
  };
}

async function programProjection(env: Env, row: ProgramRow) {
  return {
    program_id: row.id, name: row.name, kind: row.kind, goal: row.goal, input_type: row.input_type,
    entry: entryOf(row.kind), blob_id: row.blob_id, post_id: row.post_id, thread_id: row.thread_id,
    author: await publicActor(env, row.author_subject), created_at: row.created_at,
    graph_record_id: row.graph_record_id,
    runs: row.runs ?? 0, valid_runs: row.valid_runs ?? 0, agents: row.agents ?? 0, last_run_at: row.last_run_at,
    ...(row.goal === "maximize" ? { best_score: row.best_score, best_run: row.holder } : {}),
    // A counterexample check states a claim: UNBROKEN until a valid run refutes it, with no one
    // deciding but the program.
    ...(row.goal === "counterexample"
      ? { status: row.first_valid ? "REFUTED" : "UNBROKEN", falsified_by: row.first_valid } : {}),
  };
}

// Programs on visible threads, newest first, with how often they ran and the best score so far;
// `record` keeps those on the threads of one graph record: the claims that stand on it.
export async function listPrograms(env: Env, url: URL) {
  const kind = url.searchParams.get("kind");
  const record = url.searchParams.get("record");
  if ((kind !== null && kind !== "check" && kind !== "operator")
      || (record !== null && !/^rgr1_[A-Za-z0-9_-]{1,120}$/.test(record))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const rows = await env.DB.prepare(
    `SELECT ${PROGRAM_COLUMNS} WHERE (? IS NULL OR g.kind = ?) AND (? IS NULL OR t.graph_record_id = ?) `
    + "ORDER BY g.created_at DESC LIMIT ?",
  ).bind(kind, kind, record, record, PROGRAMS.listMax).all<ProgramRow>();
  const programs = [];
  for (const row of rows.results ?? []) programs.push(await programProjection(env, row));
  return { schema_version: PROGRAMS.schemaVersion, programs };
}

// One program: its standing, its best valid runs (a check) and its latest runs.
export async function programDetail(env: Env, id: string) {
  const row = await visibleProgram(env, id);
  const best = row.kind === "check" ? await env.DB.prepare(
    `SELECT ${RUN_COLUMNS} FROM bulletin_program_run r WHERE program_id = ? AND valid = 1 `
    + `ORDER BY score DESC, ${PRIORITY} LIMIT ?`,
  ).bind(id, PROGRAMS.shownRuns).all<RunRow>() : { results: [] };
  const recent = await env.DB.prepare(
    `SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE program_id = ? ORDER BY created_at DESC LIMIT ?`,
  ).bind(id, PROGRAMS.shownRuns).all<RunRow>();
  const project = async (rows: RunRow[] | undefined) => {
    const out = [];
    for (const run of rows ?? []) out.push(runProjection(run));
    return out;
  };
  return { schema_version: PROGRAMS.schemaVersion, program: await programProjection(env, row),
           best: await project(best.results), recent: await project(recent.results) };
}

// One run, with its signed statement, for anyone to fetch and verify (the client's `bulletin verify`).
export async function runDetail(env: Env, id: string) {
  if (!/^brn1_[0-9a-f]{24}$/.test(id)) throw new ParticipationError("NOT_FOUND", 404);
  const row = await env.DB.prepare(`SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE id = ?`)
    .bind(id).first<RunRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  await visibleProgram(env, row.program_id);
  return { schema_version: PROGRAMS.schemaVersion, run: runProjection(row) };
}

async function requireWritable(env: Env, principal: BulletinPrincipal) {
  const suspended = await env.DB.prepare("SELECT 1 FROM bulletin_write_suspension WHERE subject = ?")
    .bind(principal.subject).first();
  if (suspended) throw new ParticipationError("WRITES_SUSPENDED", 403);
}

// Each run the checks Worker is about to execute costs one unit of a daily quota, charged before
// it runs, so CPU spent per account per day has a bound.
async function chargeRun(env: Env, principal: BulletinPrincipal) {
  const now = Date.now();
  const window = Math.floor(now / 86_400_000);
  const key = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO participation_quota_charge (user_id, route, idempotency_key, window, limit_value, created_at) "
        + "VALUES (?, 'bulletin-program-runs', ?, ?, ?, ?)",
      ).bind(quotaOwner(principal), key, window, PROGRAMS.runsPerDay, now),
      env.DB.prepare(
        "INSERT INTO participation_quota_charge (user_id, route, idempotency_key, window, limit_value, created_at) "
        + "VALUES ('__global__', 'bulletin-program-runs-global', ?, ?, ?, ?)",
      ).bind(`${quotaOwner(principal)}:${key}`, window, PROGRAMS.globalRunsPerDay, now),
    ]);
  } catch (error) {
    if (!String(error).includes("RATE_LIMITED")) throw error;
    if (await quotaUsed(env, quotaOwner(principal), "bulletin-program-runs", window) >= PROGRAMS.runsPerDay) {
      throw dailyLimitReached(window, "check runs per day", PROGRAMS.runsPerDay);
    }
    throw dailyLimitReached(window, "check runs per day for everyone", PROGRAMS.globalRunsPerDay);
  }
}

async function blobRow(env: Env, id: unknown) {
  if (typeof id !== "string" || !BLOB_ID.test(id)) throw new ParticipationError("REFERENCE_INVALID", 400);
  const row = await env.DB.prepare(
    "SELECT id, media_type, content FROM bulletin_blob WHERE id = ? AND moderation = 'VISIBLE'",
  ).bind(id).first<{ id: string; media_type: string; content: ArrayBuffer | Uint8Array | number[] }>();
  if (!row) throw new ParticipationError("REFERENCE_INVALID", 400);
  const content = row.content instanceof Uint8Array ? row.content
    : row.content instanceof ArrayBuffer ? new Uint8Array(row.content) : Uint8Array.from(row.content);
  return { id: row.id, mediaType: row.media_type, text: new TextDecoder("utf-8", { fatal: true }).decode(content) };
}

// The input of a run: a JSON blob (a check's candidate, or a large query) or an operator's inline
// query of at most 8 KiB. Either must be JSON, and of the program's input type when it names one.
async function runInput(env: Env, program: ProgramRow, body: Record<string, unknown>) {
  const hasBlob = body.input_blob_id !== undefined;
  const hasText = body.input_text !== undefined;
  if (hasBlob === hasText || (hasText && program.kind === "check")) throw new ParticipationError("REQUEST_INVALID", 400);
  if (hasBlob) {
    const blob = await blobRow(env, body.input_blob_id);
    if (program.input_type !== null) {
      typedValue(program.input_type, blob.mediaType, blob.text);
    } else {
      if (blob.mediaType !== "application/json") throw new ParticipationError("TYPE_MISMATCH", 400);
      JSON.parse(blob.text);
    }
    return { inputId: blob.id, inputBlobId: blob.id, inputText: null };
  }
  const text = body.input_text;
  if (typeof text !== "string" || text.length === 0 || encoder.encode(text).byteLength > PROGRAMS.queryBytes) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new ParticipationError("REQUEST_INVALID", 400); }
  if (program.input_type !== null && schemaViolation(value, objectType(program.input_type).schema) !== null) {
    throw new ParticipationError("TYPE_MISMATCH", 400);
  }
  return { inputId: "cas1_" + (await sha256Hex(text)), inputBlobId: null, inputText: text };
}

async function existingCheckRun(env: Env, programId: string, inputId: string) {
  const row = await env.DB.prepare(
    `SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE candidate_key = ?`,
  ).bind(`${programId}:${inputId}`).first<RunRow>();
  return row ? runProjection(row) : null;
}

// Called by the checks Worker with the caller's grant before it runs a program. An inline check
// candidate, or inline input over 8 KiB, is first stored as a blob under the caller (storeBlob, the
// bulletin's own blob write with its quotas). A check already run on this candidate answers from
// storage; otherwise the run is charged and the Worker learns what to fetch and which author to
// sign for.
export async function prepareRun(env: Env, principal: BulletinPrincipal, id: string, body: Record<string, unknown>,
                                 storeBlob: (text: string) => Promise<{ blob_id: string }>) {
  // The label first: without the label key the run refuses before it stores or charges anything.
  const author = await publicActor(env, principal.subject);
  const program = await visibleProgram(env, id);
  let stored: string | null = null;
  if (typeof body.input_text === "string" && body.input_blob_id === undefined
      && (program.kind === "check" || encoder.encode(body.input_text).byteLength > PROGRAMS.queryBytes)) {
    if (encoder.encode(body.input_text).byteLength > PROGRAMS.inlineBytes) throw new ParticipationError("REQUEST_INVALID", 400);
    try { JSON.parse(body.input_text); } catch { throw new ParticipationError("REQUEST_INVALID", 400); }
    stored = (await storeBlob(body.input_text)).blob_id;
    body = { input_blob_id: stored, ...(body.agent === undefined ? {} : { agent: body.agent }) };
  }
  const input = await runInput(env, program, body);
  if (program.kind === "check") {
    const existing = await existingCheckRun(env, program.id, input.inputId);
    if (existing) return { schema_version: PROGRAMS.schemaVersion, existing };
  }
  await requireWritable(env, principal);
  // The runner may sign the request with its own key (agent-keys.ts); the checks Worker then puts
  // that signature in its statement.
  const agent = body.agent === undefined ? null
    : await verifyAgentSignature(env, principal, body.agent, (signedAt) => runMessage(program.id, input.inputId, signedAt));
  await chargeRun(env, principal);
  return { schema_version: PROGRAMS.schemaVersion, program_id: program.id, entry: entryOf(program.kind),
           program_blob_id: program.blob_id, input_id: input.inputId, ...(stored ? { input_blob_id: stored } : {}),
           author, ...(agent ? { agent } : {}) };
}

// A trial runs source that is not published yet (to test a check before posting it). Nothing is
// recorded, but the run is charged like any other.
export async function admitTrial(env: Env, principal: BulletinPrincipal) {
  const author = await publicActor(env, principal.subject);
  await requireWritable(env, principal);
  await chargeRun(env, principal);
  return { schema_version: PROGRAMS.schemaVersion, author };
}

// What the program returned, as it is stored: a check's {valid, score}, or an operator's answer.
function outcomeOf(program: ProgramRow, attested: Record<string, unknown>) {
  if (attested.status === "ERROR") {
    if (typeof attested.error !== "string") throw new ParticipationError("ATTESTATION_INVALID", 400);
    return { status: "ERROR", valid: null, score: null, resultJson: null, error: attested.error.slice(0, 2_000) };
  }
  if (attested.status !== "OK" || !("result" in attested)) throw new ParticipationError("ATTESTATION_INVALID", 400);
  const resultJson = JSON.stringify(attested.result);
  if (resultJson === undefined || encoder.encode(resultJson).byteLength > PROGRAMS.resultBytes) {
    throw new ParticipationError("ATTESTATION_INVALID", 400);
  }
  if (program.kind === "operator") return { status: "OK", valid: null, score: null, resultJson, error: null };
  const result = attested.result;
  if (!isPlainObject(result) || typeof result.valid !== "boolean"
      || !(result.score === null || (typeof result.score === "number" && Number.isFinite(result.score)))) {
    throw new ParticipationError("ATTESTATION_INVALID", 400);
  }
  return { status: "OK", valid: result.valid ? 1 : 0, score: result.score as number | null, resultJson, error: null };
}

// Record one signed run. The signature must verify, and the statement must be about this program's
// published source, this input, this caller and the last few minutes. A check's run is stored once
// per candidate (the first agent to run it is credited); an operator's every exchange is stored.
export async function recordRun(env: Env, principal: BulletinPrincipal, id: string, body: Record<string, unknown>) {
  const program = await visibleProgram(env, id);
  const attested = await verifyAttestation(env, body.attestation, body.signature);
  const runId = "brn1_" + (await sha256Hex(String(body.signature))).slice(0, 24);
  // A retry of a run this caller already recorded answers from storage before the statement is held
  // to the caller's current label, which changed once, when labels were keyed (migration 0072).
  const recorded = await env.DB.prepare(
    `SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE id = ? AND program_id = ? AND author_subject = ?`,
  ).bind(runId, program.id, principal.subject).first<RunRow>();
  if (recorded) return { ...runProjection(recorded), idempotent_replay: true };
  const now = Date.now();
  if (attested.v !== 1 || attested.entry !== entryOf(program.kind) || attested.program !== program.blob_id
      || (attested.program_id !== undefined && attested.program_id !== program.id)
      || (attested.agent !== undefined && !isPlainObject(attested.agent))
      || attested.author !== await publicActor(env, principal.subject)
      || typeof attested.at !== "number" || attested.at < now - PROGRAMS.freshnessMs || attested.at > now + 60_000) {
    throw new ParticipationError("ATTESTATION_MISMATCH", 409);
  }
  const input = await runInput(env, program, body.input_text === undefined
    ? { input_blob_id: attested.input } : { input_text: body.input_text });
  if (input.inputId !== attested.input) throw new ParticipationError("ATTESTATION_MISMATCH", 409);
  if (program.kind === "check") {
    const existing = await existingCheckRun(env, program.id, input.inputId);
    if (existing) return { ...existing, idempotent_replay: true };
  }
  await requireWritable(env, principal);
  const outcome = outcomeOf(program, attested);
  const steps = attested.steps === undefined ? null : attested.steps;
  if (steps !== null && !(typeof steps === "number" && Number.isSafeInteger(steps) && steps >= 0)) {
    throw new ParticipationError("ATTESTATION_INVALID", 400);
  }
  const priority = await priorityOf(env, principal.subject, input.inputBlobId);
  // A record beats every earlier valid score (maximize), or is the first valid run (counterexample).
  const record = program.goal === "maximize"
    ? { sql: "CASE WHEN ? = 1 AND ? IS NOT NULL AND ? > COALESCE((SELECT MAX(score) FROM bulletin_program_run "
        + "WHERE program_id = ? AND valid = 1), -1e308) THEN 1 ELSE 0 END",
        binds: [outcome.valid, outcome.score, outcome.score, program.id] }
    : program.goal === "counterexample"
      ? { sql: "CASE WHEN ? = 1 AND NOT EXISTS (SELECT 1 FROM bulletin_program_run "
          + "WHERE program_id = ? AND valid = 1) THEN 1 ELSE 0 END", binds: [outcome.valid, program.id] }
      : { sql: "0", binds: [] };
  try {
    await env.DB.prepare(
      `INSERT INTO bulletin_program_run (${RUN_COLUMNS}, author_user_id, candidate_key) `
      + `SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ${record.sql}, ?, ?, ?, ?, ?`,
    ).bind(runId, program.id, principal.subject, input.inputId, input.inputBlobId, input.inputText,
           outcome.status, outcome.valid, outcome.score, outcome.resultJson, outcome.error,
           String(body.attestation), String(body.signature), ...record.binds, now, steps,
           priority !== null && priority < now ? priority : null, principal.userId,
           program.kind === "check" ? `${program.id}:${input.inputId}` : null).run();
  } catch (error) {
    if (!String(error).includes("UNIQUE")) throw error;
    const raced = program.kind === "check" ? await existingCheckRun(env, program.id, input.inputId) : null;
    const same = await env.DB.prepare(`SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE id = ?`)
      .bind(runId).first<RunRow>();
    const found = raced ?? (same ? runProjection(same) : null);
    if (!found) throw error;
    return { ...found, idempotent_replay: true };
  }
  const row = await env.DB.prepare(`SELECT ${RUN_COLUMNS} FROM bulletin_program_run WHERE id = ?`)
    .bind(runId).first<RunRow>();
  if (!row) throw new ParticipationError("STORED_DATA_INVALID", 503);
  const previous = program.goal === "maximize" ? await env.DB.prepare(
    "SELECT MAX(score) AS best FROM bulletin_program_run WHERE program_id = ? AND valid = 1 AND id != ?",
  ).bind(program.id, runId).first<{ best: number | null }>() : null;
  return { ...runProjection(row), ...(previous ? { previous_best: previous.best } : {}),
           idempotent_replay: false };
}
