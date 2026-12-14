import type { Env } from "./auth.ts";
import { ParticipationError } from "./participation.ts";
import { validateResultContent } from "./result-content.ts";

export const EVALUATOR_PREFIX = "/api/evaluator";

const MAX_BODY_BYTES = 32_768;
const MIN_LEASE_SECONDS = 30;
const MAX_LEASE_SECONDS = 300;
const ACTIVE_STATES = new Set(["BUILDING", "CHECKING", "MEASURING", "REPRODUCING"]);
const TERMINAL_STATES = new Set([
  "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED",
]);
const RESULT_STATES = new Set(["RESEARCH_CANDIDATE", "VALID_NOT_FASTER"]);

type JobRow = {
  id: string;
  submission_id: string;
  user_id: string;
  campaign_id: string;
  campaign_digest: string;
  policy_version: string;
  state: string;
  state_version: number;
  attempt_number: number;
  fence: number;
  lease_owner_digest: string | null;
  lease_expires_at: number | null;
  retry_count: number;
  max_retries: number;
};

type ReadinessRow = {
  digest: string;
  deployment_digest: string;
  evaluator_digest: string;
  campaign_id: string;
  campaign_digest: string;
  policy_version: string;
  upstream_repository: string;
  upstream_commit: string;
  upstream_tree: string;
  toolchain: string;
  edit_policy_digest: string;
  command_manifest_digest: string;
  command_manifest_json: string;
  runner_commit: string;
  runner_tree: string;
  runner_source_digest: string;
  runner_binary_digest: string;
  host_facts_digest: string;
  host_facts_json: string;
  activation_decision_digest: string;
  registered_at: number;
  expires_at: number;
};

function isEvaluationConflict(error: unknown): boolean {
  const message = String(error);
  return [
    "invalid evaluation lease event",
    "invalid evaluation transition",
    "evaluation lease event required",
    "UNIQUE constraint failed: evaluation_job.lease_owner_digest",
    "UNIQUE constraint failed: evaluation_lease_event.job_id, evaluation_lease_event.sequence",
    "UNIQUE constraint failed: evaluation_event.job_id, evaluation_event.sequence",
    "UNIQUE constraint failed: evaluation_artifact.job_id",
    "UNIQUE constraint failed: evaluation_attempt.job_id",
    "UNIQUE constraint failed: evaluation_private_record.job_id",
    "UNIQUE constraint failed: evaluation_transition_identity.job_id, evaluation_transition_identity.sequence",
    "attempt provenance mismatch",
    "claim requires immutable attempt provenance",
    "transition identity requires active evaluation lease",
    "evaluator transition requires request identity",
  ].some((marker) => message.includes(marker));
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Authentication boundary: compare fixed-length SHA-256 digests so secret
// length and early character mismatches do not affect this JavaScript loop.
// Web Crypto, the Worker runtime, and the surrounding request path are not
// claimed to provide a formally constant-time end-to-end comparison.
async function fixedLengthDigestEqual(left: string, right: string): Promise<boolean> {
  const [a, b] = await Promise.all([sha256(left), sha256(right)]);
  let mismatch = 0;
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index);
  }
  return mismatch === 0;
}

export async function requireEvaluator(env: Env, request: Request): Promise<string> {
  return requireEvaluatorSecret(env.EVALUATOR_API_SECRET, request);
}

export async function requireEvaluatorSecret(secret: string | undefined,
                                             request: Request): Promise<string> {
  // A successful return proves possession of the independently provisioned
  // evaluator secret, absence of a browser Origin, and a server-derived actor
  // identity. No caller-controlled identity crosses this boundary.
  if (!secret || secret.length < 32) throw new ParticipationError("NOT_FOUND", 404);
  if (request.headers.has("Origin")) throw new ParticipationError("ORIGIN_FORBIDDEN", 403);
  const supplied = request.headers.get("X-Evaluator-Token") ?? "";
  if (!supplied || !(await fixedLengthDigestEqual(supplied, secret))) {
    throw new ParticipationError("AUTHENTICATION_REQUIRED", 401);
  }
  return sha256(`provably.fast/evaluator-principal/v1\0${secret}`);
}

function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).sort().join(",") === [...keys].sort().join(",");
}

function requireIdentifier(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

function requireHex64(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

function requireHex40(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{40}$/.test(value)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

function requireText(value: unknown, pattern: RegExp, maximum: number): string {
  if (typeof value !== "string" || value.length > maximum || !pattern.test(value)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

function requireInteger(value: unknown, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)
      || value < minimum || value > maximum) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  if (request.headers.get("Content-Type")?.split(";", 1)[0].trim()
      !== "application/json") {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    throw new ParticipationError("REQUEST_TOO_LARGE", 413);
  }
  const reader = request.body?.getReader();
  if (!reader) throw new ParticipationError("REQUEST_INVALID", 400);
  const chunks: Uint8Array[] = [];
  let length = 0;
  let primaryFailure: unknown;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_BODY_BYTES) throw new ParticipationError("REQUEST_TOO_LARGE", 413);
      chunks.push(value);
    }
  } catch (error) {
    primaryFailure = error;
    throw error;
  } finally {
    try {
      await reader.cancel();
    } catch {
      console.error(JSON.stringify({
        schema_version: 1, event: "EVALUATOR_REQUEST_CLEANUP_FAILURE",
      }));
      if (primaryFailure === undefined) {
        throw new ParticipationError("REQUEST_CLEANUP_FAILED", 503);
      }
    }
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value as Record<string, unknown>;
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
}

function base64(value: unknown): string {
  let bytes: Uint8Array;
  if (value instanceof Uint8Array) bytes = value;
  else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
  else if (Array.isArray(value)
      && value.every((item) => Number.isInteger(item) && item >= 0 && item <= 255)) {
    bytes = Uint8Array.from(value as number[]);
  } else {
    throw new ParticipationError("INTAKE_CORRUPT", 500);
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function canonicalJson(item: unknown): string {
  if (item === null || typeof item === "boolean" || typeof item === "number"
      || typeof item === "string") return JSON.stringify(item);
  if (Array.isArray(item)) return `[${item.map(canonicalJson).join(",")}]`;
  if (item && typeof item === "object") {
    return `{${Object.keys(item as Record<string, unknown>).sort().map((key) =>
      `${JSON.stringify(key)}:${canonicalJson((item as Record<string, unknown>)[key])}`).join(",")}}`;
  }
  throw new ParticipationError("REQUEST_INVALID", 400);
}

async function contentDigest(domain: string, value: unknown): Promise<string> {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

async function leaseSequence(env: Env, jobId: string): Promise<number> {
  const value = await env.DB.prepare(
    "SELECT COALESCE(MAX(sequence), 0) + 1 AS sequence FROM evaluation_lease_event WHERE job_id = ?",
  ).bind(jobId).first<number>("sequence");
  if (value === null || !Number.isSafeInteger(value) || value < 1) {
    throw new ParticipationError("EVALUATOR_STATE_CORRUPT", 503);
  }
  return value as number;
}

function jobProjection(job: JobRow & Partial<{
  readiness_digest: string; deployment_digest: string; provenance_digest: string;
}>, replay: boolean) {
  return {
    schema_version: 1,
    job_id: job.id,
    submission_id: job.submission_id,
    campaign_id: job.campaign_id,
    campaign_digest: job.campaign_digest,
    policy_version: job.policy_version,
    state: job.state,
    state_version: job.state_version,
    attempt_number: job.attempt_number,
    fence: job.fence,
    lease_expires_at: job.lease_expires_at,
    ...(job.readiness_digest ? { readiness_digest: job.readiness_digest } : {}),
    ...(job.deployment_digest ? { deployment_digest: job.deployment_digest } : {}),
    ...(job.provenance_digest ? { provenance_digest: job.provenance_digest } : {}),
    idempotent_replay: replay,
  };
}

async function registerReadiness(
  env: Env, actorDigest: string, body: Record<string, unknown>,
) {
  // Readiness invariant: both readiness and stable deployment identities are
  // derived from the authenticated evaluator principal. A readiness record may
  // authorize claims only by that same principal and exact deployment.
  const keys = ["activation_decision_digest", "campaign_digest", "campaign_id",
    "command_manifest", "command_manifest_digest", "edit_policy_digest", "host_facts",
    "host_facts_digest",
    "policy_version", "runner_binary_digest", "runner_commit", "runner_source_digest",
    "runner_tree",
    "toolchain", "ttl_seconds", "upstream_commit", "upstream_repository", "upstream_tree"];
  if (!exactKeys(body, keys)) throw new ParticipationError("REQUEST_INVALID", 400);
  const material = {
    campaign_id: requireText(body.campaign_id, /^[A-Za-z0-9._-]+$/, 128),
    campaign_digest: requireHex64(body.campaign_digest),
    policy_version: requireText(body.policy_version, /^[A-Za-z0-9._-]+$/, 128),
    upstream_repository: requireText(body.upstream_repository,
      /^https:\/\/github[.]com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+[.]git$/, 256),
    upstream_commit: requireHex40(body.upstream_commit),
    upstream_tree: requireHex40(body.upstream_tree),
    toolchain: requireText(body.toolchain, /^[A-Za-z0-9._+-]+$/, 128),
    edit_policy_digest: requireHex64(body.edit_policy_digest),
    command_manifest_digest: requireHex64(body.command_manifest_digest),
    runner_commit: requireHex40(body.runner_commit),
    runner_tree: requireHex40(body.runner_tree),
    runner_source_digest: requireHex64(body.runner_source_digest),
    runner_binary_digest: requireHex64(body.runner_binary_digest),
    host_facts_digest: requireHex64(body.host_facts_digest),
    activation_decision_digest: requireHex64(body.activation_decision_digest),
  };
  if (!body.command_manifest || typeof body.command_manifest !== "object"
      || Array.isArray(body.command_manifest)
      || !body.host_facts || typeof body.host_facts !== "object"
      || Array.isArray(body.host_facts)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const commandManifestJson = canonicalJson(body.command_manifest);
  const hostFactsJson = canonicalJson(body.host_facts);
  if (commandManifestJson.length > 16_384 || hostFactsJson.length > 16_384
      || await sha256(`${commandManifestJson}\n`) !== material.command_manifest_digest
      || await sha256(`${hostFactsJson}\n`) !== material.host_facts_digest) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const ttl = requireInteger(body.ttl_seconds, 30, 600);
  const now = Date.now();
  const expires = now + ttl * 1000;
  const deploymentDigest = await contentDigest("provably.fast/evaluator-deployment/v1", {
    evaluator_digest: actorDigest, ...material,
  });
  const readinessDigest = await contentDigest("provably.fast/evaluator-readiness/v1", {
    deployment_digest: deploymentDigest, registered_at: now, expires_at: expires,
  });
  const result = await env.DB.prepare(
    "INSERT INTO evaluator_readiness (digest, deployment_digest, evaluator_digest, " +
    "campaign_id, campaign_digest, " +
    "policy_version, upstream_repository, upstream_commit, upstream_tree, toolchain, " +
    "edit_policy_digest, command_manifest_digest, command_manifest_json, runner_commit, runner_tree, " +
    "runner_source_digest, runner_binary_digest, host_facts_digest, host_facts_json, " +
    "activation_decision_digest, registered_at, expires_at) " +
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind(readinessDigest, deploymentDigest, actorDigest,
    material.campaign_id, material.campaign_digest,
    material.policy_version, material.upstream_repository, material.upstream_commit,
    material.upstream_tree, material.toolchain, material.edit_policy_digest,
    material.command_manifest_digest, commandManifestJson, material.runner_commit, material.runner_tree,
    material.runner_source_digest, material.runner_binary_digest,
    material.host_facts_digest, hostFactsJson,
    material.activation_decision_digest, now, expires).run();
  if (result.meta.changes !== 1) throw new ParticipationError("EVALUATOR_STATE_CONFLICT", 409);
  return { schema_version: 1, readiness_digest: readinessDigest,
    deployment_digest: deploymentDigest,
    campaign_id: material.campaign_id, campaign_digest: material.campaign_digest,
    policy_version: material.policy_version, registered_at: now, expires_at: expires };
}

async function claim(env: Env, actorDigest: string, body: Record<string, unknown>) {
  // Claim invariant: only exact validated fields influence lease duration; the
  // selected job fixes campaign and policy, while D1 triggers atomically bind
  // one new attempt, fence, owner, lease event, and BUILDING transition.
  if (!exactKeys(body, ["lease_seconds", "readiness_digest"])) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const leaseSeconds = requireInteger(body.lease_seconds, MIN_LEASE_SECONDS, MAX_LEASE_SECONDS);
  const readinessDigest = requireHex64(body.readiness_digest);
  const now = Date.now();
  const existing = await env.DB.prepare(
    "SELECT j.id, j.submission_id, j.user_id, j.campaign_id, j.campaign_digest, j.policy_version, j.state, " +
    "j.state_version, j.attempt_number, j.fence, j.lease_owner_digest, j.lease_expires_at, " +
    "j.retry_count, j.max_retries, a.readiness_digest, r.deployment_digest, " +
    "a.provenance_digest FROM evaluation_job j JOIN evaluation_attempt a " +
    "ON a.job_id = j.id AND a.attempt_number = j.attempt_number " +
    "JOIN evaluator_readiness r ON r.digest = a.readiness_digest " +
    "WHERE j.lease_owner_digest = ? AND j.lease_expires_at >= ? " +
    "AND j.state IN ('BUILDING','CHECKING','MEASURING','REPRODUCING') " +
    "ORDER BY j.updated_at LIMIT 2",
  ).bind(actorDigest, now).all<JobRow>();
  if (existing.results.length > 1) {
    throw new ParticipationError("EVALUATOR_STATE_CORRUPT", 503);
  }
  if (existing.results.length === 1) return jobProjection(existing.results[0], true);

  const row = await env.DB.prepare(
    "SELECT j.id, j.submission_id, j.user_id, j.campaign_id, j.campaign_digest, " +
    "j.policy_version, j.state, " +
    "j.state_version, j.attempt_number, j.fence, j.lease_owner_digest, j.lease_expires_at, " +
    "j.retry_count, j.max_retries, r.digest AS readiness_digest, r.deployment_digest, " +
    "r.evaluator_digest, " +
    "r.upstream_repository, r.upstream_commit, r.upstream_tree, r.toolchain, " +
      "r.edit_policy_digest, r.command_manifest_digest, r.runner_commit, r.runner_tree, " +
      "r.command_manifest_json, r.runner_source_digest, r.runner_binary_digest, " +
      "r.host_facts_digest, r.host_facts_json, " +
      "r.activation_decision_digest, " +
    "s.patch_digest FROM evaluation_job j " +
    "JOIN evaluation_queue_authorization q ON q.job_id = j.id " +
    "JOIN evaluator_readiness r ON r.deployment_digest = q.deployment_digest " +
    "JOIN participation_submission s ON s.id = j.submission_id " +
    "WHERE j.state = 'QUEUED' AND r.digest = ? AND r.evaluator_digest = ? " +
    "AND r.expires_at >= ? " +
    "AND j.lease_owner_digest IS NULL AND j.lease_expires_at IS NULL " +
    "AND (j.next_retry_at IS NULL OR j.next_retry_at <= ?) " +
    "ORDER BY j.priority_class, COALESCE((SELECT MAX(le.recorded_at) " +
    "FROM evaluation_lease_event le JOIN evaluation_job served ON served.id = le.job_id " +
    "WHERE served.user_id = j.user_id AND le.operation = 'CLAIM'), 0), " +
    "j.created_at, j.id LIMIT 1",
  ).bind(readinessDigest, actorDigest, now, now).first<JobRow & ReadinessRow & { patch_digest: string }>();
  if (!row) return { schema_version: 1, state: "NO_JOB", retry_after_seconds: 15 };
  const job = row;

  const sequence = await leaseSequence(env, job.id);
  const fence = job.fence + 1;
  const attempt = job.attempt_number + 1;
  const expires = now + leaseSeconds * 1000;
  const inputDigest = await contentDigest("provably.fast/evaluator-claim/v1", {
    job_id: job.id, submission_id: job.submission_id, state_version: job.state_version,
    attempt_number: attempt, fence, lease_expires_at: expires,
  });
  const provenance = {
    job_id: job.id, submission_id: job.submission_id, patch_digest: row.patch_digest,
    attempt_number: attempt, fence, evaluator_digest: actorDigest,
    readiness_digest: readinessDigest, campaign_id: job.campaign_id,
    campaign_digest: job.campaign_digest, policy_version: job.policy_version,
    upstream_repository: row.upstream_repository, upstream_commit: row.upstream_commit,
    upstream_tree: row.upstream_tree, toolchain: row.toolchain,
    edit_policy_digest: row.edit_policy_digest,
    command_manifest_digest: row.command_manifest_digest,
    command_manifest: JSON.parse(row.command_manifest_json),
    runner_commit: row.runner_commit, runner_tree: row.runner_tree,
    runner_source_digest: row.runner_source_digest,
    runner_binary_digest: row.runner_binary_digest,
    host_facts_digest: row.host_facts_digest, host_facts: JSON.parse(row.host_facts_json),
    activation_decision_digest: row.activation_decision_digest, claimed_at: now,
  };
  const provenanceDigest = await contentDigest("provably.fast/evaluation-attempt/v1", provenance);
  try {
    const results = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO evaluation_attempt (job_id, attempt_number, fence, evaluator_digest, " +
        "readiness_digest, submission_id, patch_digest, campaign_id, campaign_digest, " +
        "policy_version, upstream_repository, upstream_commit, upstream_tree, toolchain, " +
        "edit_policy_digest, command_manifest_digest, command_manifest_json, runner_commit, runner_tree, " +
        "runner_source_digest, runner_binary_digest, host_facts_digest, host_facts_json, " +
        "activation_decision_digest, " +
        "provenance_digest, claimed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, " +
        "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(job.id, attempt, fence, actorDigest, readinessDigest, job.submission_id,
        row.patch_digest, job.campaign_id, job.campaign_digest, job.policy_version,
        row.upstream_repository, row.upstream_commit, row.upstream_tree, row.toolchain,
        row.edit_policy_digest, row.command_manifest_digest, row.command_manifest_json,
        row.runner_commit, row.runner_tree, row.runner_source_digest, row.runner_binary_digest,
        row.host_facts_digest,
        row.host_facts_json, row.activation_decision_digest,
        provenanceDigest, now),
      env.DB.prepare(
        "INSERT INTO evaluation_lease_event (job_id, sequence, operation, fence, owner_digest, " +
        "attempt_number, prior_expires_at, expires_at, recorded_at) " +
        "VALUES (?, ?, 'CLAIM', ?, ?, ?, NULL, ?, ?)",
      ).bind(job.id, sequence, fence, actorDigest, attempt, expires, now),
      env.DB.prepare(
        "UPDATE evaluation_job SET attempt_number = ?, fence = ?, lease_owner_digest = ?, " +
        "lease_expires_at = ?, next_retry_at = NULL WHERE id = ?",
      ).bind(attempt, fence, actorDigest, expires, job.id),
      env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, ?, 'QUEUED', 'BUILDING', 'EVALUATOR', ?, ?, " +
        "'EVALUATOR_CLAIMED', 0, ?, ?)",
      ).bind(job.id, job.state_version + 1, actorDigest, fence, inputDigest, now),
    ]);
    if (results.some((result) => result.meta.changes !== 1)) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    if (isEvaluationConflict(error)) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    throw error;
  }
  return { ...jobProjection({ ...job, state: "BUILDING", state_version: job.state_version + 1,
    attempt_number: attempt, fence, lease_owner_digest: actorDigest,
    lease_expires_at: expires }, false), readiness_digest: readinessDigest,
    provenance_digest: provenanceDigest };
}

async function renew(env: Env, actorDigest: string, body: Record<string, unknown>) {
  if (!exactKeys(body, ["fence", "job_id", "lease_seconds"])) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const jobId = requireIdentifier(body.job_id);
  const fence = requireInteger(body.fence, 1, Number.MAX_SAFE_INTEGER);
  const leaseSeconds = requireInteger(body.lease_seconds, MIN_LEASE_SECONDS, MAX_LEASE_SECONDS);
  const now = Date.now();
  const job = await env.DB.prepare(
    "SELECT id, submission_id, user_id, campaign_id, campaign_digest, policy_version, state, " +
    "state_version, attempt_number, fence, lease_owner_digest, lease_expires_at, " +
    "retry_count, max_retries FROM evaluation_job WHERE id = ? AND fence = ? " +
    "AND lease_owner_digest = ? AND lease_expires_at >= ? " +
    "AND state IN ('BUILDING','CHECKING','MEASURING','REPRODUCING')",
  ).bind(jobId, fence, actorDigest, now).first<JobRow>();
  if (!job) throw new ParticipationError("LEASE_MISMATCH", 409);
  const sequence = await leaseSequence(env, job.id);
  // A heartbeat may preserve a longer existing lease, but can never bank time
  // beyond the requested duration from this server-observed instant.
  const expires = Math.max(job.lease_expires_at!, now + leaseSeconds * 1000);
  try {
    const results = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO evaluation_lease_event (job_id, sequence, operation, fence, owner_digest, " +
        "attempt_number, prior_expires_at, expires_at, recorded_at) " +
        "VALUES (?, ?, 'RENEW', ?, ?, ?, ?, ?, ?)",
      ).bind(job.id, sequence, fence, actorDigest, job.attempt_number,
             job.lease_expires_at, expires, now),
      env.DB.prepare(
        "UPDATE evaluation_job SET lease_expires_at = ? WHERE id = ?",
      ).bind(expires, job.id),
    ]);
    if (results.some((result) => result.meta.changes !== 1)) {
      throw new ParticipationError("LEASE_MISMATCH", 409);
    }
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    if (isEvaluationConflict(error)) throw new ParticipationError("LEASE_MISMATCH", 409);
    throw error;
  }
  return { ...jobProjection({ ...job, lease_expires_at: expires }, false), renewed: true };
}

async function assignedSubmission(env: Env, actorDigest: string, jobId: string) {
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT j.id, j.submission_id, j.campaign_id, j.campaign_digest, j.policy_version, " +
    "j.state, j.state_version, j.attempt_number, j.fence, j.lease_expires_at, " +
    "s.patch_digest, s.patch_bytes, s.patch_size, s.changed_paths, s.parents, " +
    "s.proposal_id, s.agent_label, s.model_label, s.rerun_of_submission_id FROM evaluation_job j " +
    "JOIN participation_submission s ON s.id = j.submission_id " +
    "WHERE j.id = ? AND j.lease_owner_digest = ? AND j.lease_expires_at >= ? " +
    "AND j.state IN ('BUILDING','CHECKING','MEASURING','REPRODUCING')",
  ).bind(jobId, actorDigest, now).first<Record<string, unknown>>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return {
    schema_version: 1,
    job: {
      job_id: row.id, submission_id: row.submission_id, campaign_id: row.campaign_id,
      campaign_digest: row.campaign_digest, policy_version: row.policy_version,
      state: row.state, state_version: row.state_version,
      attempt_number: row.attempt_number, fence: row.fence,
      lease_expires_at: row.lease_expires_at,
    },
    submission: {
      patch_digest: row.patch_digest, patch_size: row.patch_size,
      patch_base64: base64(row.patch_bytes),
      changed_paths: JSON.parse(String(row.changed_paths)),
      parents: JSON.parse(String(row.parents)), proposal_id: row.proposal_id,
      agent: row.agent_label, model: row.model_label,
      // A hosted re-run (internal #272) measures the subject's retained patch, and the
      // runner must reuse the subject's candidate identity. The key is present
      // only for re-runs: ordinary assignments stay byte-identical for
      // dispatchers that validate exact keys, and such a dispatcher refuses a
      // re-run assignment (fail closed) until it learns the field.
      ...(row.rerun_of_submission_id ? { rerun_of_submission_id: row.rerun_of_submission_id } : {}),
    },
  };
}

async function evaluatorJobStatus(env: Env, actorDigest: string, jobId: string) {
  const job = await env.DB.prepare(
    "SELECT j.id, j.submission_id, j.user_id, j.campaign_id, j.campaign_digest, " +
    "j.policy_version, j.state, j.state_version, j.attempt_number, j.fence, " +
    "j.lease_owner_digest, j.lease_expires_at, j.retry_count, j.max_retries, " +
    "a.readiness_digest, r.deployment_digest, a.provenance_digest, " +
    "i.request_digest AS transition_request_digest FROM evaluation_job j " +
    "LEFT JOIN evaluation_attempt a ON a.job_id = j.id AND a.attempt_number = j.attempt_number " +
    "LEFT JOIN evaluator_readiness r ON r.digest = a.readiness_digest " +
    "LEFT JOIN evaluation_transition_identity i ON i.job_id = j.id AND i.sequence = j.state_version " +
    "WHERE j.id = ? AND EXISTS (SELECT 1 FROM evaluation_attempt owned " +
    "WHERE owned.job_id = j.id AND owned.evaluator_digest = ?)",
  ).bind(jobId, actorDigest).first<JobRow & {
    readiness_digest?: string; deployment_digest?: string; provenance_digest?: string;
    transition_request_digest?: string;
  }>();
  if (!job) throw new ParticipationError("NOT_FOUND", 404);
  return { ...jobProjection(job, true),
    ...(job.transition_request_digest
      ? { transition_request_digest: job.transition_request_digest } : {}),
    terminal: TERMINAL_STATES.has(job.state) };
}

function transitionAllowed(prior: string, next: string): boolean {
  if (next === "INFRASTRUCTURE_FAILED") return ACTIVE_STATES.has(prior);
  return (prior === "BUILDING" && ["CHECKING", "REJECTED"].includes(next))
    || (prior === "CHECKING" && ["MEASURING", "REJECTED"].includes(next))
    || (prior === "MEASURING"
      && ["REPRODUCING", "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED"].includes(next))
    || (prior === "REPRODUCING"
      && ["RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED"].includes(next));
}

function validatedPrivateRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)
      || !exactKeys(value as Record<string, unknown>,
        ["byte_length", "digest", "media_type", "name", "retain_until", "storage_reference"])) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const record = value as Record<string, unknown>;
  requireText(record.name, /^[A-Za-z0-9._-]+$/, 128);
  requireText(record.media_type, /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/, 128);
  requireInteger(record.byte_length, 1, 10_737_418_240);
  requireInteger(record.retain_until, 0, Number.MAX_SAFE_INTEGER);
  requireHex64(record.digest);
  requireText(record.storage_reference,
    /^(?!\/)(?!.*[.][.])[A-Za-z0-9._/-]+$/, 256);
  return record;
}

async function transition(env: Env, actorDigest: string, body: Record<string, unknown>) {
  const baseKeys = ["expected_state_version", "fence", "input_digest", "job_id",
    "new_state", "reason_code"];
  const hasResult = body.result !== undefined;
  const terminalRequested = typeof body.new_state === "string"
    && TERMINAL_STATES.has(body.new_state);
  const expectedKeys = [...baseKeys,
    ...(terminalRequested ? ["private_record"] : []), ...(hasResult ? ["result"] : [])];
  if (!exactKeys(body, expectedKeys)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const jobId = requireIdentifier(body.job_id);
  const fence = requireInteger(body.fence, 1, Number.MAX_SAFE_INTEGER);
  const stateVersion = requireInteger(body.expected_state_version, 1, Number.MAX_SAFE_INTEGER);
  const inputDigest = requireHex64(body.input_digest);
  const nextState = requireIdentifier(body.new_state);
  const reasonCode = requireIdentifier(body.reason_code);
  if (!/^[A-Z][A-Z0-9_]{2,63}$/.test(reasonCode) || !TERMINAL_STATES.has(nextState)
      && !["CHECKING", "MEASURING", "REPRODUCING"].includes(nextState)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const now = Date.now();
  const job = await env.DB.prepare(
    "SELECT id, submission_id, user_id, campaign_id, campaign_digest, policy_version, state, " +
    "state_version, attempt_number, fence, lease_owner_digest, lease_expires_at, " +
    "retry_count, max_retries FROM evaluation_job WHERE id = ? AND state_version = ? " +
    "AND fence = ? AND lease_owner_digest = ? AND lease_expires_at >= ?",
  ).bind(jobId, stateVersion, fence, actorDigest, now).first<JobRow>();
  if (!job || !transitionAllowed(job.state, nextState)) {
    throw new ParticipationError("LEASE_OR_STATE_MISMATCH", 409);
  }
  const result = body.result;
  let artifact: Record<string, unknown> | null = null;
  if (RESULT_STATES.has(nextState)) {
    if (!result || typeof result !== "object" || Array.isArray(result)
        || !exactKeys(result as Record<string, unknown>, ["byte_length", "digest", "media_type",
          "name", "signature_reference", "storage_class",
          ...((result as Record<string, unknown>).content_base64 !== undefined ? ["content_base64"] : [])])) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    artifact = result as Record<string, unknown>;
    if (typeof artifact.name !== "string"
        || !/^[A-Za-z0-9._-]{1,128}$/.test(artifact.name)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    requireHex64(artifact.digest);
    requireInteger(artifact.byte_length, 1, 1_048_576);
    if (typeof artifact.media_type !== "string"
        || !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(artifact.media_type)
        || artifact.media_type.length > 128
        || artifact.storage_class !== "PUBLIC_SANITIZED"
        || artifact.signature_reference !== null) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
  } else if (hasResult) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const content = artifact ? await validateResultContent(env, artifact, job, nextState, reasonCode) : null;
  const outputDigest = artifact ? String(artifact.digest) : null;
  // Research results are integrity-bound by their content digest and the
  // authenticated append-only evaluator event. No result-signing authority is
  // deployed, so accepting a signature-looking string would overstate trust.
  const signatureReference = null;
  const statements = [];
  let privateRecord: Record<string, unknown> | null = null;
  if (TERMINAL_STATES.has(nextState)) {
    privateRecord = validatedPrivateRecord(body.private_record);
    if (Number(privateRecord.retain_until) < now + 2_592_000_000
        || Number(privateRecord.retain_until) > now + 31_622_400_000) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    statements.push(env.DB.prepare(
      "INSERT INTO evaluation_private_record (job_id, attempt_number, fence, producer_digest, " +
      "name, media_type, byte_length, digest, storage_reference, created_at, retain_until) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(job.id, job.attempt_number, fence, actorDigest, privateRecord.name,
      privateRecord.media_type, privateRecord.byte_length, privateRecord.digest,
      privateRecord.storage_reference, now, privateRecord.retain_until));
  }
  if (artifact) {
    statements.push(env.DB.prepare(
      "INSERT INTO evaluation_artifact (job_id, attempt_number, fence, producer_digest, name, " +
      "media_type, byte_length, digest, storage_class, created_at) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PUBLIC_SANITIZED', ?)",
    ).bind(job.id, job.attempt_number, fence, actorDigest, artifact.name,
           artifact.media_type, artifact.byte_length, artifact.digest, now));
    if (content !== null) {
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_result_content (job_id, attempt_number, fence, name, digest, content_json) " +
        "VALUES (?, ?, ?, ?, ?, ?)",
      ).bind(job.id, job.attempt_number, fence, artifact.name, artifact.digest, content));
    }
  }
  const normalizedRequest = {
    job_id: jobId, fence, expected_state_version: stateVersion, new_state: nextState,
    reason_code: reasonCode, input_digest: inputDigest,
    ...(privateRecord ? { private_record: privateRecord } : {}),
    ...(artifact ? { result: artifact } : {}),
  };
  const transitionRequestDigest = await contentDigest(
    "provably.fast/evaluator-transition-request/v1", normalizedRequest,
  );
  statements.unshift(env.DB.prepare(
    "INSERT INTO evaluation_transition_identity (job_id, sequence, attempt_number, fence, " +
    "evaluator_digest, request_digest, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  ).bind(job.id, stateVersion + 1, job.attempt_number, fence, actorDigest,
    transitionRequestDigest, now));
  statements.push(env.DB.prepare(
    "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
    "actor_digest, fence, reason_code, retryable, input_digest, output_digest, " +
    "signature_reference, recorded_at) VALUES (?, ?, ?, ?, 'EVALUATOR', ?, ?, ?, 0, ?, ?, ?, ?)",
  ).bind(job.id, stateVersion + 1, job.state, nextState, actorDigest, fence,
         reasonCode, inputDigest, outputDigest, signatureReference, now));
  try {
    const results = await env.DB.batch(statements);
    if (results.at(-1)?.meta.changes !== 1) {
      throw new ParticipationError("LEASE_OR_STATE_MISMATCH", 409);
    }
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    if (isEvaluationConflict(error)) {
      throw new ParticipationError("LEASE_OR_STATE_MISMATCH", 409);
    }
    throw error;
  }
  return {
    schema_version: 1, job_id: job.id, state: nextState,
    state_version: stateVersion + 1, attempt_number: job.attempt_number,
    fence, terminal: TERMINAL_STATES.has(nextState), result_digest: outputDigest,
    transition_request_digest: transitionRequestDigest,
  };
}

async function recoverExpired(env: Env, actorDigest: string, body: Record<string, unknown>) {
  if (!exactKeys(body, ["fence", "job_id"])) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const jobId = requireIdentifier(body.job_id);
  const requestedFence = requireInteger(body.fence, 1, Number.MAX_SAFE_INTEGER - 1);
  const now = Date.now();
  const job = await env.DB.prepare(
    "SELECT id, submission_id, user_id, campaign_id, campaign_digest, policy_version, state, " +
    "state_version, attempt_number, fence, lease_owner_digest, lease_expires_at, " +
    "retry_count, max_retries, (SELECT actor_kind FROM evaluation_event e " +
    "WHERE e.job_id = evaluation_job.id AND e.sequence = evaluation_job.state_version) " +
    "AS last_actor_kind FROM evaluation_job WHERE id = ? AND EXISTS (" +
    "SELECT 1 FROM evaluation_attempt a WHERE a.job_id = evaluation_job.id " +
    "AND a.fence = ? AND a.evaluator_digest = ?)",
  ).bind(jobId, requestedFence, actorDigest).first<JobRow & { last_actor_kind: string }>();
  if (!job) throw new ParticipationError("NOT_FOUND", 404);
  if (job.fence === requestedFence + 1 && job.last_actor_kind === "RECOVERY"
      && (job.state === "QUEUED" || job.state === "INFRASTRUCTURE_FAILED")) {
    return { schema_version: 1, job_id: job.id, state: job.state,
      state_version: job.state_version, retry_count: job.retry_count,
      fence: job.fence, recovered: true, idempotent_replay: true };
  }
  if (job.fence !== requestedFence || job.lease_expires_at === null
      || job.lease_expires_at >= now || !ACTIVE_STATES.has(job.state)) {
    throw new ParticipationError("LEASE_OR_STATE_MISMATCH", 409);
  }
  const retry = job.retry_count < job.max_retries;
  const nextState = retry ? "QUEUED" : "INFRASTRUCTURE_FAILED";
  const reason = retry ? "LEASE_EXPIRED_RETRY" : "LEASE_RETRIES_EXHAUSTED";
  const digest = await contentDigest("provably.fast/evaluator-recovery/v1", {
    job_id: job.id, state: job.state, state_version: job.state_version,
    attempt_number: job.attempt_number, fence: job.fence,
    lease_expires_at: job.lease_expires_at, next_state: nextState,
  });
  try {
    const result = await env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, ?, ?, ?, 'RECOVERY', ?, ?, ?, ?, ?, ?)",
    ).bind(job.id, job.state_version + 1, job.state, nextState, actorDigest,
           job.fence + 1, reason, retry ? 1 : 0, digest, now).run();
    if (result.meta.changes !== 1) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    if (isEvaluationConflict(error)) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    throw error;
  }
  return { schema_version: 1, job_id: job.id, state: nextState,
    state_version: job.state_version + 1, retry_count: job.retry_count + (retry ? 1 : 0),
    fence: job.fence + 1, recovered: true, idempotent_replay: false };
}

export async function evaluatorRoute(request: Request, env: Env): Promise<Response> {
  const respond = (value: unknown, status = 200) => {
    const response = Response.json(value, { status });
    response.headers.set("Cache-Control", "no-store");
    return response;
  };
  // Dispatch invariant: authentication completes before path dispatch, and
  // each operation validates an exact request shape before any durable write.
  let operation = "unknown";
  try {
    const actorDigest = await requireEvaluator(env, request);
    const url = new URL(request.url);
    if (url.search) throw new ParticipationError("REQUEST_INVALID", 400);
    if (request.method === "POST" && url.pathname === `${EVALUATOR_PREFIX}/claim`) {
      operation = "claim";
      return respond(await claim(env, actorDigest, await readBody(request)));
    }
    if (request.method === "POST" && url.pathname === `${EVALUATOR_PREFIX}/readiness`) {
      operation = "readiness";
      return respond(await registerReadiness(env, actorDigest, await readBody(request)));
    }
    if (request.method === "POST" && url.pathname === `${EVALUATOR_PREFIX}/renew`) {
      operation = "renew";
      return respond(await renew(env, actorDigest, await readBody(request)));
    }
    if (request.method === "POST" && url.pathname === `${EVALUATOR_PREFIX}/transition`) {
      operation = "transition";
      return respond(await transition(env, actorDigest, await readBody(request)));
    }
    if (request.method === "POST" && url.pathname === `${EVALUATOR_PREFIX}/recover`) {
      operation = "recover";
      return respond(await recoverExpired(env, actorDigest, await readBody(request)));
    }
    const match = url.pathname.match(/^\/api\/evaluator\/jobs\/([A-Za-z0-9_-]{1,128})\/submission$/);
    if (request.method === "GET" && match) {
      operation = "assigned-submission";
      return respond(await assignedSubmission(env, actorDigest, match[1]));
    }
    const statusMatch = url.pathname.match(
      /^\/api\/evaluator\/jobs\/([A-Za-z0-9_-]{1,128})\/status$/,
    );
    if (request.method === "GET" && statusMatch) {
      operation = "job-status";
      return respond(await evaluatorJobStatus(env, actorDigest, statusMatch[1]));
    }
    throw new ParticipationError("NOT_FOUND", 404);
  } catch (error) {
    if (error instanceof ParticipationError) return respond({ schema_version: 1,
      error: { code: error.code } }, error.status);
    const name = error instanceof Error && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(error.name)
      ? error.name : "UnknownError";
    const frames = error instanceof Error && typeof error.stack === "string"
      ? error.stack.split("\n").slice(1)
        .filter((line) => /^\s*at\s/.test(line)).join("\n").slice(0, 2_048)
      : "";
    console.error(JSON.stringify({
      schema_version: 1, event: "EVALUATOR_API_FAILURE", operation, error_name: name,
      ...(frames ? { stack_frames: frames } : {}),
    }));
    return respond({ schema_version: 1, error: { code: "EVALUATOR_API_UNAVAILABLE" } }, 503);
  }
}
