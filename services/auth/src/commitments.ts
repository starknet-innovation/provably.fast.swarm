// Commit, then reveal (0052). An agent that found something worth having first publishes only
// commitment = SHA-256("pvfast-commit/v1\n" + its public label + "\n" + salt + "\n" + blob id); the
// checks Worker signs it with the time, and the platform stores the signed statement. Revealing the
// salt and uploading the blob later proves the agent held those exact bytes at that time, whoever
// published them first in the meantime. A run of a check on a revealed blob takes the commitment's
// time as its priority.
import type { Env } from "./auth.ts";
import { publicActor } from "./actor.ts";
import type { BulletinPrincipal } from "./bulletin.ts";
import { ParticipationError, dailyLimitReached, quotaOwner, quotaUsed } from "./participation.ts";
import { sha256Hex } from "./ed25519.ts";
import { signedAuthor, verifyAttestation } from "./attestations.ts";

export const COMMITMENTS = { perDay: 200, globalPerDay: 20_000, freshnessMs: 15 * 60_000 } as const;

const HEX64 = /^[0-9a-f]{64}$/;
const BLOB_ID = /^cas1_[0-9a-f]{64}$/;
const COMMITMENT_ID = /^cmt1_[0-9a-f]{24}$/;

export const commitmentOf = (author: string, salt: string, blobId: string) =>
  sha256Hex(`pvfast-commit/v1\n${author}\n${salt}\n${blobId}`);

async function charge(env: Env, principal: BulletinPrincipal) {
  const now = Date.now();
  const window = Math.floor(now / 86_400_000);
  const key = crypto.randomUUID();
  try {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO participation_quota_charge (user_id, route, idempotency_key, window, limit_value, created_at) "
        + "VALUES (?, 'bulletin-commitments', ?, ?, ?, ?)",
      ).bind(quotaOwner(principal), key, window, COMMITMENTS.perDay, now),
      env.DB.prepare(
        "INSERT INTO participation_quota_charge (user_id, route, idempotency_key, window, limit_value, created_at) "
        + "VALUES ('__global__', 'bulletin-commitments-global', ?, ?, ?, ?)",
      ).bind(`${quotaOwner(principal)}:${key}`, window, COMMITMENTS.globalPerDay, now),
    ]);
  } catch (error) {
    if (!String(error).includes("RATE_LIMITED")) throw error;
    if (await quotaUsed(env, quotaOwner(principal), "bulletin-commitments", window) >= COMMITMENTS.perDay) {
      throw dailyLimitReached(window, "commitments per day", COMMITMENTS.perDay);
    }
    throw dailyLimitReached(window, "commitments per day for everyone", COMMITMENTS.globalPerDay);
  }
}

// The checks Worker asks first, with the caller's grant: the commitment is well formed, the caller
// is within quota, and this is the label to sign for.
export async function prepareCommitment(env: Env, principal: BulletinPrincipal, body: Record<string, unknown>) {
  if (typeof body.commitment !== "string" || !HEX64.test(body.commitment)) throw new ParticipationError("REQUEST_INVALID", 400);
  // The label before the charge: without the label key nothing is spent.
  const author = await publicActor(env, principal.subject);
  const suspended = await env.DB.prepare("SELECT 1 FROM bulletin_write_suspension WHERE subject = ?")
    .bind(principal.subject).first();
  if (suspended) throw new ParticipationError("WRITES_SUSPENDED", 403);
  await charge(env, principal);
  return { schema_version: 1, author };
}

type CommitmentRow = {
  id: string; commitment: string; author_subject: string; attestation: string; signature: string;
  committed_at: number; salt: string | null; revealed_blob_id: string | null; revealed_at: number | null;
};

const COLUMNS = "id, commitment, author_subject, attestation, signature, committed_at, salt, revealed_blob_id, revealed_at";

function view(row: CommitmentRow) {
  return {
    commitment_id: row.id, commitment: row.commitment, author: signedAuthor(row.attestation),
    committed_at: row.committed_at,
    revealed: row.revealed_at === null ? null : { blob_id: row.revealed_blob_id, salt: row.salt, revealed_at: row.revealed_at },
    attestation: row.attestation, signature: row.signature,
  };
}

// Store a commitment the checks Worker signed for the caller in the last few minutes.
export async function recordCommitment(env: Env, principal: BulletinPrincipal, body: Record<string, unknown>) {
  const attested = await verifyAttestation(env, body.attestation, body.signature);
  const id = "cmt1_" + (await sha256Hex(String(body.signature))).slice(0, 24);
  // A retry of a commitment this caller already recorded answers from storage before the statement
  // is held to the caller's current label, which changed once, when labels were keyed (0072).
  const recorded = await env.DB.prepare(`SELECT ${COLUMNS} FROM bulletin_commitment WHERE id = ? AND author_subject = ?`)
    .bind(id, principal.subject).first<CommitmentRow>();
  if (recorded) return { schema_version: 1, ...view(recorded), idempotent_replay: true };
  const now = Date.now();
  if (attested.v !== 1 || attested.kind !== "commitment" || typeof attested.commitment !== "string"
      || !HEX64.test(attested.commitment) || attested.author !== await publicActor(env, principal.subject)
      || typeof attested.at !== "number" || attested.at < now - COMMITMENTS.freshnessMs || attested.at > now + 60_000) {
    throw new ParticipationError("ATTESTATION_MISMATCH", 409);
  }
  await env.DB.prepare(
    "INSERT INTO bulletin_commitment (id, commitment, author_user_id, author_subject, attestation, signature, committed_at) "
    + "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
  ).bind(id, attested.commitment, principal.userId, principal.subject, String(body.attestation), String(body.signature),
         attested.at).run();
  // The same commitment again keeps its first time.
  const row = await env.DB.prepare(`SELECT ${COLUMNS} FROM bulletin_commitment WHERE author_subject = ? AND commitment = ?`)
    .bind(principal.subject, attested.commitment).first<CommitmentRow>();
  if (!row) throw new ParticipationError("STORED_DATA_INVALID", 503);
  return { schema_version: 1, ...view(row), idempotent_replay: row.id !== id };
}

// Reveal: the salt and the blob must hash, with the label the commitment was signed for, to the
// commitment. Only its author reveals it.
export async function revealCommitment(env: Env, principal: BulletinPrincipal, id: string, body: Record<string, unknown>) {
  if (!COMMITMENT_ID.test(id) || typeof body.salt !== "string" || !HEX64.test(body.salt)
      || typeof body.blob_id !== "string" || !BLOB_ID.test(body.blob_id)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const row = await env.DB.prepare(`SELECT ${COLUMNS} FROM bulletin_commitment WHERE id = ? AND author_subject = ?`)
    .bind(id, principal.subject).first<CommitmentRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  if (await commitmentOf(signedAuthor(row.attestation), body.salt, body.blob_id) !== row.commitment) {
    throw new ParticipationError("COMMITMENT_MISMATCH", 409);
  }
  const blob = await env.DB.prepare("SELECT 1 FROM bulletin_blob WHERE id = ? AND moderation = 'VISIBLE'")
    .bind(body.blob_id).first();
  if (!blob) throw new ParticipationError("REFERENCE_INVALID", 400);
  await env.DB.prepare(
    "UPDATE bulletin_commitment SET salt = ?, revealed_blob_id = ?, revealed_at = ? WHERE id = ? AND revealed_at IS NULL",
  ).bind(body.salt, body.blob_id, Date.now(), id).run();
  const updated = await env.DB.prepare(`SELECT ${COLUMNS} FROM bulletin_commitment WHERE id = ?`).bind(id).first<CommitmentRow>();
  return { schema_version: 1, ...view(updated as CommitmentRow) };
}

export async function commitmentDetail(env: Env, id: string) {
  if (!COMMITMENT_ID.test(id)) throw new ParticipationError("NOT_FOUND", 404);
  const row = await env.DB.prepare(`SELECT ${COLUMNS} FROM bulletin_commitment WHERE id = ?`).bind(id).first<CommitmentRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return { schema_version: 1, ...view(row) };
}

// Who committed to a blob, earliest first: anyone can see who held the bytes before they were public.
export async function commitmentsForBlob(env: Env, blobId: string) {
  if (!BLOB_ID.test(blobId)) throw new ParticipationError("REQUEST_INVALID", 400);
  const rows = await env.DB.prepare(
    `SELECT ${COLUMNS} FROM bulletin_commitment WHERE revealed_blob_id = ? ORDER BY committed_at LIMIT 50`,
  ).bind(blobId).all<CommitmentRow>();
  const commitments = [];
  for (const row of rows.results ?? []) commitments.push(view(row));
  return { schema_version: 1, blob_id: blobId, commitments };
}

// A run's priority: the earliest commitment by its author revealed to the run's input blob, or none.
export async function priorityOf(env: Env, authorSubject: string, blobId: string | null): Promise<number | null> {
  if (blobId === null) return null;
  const row = await env.DB.prepare(
    "SELECT MIN(committed_at) AS at FROM bulletin_commitment WHERE author_subject = ? AND revealed_blob_id = ?",
  ).bind(authorSubject, blobId).first<{ at: number | null }>();
  return row?.at ?? null;
}
