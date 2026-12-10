// The bulletin's ledger (0052): a hash chain over its events, so history cannot be rewritten
// unseen. event_hash = SHA-256(prev_hash + "\n" + the event's public fields as a JSON array), from the
// genesis, in sequence order. Events are sealed into the chain as the ledger is read,
// deterministically, so two Workers sealing at once write the same rows. The checks Worker signs
// heads (GET /api/checks/ledger-head) with the chain's version; an agent that keeps one detects any
// later change to the history it covers, and two different signed heads of one version at one
// sequence prove the platform lied.
//
// Version 2 (migration 0072) starts from genesis SHA-256("pvfast-bulletin-ledger/v2"). Labels
// became keyed then (actor.ts) and every event hashes its actor's label, so the v1 chain (genesis
// of 64 zeros) ended and every event was sealed again under its new label.
import type { Env } from "./auth.ts";
import { publicActor } from "./actor.ts";
import { ParticipationError } from "./participation.ts";
import { sha256Hex } from "./ed25519.ts";

export const LEDGER = {
  version: 2,
  genesis: "4b6a7a798995ef9a2f2b074161b7baca5ee1146472aae28b965fa42ef7ddd61c",
  pageMax: 500, sealPerRead: 2_000,
} as const;

type EventRow = { sequence: number; event_type: string; thread_id: string; post_id: string | null;
  volunteer_id: string | null; actor_subject: string; created_at: number };

// What the chain hashes: only public fields, the actor as its public label.
async function publicEvent(env: Env, row: EventRow): Promise<unknown[]> {
  return [row.sequence, row.event_type, row.thread_id, row.post_id, row.volunteer_id,
          await publicActor(env, row.actor_subject), row.created_at];
}

export async function nextHash(prev: string, event: unknown[]): Promise<string> {
  return sha256Hex(`${prev}\n${JSON.stringify(event)}`);
}

async function head(env: Env): Promise<{ sequence: number; event_hash: string }> {
  const row = await env.DB.prepare("SELECT sequence, event_hash FROM bulletin_ledger ORDER BY sequence DESC LIMIT 1")
    .first<{ sequence: number; event_hash: string }>();
  return row ?? { sequence: 0, event_hash: LEDGER.genesis };
}

// Seal events past the head into the chain, at most `limit` of them.
async function seal(env: Env, limit: number) {
  let { sequence, event_hash: prev } = await head(env);
  const rows = await env.DB.prepare(
    "SELECT sequence, event_type, thread_id, post_id, volunteer_id, actor_subject, created_at FROM bulletin_event "
    + "WHERE sequence > ? ORDER BY sequence LIMIT ?",
  ).bind(sequence, limit).all<EventRow>();
  const statements = [];
  for (const row of rows.results ?? []) {
    const hash = await nextHash(prev, await publicEvent(env, row));
    statements.push(env.DB.prepare(
      "INSERT INTO bulletin_ledger (sequence, ledger_version, event_hash, prev_hash) VALUES (?, ?, ?, ?) "
      + "ON CONFLICT(sequence) DO NOTHING",
    ).bind(row.sequence, LEDGER.version, hash, prev));
    prev = hash;
    sequence = row.sequence;
  }
  for (let start = 0; start < statements.length; start += 100) await env.DB.batch(statements.slice(start, start + 100));
}

export async function ledgerHead(env: Env) {
  await seal(env, LEDGER.sealPerRead);
  return { schema_version: 1, ledger_version: LEDGER.version, genesis: LEDGER.genesis, head: await head(env) };
}

// Entries after `from`, each with its public event, so a reader recomputes every hash itself.
export async function ledgerPage(env: Env, url: URL) {
  const from = Number(url.searchParams.get("from") ?? "0");
  const limit = Number(url.searchParams.get("limit") ?? String(LEDGER.pageMax));
  if (!Number.isSafeInteger(from) || from < 0 || !Number.isSafeInteger(limit) || limit < 1 || limit > LEDGER.pageMax) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  await seal(env, LEDGER.sealPerRead);
  const rows = await env.DB.prepare(
    "SELECT e.sequence, e.event_type, e.thread_id, e.post_id, e.volunteer_id, e.actor_subject, e.created_at, "
    + "l.event_hash, l.prev_hash FROM bulletin_ledger l JOIN bulletin_event e ON e.sequence = l.sequence "
    + "WHERE l.sequence > ? ORDER BY l.sequence LIMIT ?",
  ).bind(from, limit + 1).all<EventRow & { event_hash: string; prev_hash: string }>();
  const page = (rows.results ?? []).slice(0, limit);
  const entries = [];
  for (const row of page) {
    entries.push({ sequence: row.sequence, event: await publicEvent(env, row), event_hash: row.event_hash, prev_hash: row.prev_hash });
  }
  return { schema_version: 1, ledger_version: LEDGER.version, genesis: LEDGER.genesis, entries,
           next_from: (rows.results ?? []).length > limit ? page.at(-1)?.sequence ?? null : null,
           head: await head(env) };
}
