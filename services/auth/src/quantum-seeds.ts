import type { Env } from "./auth.ts";
import { ParticipationError } from "./participation.ts";

// quantum.provably.fast's held-out seeds (migration 0068). Each seed's SHA-256 is committed when it
// starts; the evaluator host retires it every Monday (research/quantum/runner/rotate_seed.py) with the
// post-quantum evaluator's credential, publishing the seed, which must hash to its commitment, and
// committing the next one in the same write. Anyone can then run a past check again:
// `python3 -m qkit check UNIT FILE --held-out-seed SEED`.
const HEX64 = /^[0-9a-f]{64}$/;

type SeedRow = { number: number; sha256: string; seed: string | null; committed_at: number | null; retired_at: number | null };

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function publicQuantumSeeds(env: Env) {
  const { results } = await env.DB.prepare(
    "SELECT number, sha256, seed, committed_at, retired_at FROM quantum_seed ORDER BY number DESC",
  ).all<SeedRow>();
  const rows = results ?? [];
  const current = rows.find((row) => row.retired_at === null) ?? null;
  return {
    schema_version: 1,
    hash: "SHA-256 of the seed's 64 hex characters",
    current: current ? { number: current.number, sha256: current.sha256, since: current.committed_at } : null,
    retired: rows.filter((row) => row.retired_at !== null)
      .map((row) => ({ number: row.number, seed: row.seed, sha256: row.sha256, from: row.committed_at, until: row.retired_at })),
  };
}

// Retire seed `number` and commit the next. A retry of the same rotation answers as the first did.
export async function retireQuantumSeed(env: Env, body: Record<string, unknown>, now: number) {
  const { number, seed, next_sha256: next } = body;
  if (Object.keys(body).sort().join(",") !== "next_sha256,number,seed" || typeof number !== "number"
      || !Number.isSafeInteger(number) || number < 1 || typeof seed !== "string" || !HEX64.test(seed)
      || typeof next !== "string" || !HEX64.test(next)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const row = await env.DB.prepare("SELECT number, sha256, seed, committed_at, retired_at FROM quantum_seed WHERE number = ?")
    .bind(number).first<SeedRow>();
  if (!row) throw new ParticipationError("SEED_UNKNOWN", 404);
  if (await sha256Hex(seed) !== row.sha256) throw new ParticipationError("SEED_MISMATCH", 409);
  if (row.retired_at !== null) {
    const following = await env.DB.prepare("SELECT sha256 FROM quantum_seed WHERE number = ?").bind(number + 1).first<{ sha256: string }>();
    if (following?.sha256 === next) return { ...(await publicQuantumSeeds(env)), replay: true };
    throw new ParticipationError("SEED_ALREADY_RETIRED", 409);
  }
  if (next === row.sha256) throw new ParticipationError("REQUEST_INVALID", 400);
  const [retired] = await env.DB.batch([
    env.DB.prepare("UPDATE quantum_seed SET seed = ?, retired_at = ? WHERE number = ? AND retired_at IS NULL").bind(seed, now, number),
    env.DB.prepare("INSERT INTO quantum_seed (number, sha256, seed, committed_at, retired_at) SELECT ?, ?, NULL, ?, NULL WHERE changes() = 1")
      .bind(number + 1, next, now),
  ]);
  if (retired.meta.changes !== 1) throw new ParticipationError("SEED_ALREADY_RETIRED", 409);
  return { ...(await publicQuantumSeeds(env)), replay: false };
}
