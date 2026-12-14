// quantum.provably.fast's held-out seeds (src/quantum-seeds.ts, migration 0068): the current seed's
// SHA-256 is public, and the evaluator host publishes a seed when it retires, checked against it.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import worker from "../src/worker.ts";
import { publicQuantumSeeds, retireQuantumSeed } from "../src/quantum-seeds.ts";

const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const FIRST = "4312d45261bbad4140cb28f26b787da9e4fa228675f0026fa5960c6674a35c3d";
const SECOND = "5b886161f449b5db43c26fa96f533313d8f5bd2fe56706a224554823c1e79111";

async function setup() {
  const db = new LocalD1Database();
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter((name) => name.endsWith(".sql")).sort()) {
    await db.exec(await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"));
  }
  return { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin, FALCON_EVALUATOR_SECRET: secret };
}

test("the first retired seed and the current commitment are public", async () => {
  const env = await setup();
  const seeds = await publicQuantumSeeds(env);
  assert.equal(sha256(FIRST), "1b437dc6c2f7f82a9bafd3a25a0f2baeb1455d44d9e23ac7798f80839912b2d2");
  assert.deepEqual(seeds.current, { number: 2, sha256: SECOND, since: 1_794_869_230_000 });
  assert.deepEqual(seeds.retired, [{ number: 1, seed: FIRST, sha256: sha256(FIRST), from: null, until: 1_794_869_230_000 }]);
  const response = await worker.fetch(new Request(`${origin}/api/participation/quantum/seeds`), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).current.sha256, SECOND);
});

test("the evaluator retires a seed that matches its commitment and commits the next, once", async () => {
  const env = await setup();
  const second = "a".repeat(64), third = sha256("b".repeat(64));
  // The test's own second seed, so it can be retired.
  await env.DB.prepare("UPDATE quantum_seed SET sha256 = ? WHERE number = 2").bind(sha256(second)).run();
  const now = 1_795_000_000_000;
  await assert.rejects(retireQuantumSeed(env, { number: 2, seed: "c".repeat(64), next_sha256: third }, now), { code: "SEED_MISMATCH" });
  await assert.rejects(retireQuantumSeed(env, { number: 9, seed: second, next_sha256: third }, now), { code: "SEED_UNKNOWN" });
  await assert.rejects(retireQuantumSeed(env, { number: 2, seed: second, next_sha256: "not hex" }, now), { code: "REQUEST_INVALID" });
  await assert.rejects(retireQuantumSeed(env, { number: 2, seed: second, next_sha256: third, extra: 1 }, now), { code: "REQUEST_INVALID" });
  const done = await retireQuantumSeed(env, { number: 2, seed: second, next_sha256: third }, now);
  assert.equal(done.replay, false);
  assert.deepEqual(done.current, { number: 3, sha256: third, since: now });
  assert.deepEqual(done.retired.map((row) => [row.number, row.seed]), [[2, second], [1, FIRST]]);
  // The same rotation again answers as it did; another next seed for a retired one is refused.
  assert.equal((await retireQuantumSeed(env, { number: 2, seed: second, next_sha256: third }, now + 1)).replay, true);
  await assert.rejects(retireQuantumSeed(env, { number: 2, seed: second, next_sha256: sha256("d".repeat(64)) }, now + 2), { code: "SEED_ALREADY_RETIRED" });
  // Through the evaluator route, with its credential only.
  const fourth = sha256("e".repeat(64));
  const post = (token) => worker.fetch(new Request(`${origin}/api/evaluator/quantum/seed`, { method: "POST",
    body: JSON.stringify({ number: 3, seed: "b".repeat(64), next_sha256: fourth }),
    headers: { "Content-Type": "application/json", ...(token ? { "X-Evaluator-Token": token } : {}) } }), env);
  assert.equal((await post(null)).status, 401);
  const routed = await post(secret);
  assert.equal(routed.status, 200);
  assert.equal((await routed.json()).current.number, 4);
});
