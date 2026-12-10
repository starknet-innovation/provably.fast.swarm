import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import worker from "../src/worker.ts";
import {
  MLDSA, RECURSION, claimFalcon, completeFalcon, falconPatchPaths, getFalcon, publicFalconResults, submitFalcon,
} from "../src/falcon.ts";
import surface from "../src/recursion-surface.json" with { type: "json" };

// Step three's second lane (internal issue #826): patches to the proving fork's recursion-size branch, in the
// post-quantum lane's table and code, scored in cells and proof bytes, with SCORE jobs only.
const databases = [];
const now = 1_800_000_000_000;
const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const path = "crates/stark_verifier/src/oods.rs";
const blob = surface.base_blobs[path];

function sha256(value) { return createHash("sha256").update(value).digest("hex"); }
function grant(index) {
  return { userId: `user-${index}`, subject: String(index), grantId: `grant-${index}`,
    clientId: "pvfast-cli", scopes: ["patches:submit", "submissions:read"],
    observationBindingSequence: index };
}
function patchFor(target = path, base = blob.slice(0, 7), body = ["-old", "+new"]) {
  return Buffer.from([`diff --git a/${target} b/${target}`, `index ${base}..1234567 100644`,
    `--- a/${target}`, `+++ b/${target}`, "@@ -1 +1 @@", ...body, ""].join("\n"));
}
function newFile(target) {
  return Buffer.from([`diff --git a/${target} b/${target}`, "new file mode 100644", "index 0000000..1234567",
    "--- /dev/null", `+++ b/${target}`, "@@ -0,0 +1 @@", "+pub fn helper() {}", ""].join("\n"));
}
function score(key, patch = patchFor(), extra = {}) {
  return { kind: "SCORE", idempotency_key: key, agent: "Claude Code", model: "Claude",
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: extra.changed_paths ?? (patch.length ? falconPatchPaths(new Uint8Array(patch), RECURSION) : []),
    ...extra };
}
function sized(real, padded, bytes) {
  return { schema: "provably.fast/recursion-score/1", verdict: "ACCEPTED", reason_code: "SCORED",
    real_cells: real, padded_cells: padded, proof_bytes: bytes, proof_bytes_sent: bytes - 28_000,
    largest_padded_log2: 21, time_ratio: 1.001 };
}

async function setup(owners = 2) {
  const db = new LocalD1Database();
  databases.push(db);
  for (const name of (await readdir(new URL("../migrations/", import.meta.url)))
    .filter((name) => name.endsWith(".sql")).sort()) {
    await db.exec(await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"));
  }
  for (let index = 1; index <= owners; index += 1) {
    const owner = grant(index);
    await db.prepare('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 1, ?, ?)')
      .bind(owner.userId, `Owner ${index}`, `owner${index}@example.test`, now, now).run();
    await db.prepare("INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) VALUES (?, ?, ?, ?, ?)")
      .bind(`observation-${index}`, index, owner.subject, `owner${index}`, now).run();
    await db.prepare(
      "INSERT INTO device_authorization (id, client_id, scopes, device_code_hash, user_code, state, user_id, " +
      "subject, created_at, expires_at, observation_binding_sequence) VALUES (?, 'pvfast-cli', ?, ?, ?, 'REDEEMED', ?, ?, ?, ?, ?)",
    ).bind(`device-${index}`, "patches:submit submissions:read", sha256(`device-${index}`), `CODE-${index}`,
      owner.userId, owner.subject, now, now + 600_000, index).run();
    await db.prepare(
      "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, " +
      "device_authorization_id, issued_at, expires_at, observation_binding_sequence) " +
      "VALUES (?, ?, ?, 'pvfast-cli', ?, ?, 'ACTIVE', ?, ?, ?, ?)",
    ).bind(owner.grantId, owner.userId, owner.subject, "patches:submit submissions:read",
      sha256(`pfast1_token-${index}`), `device-${index}`, now, Date.now() + 600_000, index).run();
    await db.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, 1, 0)")
      .bind(owner.userId).run();
  }
  return { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin, FALCON_EVALUATOR_SECRET: secret,
    RECURSION_INTAKE: "open" };
}

async function finish(env, result, at) {
  const claim = (await claimFalcon(env, at, RECURSION)).job;
  assert.equal(claim.kind, "SCORE");
  return completeFalcon(env, claim.job_id, { fence: claim.fence, result }, at + 1, RECURSION);
}

afterEach(() => { while (databases.length) databases.pop().close(); });

test("a recursion job is a Rust patch on the lane's surface, scored only", async () => {
  const env = await setup();
  const job = await submitFalcon(env, grant(1), score("key-1"), now, RECURSION);
  assert.match(job.job_id, /^rj_[0-9a-f]{32}$/);
  assert.deepEqual([job.lane, job.campaign_id, job.changed_paths], ["STWO_RECURSION_SIZE", "stwo-recursion-size-v1", [path]]);
  assert.equal(RECURSION.baselineCommit, surface.commit);
  // A new Rust file in an open directory is in; the channel, query sampling, a frozen gadget file,
  // a manifest and a new file outside the open directories are out.
  assert.deepEqual(falconPatchPaths(new Uint8Array(newFile("crates/stark_verifier/src/witness.rs")), RECURSION),
    ["crates/stark_verifier/src/witness.rs"]);
  for (const target of ["crates/stark_verifier/src/channel.rs", "crates/stark_verifier/src/select_queries.rs",
    "crates/circuits/src/context.rs", "crates/stark_verifier/Cargo.toml", "crates/circuit_air/src/lib.rs"]) {
    assert.throws(() => falconPatchPaths(new Uint8Array(patchFor(target, "0123abc")), RECURSION),
      { code: "PATCH_OUTSIDE_SURFACE" }, target);
  }
  assert.throws(() => falconPatchPaths(new Uint8Array(newFile("crates/circuits/src/new_gadget.rs")), RECURSION),
    { code: "PATCH_OUTSIDE_SURFACE" });
  await assert.rejects(submitFalcon(env, grant(1), score("key-2", patchFor(path, "abcdef0"), { changed_paths: [path] }),
    now, RECURSION), { code: "PATCH_BASE_MISMATCH" });
  // No attacks: the gates stand in for them.
  await assert.rejects(submitFalcon(env, grant(1), { kind: "ATTACK", idempotency_key: "attack", agent: null, model: null,
    vector: { message: "0x1", public_key: ["0x1"], signature: ["0x1"] }, target_job_id: null }, now, RECURSION),
  { code: "KIND_NOT_OFFERED" });
  await assert.rejects(getFalcon(env, grant(1), job.job_id, MLDSA), { code: "NOT_FOUND" });
});

test("a record cuts real cells, padded cells or proof bytes by 1% and makes none larger", async () => {
  const env = await setup();
  const at = (index) => now + index * 100;
  const jobs = [];
  for (const [index, key] of ["baseline", "two-percent", "half-percent", "trade", "padded-half"].entries()) {
    const patch = index === 0 ? Buffer.alloc(0) : patchFor(path, blob.slice(0, 7), [`-a${index}`, `+b${index}`]);
    jobs.push(await submitFalcon(env, grant(1 + (index % 2)), score(key, patch), at(index), RECURSION));
  }
  await finish(env, sized(133_567_104, 162_004_992, 263_796), at(10));
  await finish(env, sized(130_895_762, 162_004_992, 263_796), at(11));
  await finish(env, sized(130_300_000, 162_004_992, 263_796), at(12));
  await finish(env, sized(120_000_000, 162_004_992, 266_000), at(13));
  await finish(env, sized(130_895_762, 81_002_496, 263_796), at(14));
  const board = await publicFalconResults(env, RECURSION);
  assert.equal(board.record_rule, "SMALLER");
  assert.equal(board.baseline.job_id, jobs[0].job_id);
  // Two percent fewer real cells is a record; half a percent more is not; trading a larger proof
  // for fewer cells is not; halving the padded cells is.
  assert.deepEqual(board.records.map((r) => r.job_id), [jobs[1].job_id, jobs[4].job_id]);
  assert.deepEqual([board.records[1].real_cells, board.records[1].padded_cells, board.records[1].proof_bytes],
    [130_895_762, 81_002_496, 263_796]);
  assert.equal(board.records[0].score_l2_gas, 130_895_762);
  assert.equal(board.records[0].patch_path, `/api/participation/recursion/jobs/${jobs[1].job_id}/patch`);
  assert.equal(board.record.job_id, jobs[4].job_id);
});

test("recursion intake opens on its own, and its routes and evaluator are its own", async () => {
  const env = await setup();
  delete env.RECURSION_INTAKE;
  const refused = await worker.fetch(new Request(`${origin}/api/participation/recursion/submissions`, {
    method: "POST", body: JSON.stringify(score("early")),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error.code, "RECURSION_NOT_OPEN");
  env.RECURSION_INTAKE = "open";
  const body = score("routed");
  const submitted = await worker.fetch(new Request(`${origin}/api/participation/recursion/submissions`, {
    method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(submitted.status, 201);
  const job = await submitted.json();
  const none = await worker.fetch(new Request(`${origin}/api/evaluator/mldsa/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await none.json()).job, null);
  const claimed = await worker.fetch(new Request(`${origin}/api/evaluator/recursion/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  const claim = (await claimed.json()).job;
  assert.deepEqual([claim.job_id, claim.patch_base64, claim.baseline_commit, claim.corpus],
    [job.job_id, body.patch_base64, surface.commit, []]);
  const posted = await worker.fetch(new Request(`${origin}/api/evaluator/recursion/jobs/${claim.job_id}/result`, {
    method: "POST", body: JSON.stringify({ fence: claim.fence, result: sized(133_567_104, 162_004_992, 263_796) }),
    headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.deepEqual(await posted.json(), { schema_version: 1, job_id: job.job_id, state: "DONE", verdict: "ACCEPTED",
    reason_code: "SCORED", score_l2_gas: 133_567_104 });
  const board = await (await worker.fetch(new Request(`${origin}/api/participation/recursion/results`), env)).json();
  assert.deepEqual([board.lane, board.recent[0].real_cells, board.recent[0].time_ratio], ["STWO_RECURSION_SIZE", 133_567_104, 1.001]);
});
