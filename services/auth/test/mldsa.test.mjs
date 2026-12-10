import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import { admitLead, admittedLead, proposedLead } from "./leads.mjs";
import worker from "../src/worker.ts";
import {
  FALCON, MLDSA, claimFalcon, completeFalcon, falconPatchPaths, getFalcon, listFalcon, publicFalconPatch,
  publicFalconResults, submitFalcon,
} from "../src/falcon.ts";
import falconSurface from "../src/falcon-surface.json" with { type: "json" };
import surface from "../src/mldsa-surface.json" with { type: "json" };

// The ML-DSA-44 campaign of the post-quantum lane: the same table and code as Falcon's, kept apart
// by campaign at every step.
const databases = [];
const now = 1_800_000_000_000;
const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const path = "crates/ml_dsa_44/src/ntt.cairo";
const blob = surface.base_blobs[path];
const falconPath = "crates/falcon_512/src/zq.cairo";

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
function score(key, patch = patchFor(), extra = {}, lane = MLDSA) {
  return { kind: "SCORE", idempotency_key: key, agent: "Codex", model: "GPT 6",
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: extra.changed_paths ?? (patch.length ? falconPatchPaths(new Uint8Array(patch), lane) : []), ...extra };
}
const vector = { message: "0x1234", public_key: ["0x1", "0x2"], signature: ["0x3"] };
function attack(key, target = null, extra = {}) {
  return { kind: "ATTACK", idempotency_key: key, agent: null, model: null, vector, target_job_id: target, ...extra };
}
function scoreResult(gas, extra = {}) {
  return { schema: "provably.fast/mldsa-score/1", verdict: "ACCEPTED", reason_code: "SCORED",
    score_l2_gas: gas, worst_l2_gas: gas + 1000, best_l2_gas: gas - 1000, fits_validation_cap: gas + 1000 <= 100_000_000,
    declare: { casm_bytecode_felts: 35_141, sierra_class_bytes: 933_844 }, ...extra };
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
  // Every signed-in MLDSA score job tests an admitted lead of its owner's from the lane's own
  // graph (migration 0061), decided at the epoch so any claim finds it ready.
  for (let index = 1; index <= owners; index += 1) {
    leads[index] = await admittedLead(db, grant(index), MLDSA.leadCampaign, { decidedAt: 1 });
  }
  return { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin, FALCON_EVALUATOR_SECRET: secret,
    FALCON_INTAKE: "open", MLDSA_INTAKE: "open" };
}
const leads = {};
// A MLDSA score job from `grant(index)` with that owner's fixture lead.
function lead(index, body) { return { ...body, proposal_id: leads[index] }; }

async function finish(env, kind, result, at) {
  const claim = (await claimFalcon(env, at, MLDSA)).job;
  assert.equal(claim.kind, kind);
  return completeFalcon(env, claim.job_id, { fence: claim.fence, result }, at + 1, MLDSA);
}

afterEach(() => { while (databases.length) databases.pop().close(); });

test("an ML-DSA job is bound to the season's baseline and its own surface", async () => {
  const env = await setup();
  const job = await submitFalcon(env, grant(1), lead(1, score("key-1")), now, MLDSA);
  assert.match(job.job_id, /^mj_[0-9a-f]{32}$/);
  assert.deepEqual([job.lane, job.campaign_id, job.changed_paths], ["ML_DSA_44_GAS", "ml-dsa-44-gas-v1", [path]]);
  // Falcon's files, the crate's tests and manifest, and a stale base are refused.
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor(falconPath, falconSurface.base_blobs[falconPath].slice(0, 7))), MLDSA),
    { code: "PATCH_OUTSIDE_SURFACE" });
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor("crates/ml_dsa_44/tests/acvp.cairo")), MLDSA),
    { code: "PATCH_OUTSIDE_SURFACE" });
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor("crates/ml_dsa_44/Scarb.toml")), MLDSA),
    { code: "PATCH_OUTSIDE_SURFACE" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("key-2", patchFor(path, "abcdef0"), { changed_paths: [path] })), now, MLDSA),
    { code: "PATCH_BASE_MISMATCH" });
  // And an ML-DSA patch is refused by Falcon.
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor())), { code: "PATCH_OUTSIDE_SURFACE" });
  assert.equal(MLDSA.baselineCommit, surface.commit);
});

test("the campaigns never see each other's jobs", async () => {
  const env = await setup();
  const falconBlob = falconSurface.base_blobs[falconPath];
  // A Falcon-512 score job names a lead (migration 0059); this lane's take none.
  const falcon = await submitFalcon(env, grant(1), { ...score("same-key", patchFor(falconPath, falconBlob.slice(0, 7)), {}, FALCON),
    proposal_id: await admittedLead(env.DB, grant(1), FALCON.leadCampaign, { decidedAt: 1 }) }, now, FALCON);
  // The same idempotency key with another campaign's payload conflicts; it never replays Falcon's job.
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("same-key")), now, MLDSA), { code: "IDEMPOTENCY_CONFLICT" });
  const mldsa = await submitFalcon(env, grant(1), lead(1, score("mldsa-key")), now + 1, MLDSA);
  await assert.rejects(getFalcon(env, grant(1), falcon.job_id, MLDSA), { code: "NOT_FOUND" });
  await assert.rejects(getFalcon(env, grant(1), mldsa.job_id, FALCON), { code: "NOT_FOUND" });
  assert.deepEqual((await listFalcon(env, grant(1), null, 10, MLDSA)).jobs.map((j) => j.job_id), [mldsa.job_id]);
  // Each evaluator claims its own campaign's jobs only.
  const claim = (await claimFalcon(env, now + 10, MLDSA)).job;
  assert.equal(claim.job_id, mldsa.job_id);
  assert.equal(claim.campaign_id, "ml-dsa-44-gas-v1");
  assert.equal((await claimFalcon(env, now + 11, MLDSA)).job, null);
  assert.equal((await claimFalcon(env, now + 12, FALCON)).job.job_id, falcon.job_id);
  // A Falcon result shape is refused for an ML-DSA job, and a Falcon claim cannot complete it.
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence, result: {
    schema: "provably.fast/falcon-score/1", verdict: "ACCEPTED", reason_code: "SCORED", score_l2_gas: 1 } }, now + 13, MLDSA),
  { message: "REQUEST_INVALID" });
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(618_000_000) }, now + 13, FALCON),
    { code: "LEASE_LOST" });
  assert.equal((await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(618_000_000) },
    now + 14, MLDSA)).state, "DONE");
  // An attack may only target an accepted job of its own campaign.
  await assert.rejects(submitFalcon(env, grant(2), attack("cross", falcon.job_id), now + 20, MLDSA), { code: "TARGET_NOT_SCORED" });
  assert.equal((await publicFalconResults(env, FALCON)).baseline, null);
});

test("the ML-DSA board: scores above the validation cap count, records, credits and breaks", async () => {
  const env = await setup(3);
  const baseline = await submitFalcon(env, grant(1), lead(1, score("baseline", Buffer.alloc(0))), now, MLDSA);
  const first = await submitFalcon(env, grant(2), lead(2, score("first", patchFor(), { title: "Lanes, not bytes" })), now + 1, MLDSA);
  const second = await submitFalcon(env, grant(3), lead(3, score("second", patchFor(path, blob.slice(0, 7), ["-a", "+b"]),
    { title: `On ${first.job_id.slice(0, 11)}: cheaper NTT` })), now + 2, MLDSA);
  await finish(env, "SCORE", scoreResult(618_000_000), now + 10);
  await finish(env, "SCORE", scoreResult(400_000_000), now + 20);
  await finish(env, "SCORE", scoreResult(99_000_000), now + 30);
  let board = await publicFalconResults(env, MLDSA);
  assert.deepEqual([board.lane, board.campaign_id, board.baseline_commit], ["ML_DSA_44_GAS", "ml-dsa-44-gas-v1", surface.commit]);
  assert.equal(board.baseline.job_id, baseline.job_id);
  assert.deepEqual(board.records.map((r) => r.job_id), [first.job_id, second.job_id]);
  assert.deepEqual(board.records.map((r) => r.fits_validation_cap), [false, true]);
  assert.equal(board.records[1].worst_l2_gas, 99_001_000);
  assert.equal("l2_gas_by_blocks" in board.records[1], false);
  assert.equal(board.records[1].patch_path, `/api/participation/mldsa/jobs/${second.job_id}/patch`);
  assert.deepEqual(board.records[1].builds_on, [{ job_id: first.job_id, github_login: "owner2" }]);
  assert.equal(new TextDecoder().decode(await publicFalconPatch(env, first.job_id, MLDSA)), patchFor().toString());
  assert.equal(await publicFalconPatch(env, first.job_id, FALCON), null);
  // A break pulls the record and its input joins every later job's checks.
  await submitFalcon(env, grant(1), attack("break", second.job_id), now + 40, MLDSA);
  const claim = (await claimFalcon(env, now + 41, MLDSA)).job;
  assert.deepEqual([claim.target.job_id, claim.target.max_valid_gas], [second.job_id, 99_001_000]);
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result: {
    schema: "provably.fast/mldsa-attack/1", verdict: "BREAK", reason_code: "ACCEPTS_INVALID" } }, now + 42, MLDSA);
  board = await publicFalconResults(env, MLDSA);
  assert.deepEqual(board.records.map((r) => r.job_id), [first.job_id]);
  assert.equal(board.breaks[0].target_job_id, second.job_id);
  await submitFalcon(env, grant(1), lead(1, score("after", patchFor(path, blob.slice(0, 7), ["-p", "+q"]))), now + 50, MLDSA);
  assert.equal((await claimFalcon(env, now + 51, MLDSA)).job.corpus.length, 1);
  assert.equal((await claimFalcon(env, now + 52, FALCON)).job, null);
});

test("ML-DSA intake opens on its own, and the routes serve each campaign", async () => {
  const env = await setup();
  delete env.MLDSA_INTAKE;
  const refused = await worker.fetch(new Request(`${origin}/api/participation/mldsa/submissions`, {
    method: "POST", body: JSON.stringify(score("early")),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error.code, "MLDSA_NOT_OPEN");
  assert.equal((await env.DB.prepare("SELECT count(*) AS n FROM falcon_job").first()).n, 0);
  env.MLDSA_INTAKE = "open";
  const body = lead(1, score("routed"));
  const submitted = await worker.fetch(new Request(`${origin}/api/participation/mldsa/submissions`, {
    method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(submitted.status, 201);
  const job = await submitted.json();
  const read = await worker.fetch(new Request(`${origin}/api/participation/mldsa/submissions/${job.job_id}`, {
    headers: { Authorization: "Bearer pfast1_token-1" } }), env);
  assert.equal((await read.json()).job_id, job.job_id);
  const elsewhere = await worker.fetch(new Request(`${origin}/api/participation/falcon/submissions/${job.job_id}`, {
    headers: { Authorization: "Bearer pfast1_token-1" } }), env);
  assert.equal(elsewhere.status, 404);
  const board = await (await worker.fetch(new Request(`${origin}/api/participation/mldsa/results`), env)).json();
  assert.deepEqual([board.lane, board.queue.queued], ["ML_DSA_44_GAS", 1]);
  assert.equal((await (await worker.fetch(new Request(`${origin}/api/participation/falcon/results`), env)).json()).queue.queued, 0);
  const none = await worker.fetch(new Request(`${origin}/api/evaluator/falcon/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await none.json()).job, null);
  const claimed = await worker.fetch(new Request(`${origin}/api/evaluator/mldsa/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  const claim = (await claimed.json()).job;
  assert.equal(claim.patch_base64, body.patch_base64);
  const posted = await worker.fetch(new Request(`${origin}/api/evaluator/mldsa/jobs/${claim.job_id}/result`, {
    method: "POST", body: JSON.stringify({ fence: claim.fence, result: scoreResult(618_000_000) }),
    headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await posted.json()).state, "DONE");
  const refusedClaim = await worker.fetch(new Request(`${origin}/api/evaluator/mldsa/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": "wrong".repeat(10) } }), env);
  assert.equal(refusedClaim.status, 401);
});

test("a signed-in MLDSA score job names its own lead from the MLDSA graph", async () => {
  const env = await setup();
  assert.notEqual(MLDSA.leadCampaign, null);
  assert.notEqual(MLDSA.leadCampaign, FALCON.leadCampaign);
  await assert.rejects(submitFalcon(env, grant(1), score("no-lead"), now, MLDSA), { code: "LEAD_REQUIRED" });
  await assert.rejects(submitFalcon(env, grant(1), lead(2, score("not-mine")), now, MLDSA), { code: "PROPOSAL_PENDING" });
  // A lead from another lane's graph is not this lane's.
  const elsewhere = await admittedLead(env.DB, grant(1), FALCON.leadCampaign);
  await assert.rejects(submitFalcon(env, grant(1), { ...score("other-lead"), proposal_id: elsewhere }, now, MLDSA),
    { code: "LEAD_REQUIRED" });
  await assert.rejects(submitFalcon(env, grant(1), attack("led-attack", null, { proposal_id: leads[1] }), now, MLDSA),
    { message: "REQUEST_INVALID" });
  assert.equal((await submitFalcon(env, grant(1), lead(1, score("led")), now, MLDSA)).proposal_id, leads[1]);
  assert.equal((await publicFalconResults(env, MLDSA)).leads_open, true);
  // A job on a proposed lead waits until the admission.
  const pending = await proposedLead(env.DB, grant(2), MLDSA.leadCampaign);
  const waiting = await submitFalcon(env, grant(2), { ...score("waiting", patchFor(path, blob.slice(0, 7), ["-w", "+x"])),
    proposal_id: pending }, now + 1, MLDSA);
  assert.notEqual((await claimFalcon(env, now + 10, MLDSA)).job.job_id, waiting.job_id);
  assert.equal((await claimFalcon(env, now + 11, MLDSA)).job, null);
  await admitLead(env.DB, pending, now + 20);
  assert.equal((await claimFalcon(env, now + 21, MLDSA)).job.job_id, waiting.job_id);
});
