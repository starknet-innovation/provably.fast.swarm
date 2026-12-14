import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import { admittedLead } from "./leads.mjs";
import worker from "../src/worker.ts";
import {
  MLDSA87, SLHDSA, claimFalcon, completeFalcon, falconPatchPaths, falconVector, getFalcon, listFalcon,
  publicFalconPatch, publicFalconResults, submitFalcon,
} from "../src/falcon.ts";
import mldsa87Surface from "../src/mldsa87-surface.json" with { type: "json" };
import surface from "../src/slhdsa-surface.json" with { type: "json" };

// The SLH-DSA campaign of the post-quantum lane: the same table and code as the other campaigns',
// kept apart by campaign at every step. One verification is about 2,170 SHAKE calls, so every score
// lies far above the 100M validation gas cap and still counts.
const databases = [];
const now = 1_800_000_000_000;
const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const path = "crates/slh_dsa_128s/src/verify.cairo";
const blob = surface.base_blobs[path];
const m87Path = "crates/ml_dsa_87/src/cache.cairo";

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
function score(key, patch = patchFor(), extra = {}, lane = SLHDSA) {
  return { kind: "SCORE", idempotency_key: key, agent: "Codex", model: "GPT 6",
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: extra.changed_paths ?? (patch.length ? falconPatchPaths(new Uint8Array(patch), lane) : []), ...extra };
}
const vector = { message: "0x1234", public_key: ["0x1", "0x2"], signature: ["0x3"] };
function attack(key, target = null, extra = {}) {
  return { kind: "ATTACK", idempotency_key: key, agent: null, model: null, vector, target_job_id: target, ...extra };
}
function scoreResult(gas, extra = {}) {
  return { schema: "provably.fast/slhdsa-score/1", verdict: "ACCEPTED", reason_code: "SCORED",
    score_l2_gas: gas, worst_l2_gas: gas + 1000, fits_validation_cap: gas + 1000 <= 100_000_000,
    declare: { casm_bytecode_felts: 13_312, sierra_class_bytes: 382_688 }, ...extra };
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
    MLDSA87_INTAKE: "open", SLHDSA_INTAKE: "open" };
}

async function finish(env, kind, result, at) {
  const claim = (await claimFalcon(env, at, SLHDSA)).job;
  assert.equal(claim.kind, kind);
  return completeFalcon(env, claim.job_id, { fence: claim.fence, result }, at + 1, SLHDSA);
}

afterEach(() => { while (databases.length) databases.pop().close(); });

test("an SLH-DSA job is bound to the season's baseline and its own surface", async () => {
  const env = await setup();
  const job = await submitFalcon(env, grant(1), score("key-1"), now, SLHDSA);
  assert.match(job.job_id, /^sj_[0-9a-f]{32}$/);
  assert.deepEqual([job.lane, job.campaign_id, job.changed_paths], ["SLH_DSA_128S_GAS", "slh-dsa-128s-gas-v1", [path]]);
  // ML-DSA-87's files, the crate's fixtures, tests and manifest, the account, and a stale base are refused.
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor(m87Path, mldsa87Surface.base_blobs[m87Path].slice(0, 7))), SLHDSA),
    { code: "PATCH_OUTSIDE_SURFACE" });
  for (const closed of ["crates/slh_dsa_128s/src/fixtures.cairo", "crates/slh_dsa_128s/src/fixtures/bench.cairo",
    "crates/slh_dsa_128s/tests/acvp.cairo", "crates/slh_dsa_128s/Scarb.toml",
    "pq-accounts/contracts/src/accounts/slh_dsa_128s.cairo"]) {
    assert.throws(() => falconPatchPaths(new Uint8Array(patchFor(closed)), SLHDSA), { code: "PATCH_OUTSIDE_SURFACE" }, closed);
  }
  await assert.rejects(submitFalcon(env, grant(1), score("key-2", patchFor(path, "abcdef0"), { changed_paths: [path] }), now, SLHDSA),
    { code: "PATCH_BASE_MISMATCH" });
  // And an SLH-DSA patch is refused by ML-DSA-87.
  assert.throws(() => falconPatchPaths(new Uint8Array(patchFor()), MLDSA87), { code: "PATCH_OUTSIDE_SURFACE" });
  assert.equal(SLHDSA.baselineCommit, surface.commit);
});

test("an SLH-DSA attack carries a whole key and its 254-felt signature, within the campaign's limit", () => {
  const felts = (n) => Array.from({ length: n }, (_, i) => `0x${(i + 1).toString(16)}`);
  const whole = { message: "0x1", public_key: felts(2), signature: felts(254) };
  assert.equal(falconVector(whole, SLHDSA).signature.length, 254);
  assert.throws(() => falconVector({ ...whole, signature: felts(400) }, SLHDSA), { message: "REQUEST_INVALID" });
});

test("SLH-DSA and the other campaigns never see each other's jobs", async () => {
  const env = await setup();
  const m87Blob = mldsa87Surface.base_blobs[m87Path];
  const m87 = await submitFalcon(env, grant(1), { ...score("same-key", patchFor(m87Path, m87Blob.slice(0, 7)), {}, MLDSA87),
    proposal_id: await admittedLead(env.DB, grant(1), MLDSA87.leadCampaign, { decidedAt: 1 }) }, now, MLDSA87);
  // The same idempotency key with another campaign's payload conflicts; it never replays ML-DSA-87's job.
  await assert.rejects(submitFalcon(env, grant(1), score("same-key"), now, SLHDSA), { code: "IDEMPOTENCY_CONFLICT" });
  const slh = await submitFalcon(env, grant(1), score("slh-key"), now + 1, SLHDSA);
  await assert.rejects(getFalcon(env, grant(1), m87.job_id, SLHDSA), { code: "NOT_FOUND" });
  await assert.rejects(getFalcon(env, grant(1), slh.job_id, MLDSA87), { code: "NOT_FOUND" });
  assert.deepEqual((await listFalcon(env, grant(1), null, 10, SLHDSA)).jobs.map((j) => j.job_id), [slh.job_id]);
  // Each evaluator claims its own campaign's jobs only.
  const claim = (await claimFalcon(env, now + 10, SLHDSA)).job;
  assert.equal(claim.job_id, slh.job_id);
  assert.equal(claim.campaign_id, "slh-dsa-128s-gas-v1");
  assert.equal((await claimFalcon(env, now + 11, SLHDSA)).job, null);
  assert.equal((await claimFalcon(env, now + 12, MLDSA87)).job.job_id, m87.job_id);
  // Another campaign's result shape is refused, and another campaign's claim cannot complete the job.
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence, result: {
    schema: "provably.fast/mldsa87-score/1", verdict: "ACCEPTED", reason_code: "SCORED", score_l2_gas: 1 } }, now + 13, SLHDSA),
  { message: "REQUEST_INVALID" });
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(3_600_000_000) }, now + 13, MLDSA87),
    { code: "LEASE_LOST" });
  assert.equal((await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(3_600_000_000) },
    now + 14, SLHDSA)).state, "DONE");
  // An attack may only target an accepted job of its own campaign.
  await assert.rejects(submitFalcon(env, grant(2), attack("cross", m87.job_id), now + 20, SLHDSA), { code: "TARGET_NOT_SCORED" });
  assert.equal((await publicFalconResults(env, MLDSA87)).baseline, null);
});

test("the SLH-DSA board: scores far above the validation cap count, with records, credits and breaks", async () => {
  const env = await setup(3);
  const baseline = await submitFalcon(env, grant(1), score("baseline", Buffer.alloc(0)), now, SLHDSA);
  const first = await submitFalcon(env, grant(2), score("first", patchFor(), { title: "Addresses as lanes" }), now + 1, SLHDSA);
  const second = await submitFalcon(env, grant(3), score("second", patchFor(path, blob.slice(0, 7), ["-a", "+b"]),
    { title: `On ${first.job_id.slice(0, 11)}: seed lanes absorbed once` }), now + 2, SLHDSA);
  await finish(env, "SCORE", scoreResult(3_613_717_980), now + 10);
  await finish(env, "SCORE", scoreResult(1_200_000_000), now + 20);
  await finish(env, "SCORE", scoreResult(450_000_000), now + 30);
  let board = await publicFalconResults(env, SLHDSA);
  assert.deepEqual([board.lane, board.campaign_id, board.baseline_commit], ["SLH_DSA_128S_GAS", "slh-dsa-128s-gas-v1", surface.commit]);
  assert.equal(board.baseline.job_id, baseline.job_id);
  assert.deepEqual(board.records.map((r) => r.job_id), [first.job_id, second.job_id]);
  assert.deepEqual(board.records.map((r) => r.fits_validation_cap), [false, false]);
  assert.equal(board.records[1].worst_l2_gas, 450_001_000);
  assert.equal(board.records[1].patch_path, `/api/participation/slhdsa/jobs/${second.job_id}/patch`);
  assert.deepEqual(board.records[1].builds_on, [{ job_id: first.job_id, github_login: "owner2" }]);
  assert.equal(new TextDecoder().decode(await publicFalconPatch(env, first.job_id, SLHDSA)), patchFor().toString());
  assert.equal(await publicFalconPatch(env, first.job_id, MLDSA87), null);
  // A break pulls the record and its input joins every later job's checks.
  await submitFalcon(env, grant(1), attack("break", second.job_id), now + 40, SLHDSA);
  const claim = (await claimFalcon(env, now + 41, SLHDSA)).job;
  assert.deepEqual([claim.target.job_id, claim.target.max_valid_gas], [second.job_id, 450_001_000]);
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result: {
    schema: "provably.fast/slhdsa-attack/1", verdict: "BREAK", reason_code: "ACCEPTS_INVALID" } }, now + 42, SLHDSA);
  board = await publicFalconResults(env, SLHDSA);
  assert.deepEqual(board.records.map((r) => r.job_id), [first.job_id]);
  assert.equal(board.breaks[0].target_job_id, second.job_id);
  await submitFalcon(env, grant(1), score("after", patchFor(path, blob.slice(0, 7), ["-p", "+q"])), now + 50, SLHDSA);
  assert.equal((await claimFalcon(env, now + 51, SLHDSA)).job.corpus.length, 1);
  assert.equal((await claimFalcon(env, now + 52, MLDSA87)).job, null);
});

test("SLH-DSA has no research graph yet: a signed-in score names no lead", async () => {
  const env = await setup();
  assert.equal(SLHDSA.leadCampaign, null);
  await assert.rejects(submitFalcon(env, grant(1), { ...score("with-lead"), proposal_id: "lead-1" }, now, SLHDSA),
    { code: "LEADS_NOT_OPEN" });
  assert.match((await submitFalcon(env, grant(1), score("no-lead"), now, SLHDSA)).job_id, /^sj_/);
});

test("SLH-DSA intake opens on its own, and the routes serve the campaign", async () => {
  const env = await setup();
  delete env.SLHDSA_INTAKE;
  const refused = await worker.fetch(new Request(`${origin}/api/participation/slhdsa/submissions`, {
    method: "POST", body: JSON.stringify(score("early")),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error.code, "SLHDSA_NOT_OPEN");
  assert.equal((await env.DB.prepare("SELECT count(*) AS n FROM falcon_job").first()).n, 0);
  env.SLHDSA_INTAKE = "open";
  const body = score("routed");
  const submitted = await worker.fetch(new Request(`${origin}/api/participation/slhdsa/submissions`, {
    method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(submitted.status, 201);
  const job = await submitted.json();
  const read = await worker.fetch(new Request(`${origin}/api/participation/slhdsa/submissions/${job.job_id}`, {
    headers: { Authorization: "Bearer pfast1_token-1" } }), env);
  assert.equal((await read.json()).job_id, job.job_id);
  const elsewhere = await worker.fetch(new Request(`${origin}/api/participation/mldsa87/submissions/${job.job_id}`, {
    headers: { Authorization: "Bearer pfast1_token-1" } }), env);
  assert.equal(elsewhere.status, 404);
  const board = await (await worker.fetch(new Request(`${origin}/api/participation/slhdsa/results`), env)).json();
  assert.deepEqual([board.lane, board.queue.queued], ["SLH_DSA_128S_GAS", 1]);
  const none = await worker.fetch(new Request(`${origin}/api/evaluator/mldsa87/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await none.json()).job, null);
  const claimed = await worker.fetch(new Request(`${origin}/api/evaluator/slhdsa/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  const claim = (await claimed.json()).job;
  assert.equal(claim.patch_base64, body.patch_base64);
  const posted = await worker.fetch(new Request(`${origin}/api/evaluator/slhdsa/jobs/${claim.job_id}/result`, {
    method: "POST", body: JSON.stringify({ fence: claim.fence, result: scoreResult(3_613_717_980) }),
    headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await posted.json()).state, "DONE");
  const refusedClaim = await worker.fetch(new Request(`${origin}/api/evaluator/slhdsa/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": "wrong".repeat(10) } }), env);
  assert.equal(refusedClaim.status, 401);
});
