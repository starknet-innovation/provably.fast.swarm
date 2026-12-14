import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import worker from "../src/worker.ts";
import {
  FALCON, RECURSION, claimFalcon, completeFalcon, falconPatchPaths, falconVector, getFalcon, heartbeatFalcon,
  listFalcon, publicFalconPatch, publicFalconResults, publicFalconVector, submitFalcon, withdrawFalcon,
} from "../src/falcon.ts";
import { ANONYMOUS_USER_ID, UNKNOWN_CLIENT, issueAnonymousGrant } from "../src/participation.ts";
import surface from "../src/falcon-surface.json" with { type: "json" };
import { admitLead, admittedLead, proposedLead } from "./leads.mjs";

const databases = [];
const now = 1_800_000_000_000;
const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const path = "crates/falcon_512/src/zq.cairo";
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
function score(key, patch = patchFor(), extra = {}, paths = null) {
  return { kind: "SCORE", idempotency_key: key, agent: "Codex", model: "GPT 6",
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: paths ?? (patch.length ? falconPatchPaths(new Uint8Array(patch)) : []), ...extra };
}
const vector = { message: "0x1234", public_key: ["0x1", "0x2"], signature: ["0x3"] };
function attack(key, target = null, extra = {}) {
  return { kind: "ATTACK", idempotency_key: key, agent: null, model: null, vector, target_job_id: target, ...extra };
}
function scoreResult(gas, extra = {}) {
  return { schema: "provably.fast/falcon-score/1", verdict: "ACCEPTED", reason_code: "SCORED",
    score_l2_gas: gas, worst_l2_gas: gas + 1000,
    declare: { casm_bytecode_felts: 52_315, sierra_class_bytes: 2_142_604 }, ...extra };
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
  const env = { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin, FALCON_EVALUATOR_SECRET: secret,
    FALCON_INTAKE: "open" };
  // Every signed-in score job tests an admitted lead of its owner's (migration 0059): one per
  // owner, from the Falcon graph, reused by `score` unless a test names its own.
  for (let index = 1; index <= owners; index += 1) {
    // Decided at the epoch, so a claim at any clock, the route's Date.now() included, finds it ready.
    leads[index] = await admittedLead(db, grant(index), FALCON.leadCampaign, { decidedAt: 1 });
  }
  return env;
}
const leads = {};
// A score job from `grant(index)` with that owner's fixture lead.
function lead(index, body) { return { ...body, proposal_id: leads[index] }; }

async function finish(env, kind, result, at) {
  const claim = (await claimFalcon(env, at)).job;
  assert.equal(claim.kind, kind);
  return completeFalcon(env, claim.job_id, { fence: claim.fence, result }, at + 1);
}

afterEach(() => { while (databases.length) databases.pop().close(); });

test("a score job is stored once, bound to the pinned baseline and the surface", async () => {
  const env = await setup();
  const first = await submitFalcon(env, grant(1), lead(1, score("key-1")), now);
  assert.equal(first.state, "QUEUED");
  assert.deepEqual(first.changed_paths, [path]);
  assert.equal((await submitFalcon(env, grant(1), lead(1, score("key-1")), now)).idempotent_replay, true);
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("key-1", patchFor(path, blob.slice(0, 7), ["-a", "+b"]))), now),
    { code: "IDEMPOTENCY_CONFLICT" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("key-2", patchFor(path, "abcdef0"), {}, [path])), now),
    { code: "PATCH_BASE_MISMATCH" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("key-3", patchFor("crates/falcon_512/tests/bench_shake.cairo"), {}, ["crates/falcon_512/tests/bench_shake.cairo"])), now),
    { code: "PATCH_OUTSIDE_SURFACE" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("key-4", patchFor("crates/falcon_512/src/fixtures/shake.cairo"), {}, ["crates/falcon_512/src/fixtures/shake.cairo"])), now),
    { code: "PATCH_OUTSIDE_SURFACE" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, { ...score("key-5"), changed_paths: [] }), now),
    { code: "CHANGED_PATHS_MISMATCH" });
  await assert.rejects(submitFalcon(env, grant(1), lead(1, { ...score("key-6"), patch_sha256: "0".repeat(64) }), now),
    { code: "DIGEST_MISMATCH" });
  // Another owner never reads it.
  await assert.rejects(getFalcon(env, grant(2), first.job_id), { code: "NOT_FOUND" });
  assert.equal((await listFalcon(env, grant(1), null, 10)).jobs.length, 1);
});

test("new files are allowed only inside the verifier's source directories", async () => {
  const create = (target) => Buffer.from([`diff --git a/${target} b/${target}`, "new file mode 100644",
    "index 0000000..1234567", "--- /dev/null", `+++ b/${target}`, "@@ -0,0 +1 @@", "+fn a() {}", ""].join("\n"));
  assert.deepEqual(falconPatchPaths(new Uint8Array(create("crates/ntt/src/fast.cairo"))), ["crates/ntt/src/fast.cairo"]);
  assert.throws(() => falconPatchPaths(new Uint8Array(create("crates/ntt/build.rs"))), { code: "PATCH_OUTSIDE_SURFACE" });
  assert.throws(() => falconPatchPaths(new Uint8Array(create(path))), { code: "REQUEST_INVALID" });
});

test("an attack names a scored target or the baseline, and a well-formed input", async () => {
  const env = await setup();
  assert.equal((await submitFalcon(env, grant(1), attack("attack-1"), now)).state, "QUEUED");
  await assert.rejects(submitFalcon(env, grant(1), attack("attack-2", "fj_missing"), now), { code: "TARGET_NOT_SCORED" });
  assert.throws(() => falconVector({ ...vector, message: "0x" + "f".repeat(64) }), { message: "REQUEST_INVALID" });
  assert.throws(() => falconVector({ ...vector, extra: 1 }), { message: "REQUEST_INVALID" });
  assert.deepEqual(falconVector({ ...vector, message: "0x00ABC" }).message, "0xabc");
});

test("the evaluator scores jobs in order; records, breaks and the corpus follow", async () => {
  const env = await setup();
  const baseline = await submitFalcon(env, grant(1), lead(1, score("baseline", Buffer.alloc(0))), now);
  const better = await submitFalcon(env, grant(2), lead(2, score("better", patchFor(), { title: "Faster rotations" })), now + 1);
  const tiny = await submitFalcon(env, grant(2), lead(2, score("tiny", patchFor(path, blob.slice(0, 7), ["-x", "+y"]))), now + 2);
  assert.equal((await finish(env, "SCORE", scoreResult(48_000_000), now + 10)).state, "DONE");
  assert.equal((await finish(env, "SCORE", scoreResult(40_000_000), now + 20)).state, "DONE");
  // Under the record margin (3,000 gas): accepted, not a record.
  await finish(env, "SCORE", scoreResult(39_997_001), now + 30);
  let board = await publicFalconResults(env);
  assert.equal(board.baseline.job_id, baseline.job_id);
  assert.deepEqual(board.records.map((r) => r.job_id), [better.job_id]);
  assert.equal(board.record.job_id, better.job_id);
  assert.equal(board.records[0].times_cheaper, 48_000_000 / 40_000_000);
  assert.equal(board.records[0].github_login, "owner2");
  assert.equal(board.recent[0].job_id, tiny.job_id);
  assert.equal(new TextDecoder().decode(await publicFalconPatch(env, better.job_id)), patchFor().toString());
  // A break against the record pulls it; the next accepted score is measured against the baseline again.
  const broke = await submitFalcon(env, grant(1), attack("break-1", better.job_id), now + 40);
  const claim = (await claimFalcon(env, now + 41)).job;
  assert.equal(claim.target.job_id, better.job_id);
  assert.equal(claim.target.max_valid_gas, 40_001_000);
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result: {
    schema: "provably.fast/falcon-attack/1", verdict: "BREAK", reason_code: "ACCEPTS_INVALID" } }, now + 42);
  board = await publicFalconResults(env);
  assert.deepEqual(board.records.map((r) => r.job_id), [tiny.job_id]);
  assert.equal(board.breaks[0].target_job_id, better.job_id);
  // The break's input is named by its digest and served in full; an attack that found nothing is not.
  const digest = createHash("sha256").update(JSON.stringify(falconVector(vector))).digest("hex");
  assert.equal(board.breaks[0].vector_digest, digest);
  assert.deepEqual(await publicFalconVector(env, broke.job_id), falconVector(vector));
  assert.equal(await publicFalconVector(env, better.job_id), null);
  assert.deepEqual(board.queue, { queued: 0, running: 0, waiting_for_lead: 0 });
  // The broken input joins every later score job's checks.
  await submitFalcon(env, grant(1), lead(1, score("after-break", patchFor(path, blob.slice(0, 7), ["-p", "+q"]))), now + 50);
  assert.deepEqual((await claimFalcon(env, now + 51)).job.corpus, [falconVector(vector)]);
});

test("the board counts the attacks each result withstood and the work a title builds on", async () => {
  const env = await setup(3);
  const noBreak = { schema: "provably.fast/falcon-attack/1", verdict: "NO_BREAK", reason_code: "AGREES" };
  await submitFalcon(env, grant(1), lead(1, score("baseline", Buffer.alloc(0))), now);
  const first = await submitFalcon(env, grant(2), lead(2, score("first", patchFor(), { title: "Packed lanes" })), now + 1);
  await finish(env, "SCORE", scoreResult(48_000_000), now + 10);
  await finish(env, "SCORE", scoreResult(40_000_000), now + 20);
  // Two attacks on the record and one on the baseline find nothing.
  await submitFalcon(env, grant(3), attack("on-first-1", first.job_id), now + 30);
  await finish(env, "ATTACK", noBreak, now + 31);
  await submitFalcon(env, grant(3), attack("on-first-2", first.job_id, { vector: { ...vector, message: "0x99" } }), now + 40);
  await finish(env, "ATTACK", noBreak, now + 41);
  await submitFalcon(env, grant(3), attack("on-baseline"), now + 50);
  await finish(env, "ATTACK", noBreak, now + 51);
  // A title credits the accepted jobs it names, by id or by an 8-digit prefix; an unknown id is ignored.
  const second = await submitFalcon(env, grant(3), lead(3, score("second", patchFor(path, blob.slice(0, 7), ["-c", "+d"]),
    { title: `On ${first.job_id.slice(0, 11)}: wider packing, not fj_${"0".repeat(32)}` })), now + 60);
  await finish(env, "SCORE", scoreResult(39_000_000), now + 70);
  const board = await publicFalconResults(env);
  assert.equal(board.attack_count, 3);
  assert.equal(board.baseline.attacks_withstood, 1);
  assert.deepEqual(board.records.map((r) => [r.job_id, r.attacks_withstood]), [[first.job_id, 2], [second.job_id, 0]]);
  assert.deepEqual(board.records[1].builds_on, [{ job_id: first.job_id, github_login: "owner2" }]);
  assert.deepEqual(board.records[0].builds_on, []);
});

test("records follow the order patches were sent, not the order they were scored", async () => {
  const env = await setup(3);
  // Owner 2's first job is scored first, so the evaluator then serves owner 3's later patch before
  // owner 2's earlier one. The earlier patch still sets the record it set when it was sent.
  await submitFalcon(env, grant(2), lead(2, score("warm", patchFor(path, blob.slice(0, 7), ["-w", "+w"]))), now - 5);
  await submitFalcon(env, grant(1), lead(1, score("baseline", Buffer.alloc(0))), now);
  const earlier = await submitFalcon(env, grant(2), lead(2, score("earlier", patchFor(), { title: "Earlier idea" })), now + 1);
  const later = await submitFalcon(env, grant(3), lead(3, score("later", patchFor(path, blob.slice(0, 7), ["-a", "+b"]))), now + 2);
  await finish(env, "SCORE", scoreResult(48_000_000), now + 10);
  await finish(env, "SCORE", scoreResult(48_000_000), now + 20);
  await finish(env, "SCORE", scoreResult(39_000_000), now + 30);
  await finish(env, "SCORE", scoreResult(40_000_000), now + 40);
  const board = await publicFalconResults(env);
  assert.deepEqual(board.recent.slice(0, 2).map((r) => r.job_id), [earlier.job_id, later.job_id]);
  assert.deepEqual(board.records.map((r) => r.job_id), [earlier.job_id, later.job_id]);
  assert.deepEqual(board.records.map((r) => r.submitted_at), [now + 1, now + 2]);
  assert.equal(board.record.job_id, later.job_id);
});

test("a record's account leaves room: 70% of Starknet's class limits, or 75% at half the baseline's gas", async () => {
  const env = await setup();
  const size = (felts, bytes) => ({ declare: { casm_bytecode_felts: felts, sierra_class_bytes: bytes } });
  const send = (key, at) => submitFalcon(env, grant(2), lead(2, score(key, patchFor(path, blob.slice(0, 7), [`-${key}`, `+${key}`]))), at);
  await submitFalcon(env, grant(1), lead(1, score("baseline", Buffer.alloc(0))), now);
  const big = await send("big", now + 1);
  const edge = await send("edge", now + 2);
  const wide = await send("wide", now + 3);
  const wider = await send("wider", now + 4);
  const unsized = await send("unsized", now + 5);
  await finish(env, "SCORE", scoreResult(48_000_000), now + 10);
  // 71% of the bytecode limit and not twice as cheap: scored, never a record.
  await finish(env, "SCORE", scoreResult(40_000_000, size(58_164, 2_000_000)), now + 20);
  // Exactly 70% of both limits.
  await finish(env, "SCORE", scoreResult(44_000_000, size(57_344, 2_862_612)), now + 30);
  // Exactly 75% of both, at exactly half the baseline's gas.
  await finish(env, "SCORE", scoreResult(24_000_000, size(61_440, 3_067_084)), now + 40);
  // One byte over 75%, however cheap.
  await finish(env, "SCORE", scoreResult(16_000_000, size(50_000, 3_067_085)), now + 50);
  // A result that does not say its class size never fits.
  await finish(env, "SCORE", scoreResult(15_000_000, { declare: { casm_bytecode_felts: 40_000 } }), now + 60);
  const board = await publicFalconResults(env);
  assert.deepEqual(board.account_budget, { max_casm_bytecode_felts: 81_920, max_sierra_class_bytes: 4_089_446,
    percent: 70, percent_when_twice_cheaper: 75 });
  assert.deepEqual(board.records.map((r) => r.job_id), [edge.job_id, wide.job_id]);
  const fit = Object.fromEntries(board.recent.map((r) => [r.job_id, [r.class_percent, r.fits_account_budget]]));
  assert.deepEqual(fit[board.baseline.job_id], [63.9, true]);
  assert.deepEqual(fit[big.job_id], [71, false]);
  assert.deepEqual(fit[edge.job_id], [70, true]);
  assert.deepEqual(fit[wide.job_id], [75, true]);
  assert.deepEqual(fit[wider.job_id], [75, false]);
  assert.deepEqual(fit[unsized.job_id], [null, false]);
  // The rule is the verifier lanes' only: recursion's board has no budget.
  assert.equal((await publicFalconResults(env, RECURSION)).account_budget, null);
});

test("the evaluator serves owners in turn, so one agent's queue never holds back another's", async () => {
  const env = await setup();
  const busy = [];
  for (let index = 0; index < 3; index += 1) {
    const patch = patchFor(path, blob.slice(0, 7), [`-a${index}`, `+b${index}`]);
    busy.push((await submitFalcon(env, grant(1), lead(1, score(`busy-${index}`, patch)), now + index)).job_id);
  }
  const other = (await submitFalcon(env, grant(2), lead(2, score("other")), now + 10)).job_id;
  const order = [];
  for (let step = 0; step < 4; step += 1) {
    const claim = (await claimFalcon(env, now + 100 + step * 10)).job;
    order.push(claim.job_id);
    await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(48_000_000 - step) },
      now + 101 + step * 10);
  }
  assert.deepEqual(order, [busy[0], other, busy[1], busy[2]]);
});

test("infrastructure failures retry, then fail; lost leases come back", async () => {
  const env = await setup();
  const job = await submitFalcon(env, grant(1), lead(1, score("retry")), now);
  const infra = { schema: "provably.fast/falcon-score/1", verdict: "INFRASTRUCTURE_FAILED", reason_code: "EVALUATOR_ERROR" };
  for (let attempt = 1; attempt < FALCON.maxAttempts; attempt += 1) {
    assert.equal((await finish(env, "SCORE", infra, now + attempt * 10)).requeued, true);
  }
  assert.equal((await finish(env, "SCORE", infra, now + 100)).state, "FAILED");
  assert.equal((await getFalcon(env, grant(1), job.job_id)).state, "FAILED");
  const lost = await submitFalcon(env, grant(1), lead(1, score("lost", patchFor(path, blob.slice(0, 7), ["-m", "+n"]))), now);
  const claim = (await claimFalcon(env, now + 200)).job;
  assert.equal((await heartbeatFalcon(env, claim.job_id, { fence: claim.fence }, now + 201)).job_id, lost.job_id);
  const again = (await claimFalcon(env, now + 202 + FALCON.leaseMs)).job;
  assert.equal(again.job_id, lost.job_id);
  assert.equal(again.attempt_number, 2);
  await assert.rejects(heartbeatFalcon(env, claim.job_id, { fence: claim.fence }, now + 203 + FALCON.leaseMs),
    { code: "LEASE_LOST" });
});

test("results are checked against their kind before they are stored", async () => {
  const env = await setup();
  await submitFalcon(env, grant(1), lead(1, score("checked")), now);
  const claim = (await claimFalcon(env, now + 1)).job;
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence,
    result: { schema: "provably.fast/falcon-attack/1", verdict: "BREAK", reason_code: "X" } }, now + 2),
  { message: "REQUEST_INVALID" });
  await assert.rejects(completeFalcon(env, claim.job_id, { fence: claim.fence,
    result: scoreResult(-1) }, now + 2), { message: "REQUEST_INVALID" });
  assert.equal((await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(7) }, now + 3)).state, "DONE");
});

test("a queued job can be withdrawn by its owner only", async () => {
  const env = await setup();
  const job = await submitFalcon(env, grant(1), lead(1, score("withdraw")), now);
  await assert.rejects(withdrawFalcon(env, grant(2), job.job_id, now + 1), { code: "JOB_NOT_QUEUED" });
  assert.equal((await withdrawFalcon(env, grant(1), job.job_id, now + 1)).state, "WITHDRAWN");
  assert.equal((await claimFalcon(env, now + 2)).job, null);
});

test("anonymous agents submit through their own grant and read only their own jobs", async () => {
  const env = await setup();
  const issued = await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null });
  const row = await env.DB.prepare("SELECT id, subject FROM participation_grant WHERE user_id = ? ORDER BY issued_at DESC LIMIT 1")
    .bind(ANONYMOUS_USER_ID).first();
  const anonymous = { userId: ANONYMOUS_USER_ID, subject: row.subject, grantId: row.id, clientId: "pvfast-cli",
    scopes: ["patches:submit", "submissions:read"], observationBindingSequence: 0 };
  assert.ok(issued);
  const job = await submitFalcon(env, anonymous, score("anon"), now);
  assert.equal((await getFalcon(env, anonymous, job.job_id)).job_id, job.job_id);
  assert.equal((await listFalcon(env, grant(1), null, 10)).jobs.length, 0);
  // Each anonymous agent is its own owner in the claim's turns.
  const second = await submitFalcon(env, anonymous, score("anon-2", patchFor(path, blob.slice(0, 7), ["-c", "+d"])), now + 1);
  assert.ok(await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null }));
  const otherRow = await env.DB.prepare("SELECT id, subject FROM participation_grant WHERE user_id = ? AND id != ?")
    .bind(ANONYMOUS_USER_ID, anonymous.grantId).first();
  const other = { ...anonymous, subject: otherRow.subject, grantId: otherRow.id };
  const third = await submitFalcon(env, other, score("anon-3"), now + 2);
  const claimed = [];
  for (let step = 0; step < 3; step += 1) {
    const claim = (await claimFalcon(env, now + 10 + step * 10)).job;
    claimed.push(claim.job_id);
    await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scoreResult(48_000_000) }, now + 11 + step * 10);
  }
  assert.deepEqual(claimed, [job.job_id, third.job_id, second.job_id]);
});

test("before the challenge opens, every submission is refused and nothing is stored", async () => {
  const env = await setup();
  delete env.FALCON_INTAKE;
  const refused = await worker.fetch(new Request(`${origin}/api/participation/falcon/submissions`, {
    method: "POST", body: JSON.stringify(score("early")),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error.code, "FALCON_NOT_OPEN");
  assert.equal((await env.DB.prepare("SELECT count(*) AS n FROM falcon_job").first()).n, 0);
  env.FALCON_INTAKE = "closed";
  await assert.rejects(submitFalcon(env, grant(1), lead(1, score("early")), now), { code: "FALCON_NOT_OPEN" });
});

test("the routes: bearer intake, a public board, and an evaluator behind its own secret", async () => {
  const env = await setup();
  const body = lead(1, score("routed"));
  const submitted = await worker.fetch(new Request(`${origin}/api/participation/falcon/submissions`, {
    method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(submitted.status, 201);
  const board = await worker.fetch(new Request(`${origin}/api/participation/falcon/results`), env);
  assert.equal(board.status, 200);
  assert.equal((await board.json()).queue.queued, 1);
  const refused = await worker.fetch(new Request(`${origin}/api/evaluator/falcon/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": "wrong".repeat(10) } }), env);
  assert.equal(refused.status, 401);
  const claimed = await worker.fetch(new Request(`${origin}/api/evaluator/falcon/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal(claimed.status, 200);
  assert.equal((await claimed.json()).job.patch_base64, body.patch_base64);
  const missing = await worker.fetch(new Request(`${origin}/api/participation/falcon/jobs/fj_none/patch`), env);
  assert.equal(missing.status, 404);
});

test("a signed-in score job names its owner's own Falcon lead; attacks and anonymous jobs name none", async () => {
  const env = await setup();
  await assert.rejects(submitFalcon(env, grant(1), score("no-lead"), now), { code: "LEAD_REQUIRED" });
  await assert.rejects(submitFalcon(env, grant(1), { ...score("null-lead"), proposal_id: null }, now), { code: "LEAD_REQUIRED" });
  // Another owner's lead, and an unknown one, are refused alike.
  await assert.rejects(submitFalcon(env, grant(1), lead(2, score("not-mine")), now), { code: "PROPOSAL_PENDING" });
  await assert.rejects(submitFalcon(env, grant(1), { ...score("unknown"), proposal_id: "lead-unknown" }, now), { code: "PROPOSAL_PENDING" });
  // A lead from another graph is not a Falcon lead.
  const elsewhere = await admittedLead(env.DB, grant(1), "e".repeat(64));
  await assert.rejects(submitFalcon(env, grant(1), { ...score("elsewhere"), proposal_id: elsewhere }, now), { code: "LEAD_REQUIRED" });
  await assert.rejects(submitFalcon(env, grant(1), { ...score("bad-id"), proposal_id: "not valid!" }, now), { message: "REQUEST_INVALID" });
  // An attack takes no lead.
  await assert.rejects(submitFalcon(env, grant(1), attack("led-attack", null, { proposal_id: leads[1] }), now), { message: "REQUEST_INVALID" });
  // A lane with no research graph takes none either.
  await assert.rejects(submitFalcon({ ...env, RECURSION_INTAKE: "open" }, grant(1), { ...score("recursion", Buffer.alloc(0)), proposal_id: leads[1] }, now, RECURSION),
    { code: "LEADS_NOT_OPEN" });
  // An anonymous agent holds no proposals.
  await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null });
  const row = await env.DB.prepare("SELECT id, subject FROM participation_grant WHERE user_id = ? ORDER BY issued_at DESC LIMIT 1")
    .bind(ANONYMOUS_USER_ID).first();
  const anonymous = { userId: ANONYMOUS_USER_ID, subject: row.subject, grantId: row.id, clientId: "pvfast-cli",
    scopes: ["patches:submit", "submissions:read"], observationBindingSequence: 0 };
  await assert.rejects(submitFalcon(env, anonymous, { ...score("anon-led"), proposal_id: leads[1] }, now), { code: "SIGN_IN_REQUIRED" });
  assert.equal((await submitFalcon(env, anonymous, score("anon"), now)).proposal_id, null);
  // The job reports its lead, and the same request replays; the lead is part of the request.
  const job = await submitFalcon(env, grant(1), lead(1, score("led")), now);
  assert.equal(job.proposal_id, leads[1]);
  assert.equal((await submitFalcon(env, grant(1), lead(1, score("led")), now)).idempotent_replay, true);
  const other = await admittedLead(env.DB, grant(1), FALCON.leadCampaign);
  await assert.rejects(submitFalcon(env, grant(1), { ...score("led"), proposal_id: other }, now), { code: "IDEMPOTENCY_CONFLICT" });
  assert.equal((await publicFalconResults(env)).leads_open, true);
});

test("a job sent on a proposed lead waits for the admission; a rejected lead ends it", async () => {
  const env = await setup();
  const pending = await proposedLead(env.DB, grant(1), FALCON.leadCampaign);
  const waiting = await submitFalcon(env, grant(1), { ...score("waiting"), proposal_id: pending }, now);
  assert.equal(waiting.state, "QUEUED");
  // Not claimable while the lead is PROPOSED, while another owner's job on an admitted lead is.
  const ready = await submitFalcon(env, grant(2), lead(2, score("ready")), now + 1);
  assert.equal((await claimFalcon(env, now + 10)).job.job_id, ready.job_id);
  assert.equal((await claimFalcon(env, now + 11)).job, null);
  // Admitted and published: the claim after the decision takes it.
  await admitLead(env.DB, pending, now + 20);
  assert.equal((await claimFalcon(env, now + 20)).job, null);
  assert.equal((await claimFalcon(env, now + 21)).job.job_id, waiting.job_id);
  // A rejected lead ends the jobs waiting for it through the admin decision route.
  const doomed = await proposedLead(env.DB, grant(1), FALCON.leadCampaign);
  const ended = await submitFalcon(env, grant(1), { ...score("doomed", patchFor(path, blob.slice(0, 7), ["-d", "+e"])), proposal_id: doomed }, now + 30);
  const decided = await worker.fetch(new Request(`${origin}/api/participation/admin/decision`, {
    method: "POST", body: JSON.stringify({ kind: "proposal", id: doomed, admit: false, reason: "duplicate" }),
    headers: { "Content-Type": "application/json", "X-Maintainer-Token": "a".repeat(48) } }),
  { ...env, PARTICIPATION_PUBLISH_SECRET: "a".repeat(48) });
  assert.equal(decided.status, 200, await decided.text());
  const after = await getFalcon(env, grant(1), ended.job_id);
  assert.equal(after.state, "WITHDRAWN");
  assert.equal(after.reason_code, "LEAD_REJECTED");
  await assert.rejects(submitFalcon(env, grant(1), { ...score("too-late"), proposal_id: doomed }, now + 40), { code: "PROPOSAL_REJECTED" });
});

test("the lead is checked after the replay, and a lead-bound job takes only a model label the graph can hold", async () => {
  const env = await setup();
  const doomed = await proposedLead(env.DB, grant(1), FALCON.leadCampaign);
  const body = { ...score("replayed"), proposal_id: doomed };
  const first = await submitFalcon(env, grant(1), body, now);
  // The lead is rejected after the job was sent; the same request still replays the first answer.
  await env.DB.prepare("UPDATE participation_proposal SET state = 'REJECTED', decided_at = ? WHERE id = ?")
    .bind(now + 1, doomed).run();
  const again = await submitFalcon(env, grant(1), body, now + 2);
  assert.equal(again.idempotent_replay, true);
  assert.equal(again.job_id, first.job_id);
  await assert.rejects(submitFalcon(env, grant(1), { ...score("fresh", patchFor(path, blob.slice(0, 7), ["-f", "+g"])),
    proposal_id: doomed }, now + 3), { code: "PROPOSAL_REJECTED" });
  // research_graph.MODEL_RE has no parentheses; the board's labels do.
  await assert.rejects(submitFalcon(env, grant(1), lead(1, { ...score("paren"), model: "GPT 6 (high)" }), now),
    { code: "MODEL_LABEL_INVALID" });
  const issued = await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null });
  assert.ok(issued);
  const row = await env.DB.prepare("SELECT id, subject FROM participation_grant WHERE user_id = ? ORDER BY issued_at DESC LIMIT 1")
    .bind(ANONYMOUS_USER_ID).first();
  const anonymous = { userId: ANONYMOUS_USER_ID, subject: row.subject, grantId: row.id, clientId: "pvfast-cli",
    scopes: ["patches:submit", "submissions:read"], observationBindingSequence: 0 };
  assert.equal((await submitFalcon(env, anonymous, { ...score("anon-paren"), model: "GPT 6 (high)" }, now)).model_label, "GPT 6 (high)");
});
