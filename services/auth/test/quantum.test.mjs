import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { LocalD1Database } from "./local-d1.mjs";
import worker from "../src/worker.ts";
import {
  CIRCUIT_LEADS_FROM, FALCON, QUANTUM, QUANTUM_GRAPH, claimFalcon, completeFalcon, getFalcon, publicQuantumResults, reviewQuantum, quantumVector, submitFalcon,
} from "../src/falcon.ts";
import { admitLead, admittedLead, proposedLead } from "./leads.mjs";
import units from "../src/quantum-units.json" with { type: "json" };

// quantum.provably.fast's lane: circuit files for one of eight units, in the post-quantum lane's table,
// scored in Toffolis, qubits and depth; attacks are input vectors.
const databases = [];
const now = 1_800_000_000_000;
const origin = "http://127.0.0.1:8996";
const secret = "f".repeat(48);
const circuit = (text) => Buffer.from(text);

function sha256(value) { return createHash("sha256").update(value).digest("hex"); }
function grant(index) {
  return { userId: `user-${index}`, subject: String(index), grantId: `grant-${index}`,
    clientId: "pvfast-cli", scopes: ["patches:submit", "submissions:read"],
    observationBindingSequence: index };
}
function score(key, unit = "modmul-bn254", text = `# ${key}\nX q0\nX q0\n`, extra = {}) {
  const bytes = circuit(text);
  return { kind: "SCORE", idempotency_key: key, agent: "Claude Code", model: "Claude", unit,
    patch_sha256: sha256(bytes), patch_base64: bytes.toString("base64"), ...extra };
}
function attack(key, unit, inputs, target = null) {
  return { kind: "ATTACK", idempotency_key: key, agent: null, model: null, vector: { unit, inputs }, target_job_id: target };
}
function scored(toffoli, qubits = 1265, depth = 891_570) {
  return { schema: "provably.fast/quantum-score/1", verdict: "ACCEPTED", reason_code: "SCORED", unit: "modmul-bn254",
    column: "shor", toffoli_count: toffoli, qubits, toffoli_depth: depth, clifford_count: 1_336_599, gates: 2_864_727,
    qubit_cap: 2048 };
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
  const leads = {};
  for (let index = 1; index <= owners; index += 1) leads[grant(index).userId] = await admittedLead(db, grant(index), QUANTUM_GRAPH);
  return { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin, FALCON_EVALUATOR_SECRET: secret, QUANTUM_INTAKE: "open", leads };
}

// Every circuit names the lead it tests (since 18 November 2026): a score job here names its
// owner's own admitted lead unless the test names another.
function submitQ(env, owner, body, at, lane = QUANTUM) {
  const named = body.kind === "SCORE" && body.proposal_id === undefined && env.leads ? { ...body, proposal_id: env.leads[owner.userId] } : body;
  return submitFalcon(env, owner, named, at, lane);
}

async function finish(env, result, at) {
  const claim = (await claimFalcon(env, at, QUANTUM)).job;
  assert.ok(claim, "a job to claim");
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result }, at + 1, QUANTUM);
  return claim;
}

afterEach(() => { while (databases.length) databases.pop().close(); });

// The evaluator's copy lives in research/quantum, which the public repository does not include yet.
const evaluatorUnits = new URL("../../../research/quantum/evaluator/units.json", import.meta.url);
const noEvaluator = !existsSync(evaluatorUnits)
  && "research/quantum/evaluator/units.json is not in this checkout (the public repository holds research/quantum back)";

test("the unit definitions are the evaluator's", { skip: noEvaluator }, async () => {
  const theirs = JSON.parse(await readFile(evaluatorUnits, "utf8"));
  assert.deepEqual(units, theirs);
  assert.equal(Object.keys(units.units).length, 7);
});

test("a quantum job is a circuit for one unit; an attack is an input for that unit", async () => {
  const env = await setup();
  const job = await submitQ(env, grant(1), score("key-1"), now, QUANTUM);
  assert.match(job.job_id, /^qj_[0-9a-f]{32}$/);
  assert.deepEqual([job.lane, job.campaign_id, job.unit, job.changed_paths], ["QUANTUM_ARENA", "quantum-arena-v1", "modmul-bn254", ["modmul-bn254"]]);
  await assert.rejects(submitQ(env, grant(1), score("key-2", "modmul-secp256k1"), now, QUANTUM), { code: "UNIT_UNKNOWN" });
  await assert.rejects(submitQ(env, grant(1), score("key-3", "modmul-bn254", ""), now, QUANTUM), { code: "REQUEST_INVALID" });
  await assert.rejects(submitQ(env, grant(1), { ...score("key-4"), changed_paths: ["x"] }, now, QUANTUM), { code: "REQUEST_INVALID" });
  assert.deepEqual(quantumVector({ unit: "modmul-bn254", inputs: { x: "0x0A", y: "0x1" } }, QUANTUM),
    { unit: "modmul-bn254", inputs: { x: "0xa", y: "0x1" } });
  assert.throws(() => quantumVector({ unit: "modmul-bn254", inputs: { x: "0x1" } }, QUANTUM), { code: "REQUEST_INVALID" });
  assert.throws(() => quantumVector({ unit: "modinv-bn254", inputs: { x: `0x${"f".repeat(64)}` } }, QUANTUM), { code: "VECTOR_TOO_WIDE" });
  assert.throws(() => quantumVector({ unit: "nope", inputs: {} }, QUANTUM), { code: "UNIT_UNKNOWN" });
  // A unit that names its registers' roles: every register a shot writes, the classical bits too.
  assert.deepEqual(quantumVector({ unit: "ecadd-bn254", inputs: { x: "0x1", y: "0x2", ax: "0x3", ay: "0x4" } }, QUANTUM),
    { unit: "ecadd-bn254", inputs: { x: "0x1", y: "0x2", ax: "0x3", ay: "0x4" } });
  assert.throws(() => quantumVector({ unit: "ecadd-bn254", inputs: { x: "0x1", y: "0x2", ax: "0x3" } }, QUANTUM), { code: "REQUEST_INVALID" });
  await assert.rejects(submitQ(env, grant(2), attack("a-1", "modmul-bn254", { x: "0x2", y: "0x3" }), now, QUANTUM),
    { code: "TARGET_NOT_SCORED" });
  await assert.rejects(getFalcon(env, grant(1), job.job_id, FALCON), { code: "NOT_FOUND" });
});

test("each unit has its board: the first accepted circuit is the baseline, 1% fewer Toffolis is a record", async () => {
  const env = await setup();
  const at = (index) => now + index * 100;
  const jobs = [];
  for (const [index, key] of ["baseline", "two-percent", "half-percent", "more-qubits", "depth"].entries()) {
    jobs.push(await submitQ(env, grant(1 + (index % 2)), score(key, "modmul-bn254", `# ${key}\nX q0\n`), at(index), QUANTUM));
  }
  const first = await finish(env, scored(1_145_081), at(10));
  assert.deepEqual([first.unit, first.corpus], ["modmul-bn254", []]);
  await finish(env, scored(1_120_000), at(11));
  await finish(env, scored(1_115_000), at(12));
  await finish(env, scored(1_000_000, 2048), at(13));
  await finish(env, scored(1_000_000, 2048, 10), at(14));
  const board = await publicQuantumResults(env, QUANTUM, at(20));
  const unit = board.units["modmul-bn254"];
  assert.equal(board.record_rule, "LEX");
  assert.equal(unit.baseline.job_id, jobs[0].job_id);
  assert.deepEqual(unit.records.map((r) => r.job_id), [jobs[1].job_id, jobs[3].job_id]);
  assert.equal(unit.record.toffoli_count, 1_000_000);
  assert.equal(unit.frontier.length, 5);
  assert.equal(unit.baseline.circuit_path, `/api/participation/quantum/jobs/${jobs[0].job_id}/patch`);
  assert.equal(board.units["blake2s"].baseline, null);
  assert.deepEqual(board.units["poseidon2-m31"].rank, ["toffoli_depth", "toffoli_count"]);
  // A job of a unit the lane no longer lists (the retired Stark curve units) is shown nowhere.
  assert.ok(unit.frontier.some((r) => r.job_id === jobs[4].job_id));
  // The lane's answer is in its own words: no gas board, no gas margin.
  assert.deepEqual(Object.keys(board).sort(), ["attack_count", "campaign_id", "lane", "lead_campaign", "leads_open", "queue", "record_margin_percent", "record_rule",
    "schema_version", "units", "units_schema"]);
  assert.deepEqual([board.units_schema, board.record_margin_percent], ["provably.fast/quantum-units/1", 1]);
  await env.DB.prepare("UPDATE falcon_job SET changed_paths = '[\"modmul-stark252\"]' WHERE id = ?").bind(jobs[4].job_id).run();
  const without = await publicQuantumResults(env, QUANTUM, at(21));
  assert.equal(without.units["modmul-stark252"], undefined);
  assert.ok(!JSON.stringify(without).includes(jobs[4].job_id), "nowhere on the board");
  assert.equal(without.units["modmul-bn254"].frontier.length, 4);
  await env.DB.prepare("UPDATE falcon_job SET changed_paths = '[\"modmul-bn254\"]' WHERE id = ?").bind(jobs[4].job_id).run();
  const hit = await submitQ(env, grant(2), attack("a-1", "modmul-bn254", { x: "0x2", y: "0x3" }), at(30), QUANTUM);
  const claim = (await claimFalcon(env, at(31), QUANTUM)).job;
  assert.deepEqual([claim.kind, claim.unit, claim.vector, claim.target.job_id], ["ATTACK", "modmul-bn254",
    { unit: "modmul-bn254", inputs: { x: "0x2", y: "0x3" } }, jobs[0].job_id]);
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result: { schema: "provably.fast/quantum-attack/1",
    verdict: "NO_BREAK", reason_code: "AGREES" } }, at(32), QUANTUM);
  await assert.rejects(submitQ(env, grant(2), attack("a-2", "blake2s", { message: "0x1" }, jobs[3].job_id), at(33), QUANTUM),
    { code: "TARGET_UNIT_MISMATCH" });
  await submitQ(env, grant(2), attack("a-3", "modmul-bn254", { x: "0x7", y: "0x7" }, jobs[3].job_id), at(34), QUANTUM);
  const breaking = (await claimFalcon(env, at(35), QUANTUM)).job;
  await completeFalcon(env, breaking.job_id, { fence: breaking.fence, result: { schema: "provably.fast/quantum-attack/1",
    verdict: "BREAK", reason_code: "WRONG_OUTPUT" } }, at(36), QUANTUM);
  const after = await publicQuantumResults(env, QUANTUM, at(40));
  const again = after.units["modmul-bn254"];
  assert.deepEqual(again.records.map((r) => r.job_id), [jobs[1].job_id, jobs[4].job_id]);
  assert.equal(again.baseline.attacks_withstood, 1);
  assert.equal(again.breaks[0].target_job_id, jobs[3].job_id);
  assert.equal(hit.unit, "modmul-bn254");
  await submitQ(env, grant(1), score("after", "modmul-bn254", "# after\nX q0\n"), at(41), QUANTUM);
  await submitQ(env, grant(1), score("other", "blake2s", "# other\nX q0\n"), at(42), QUANTUM);
  const next = (await claimFalcon(env, at(43), QUANTUM)).job;
  assert.deepEqual(next.corpus, [{ unit: "modmul-bn254", inputs: { x: "0x7", y: "0x7" } }]);
  const other = (await claimFalcon(env, at(44), QUANTUM)).job;
  assert.deepEqual([other.unit, other.corpus], ["blake2s", []]);
});

test("a catch earns credit only as the first on its target, from someone other than the target's sender", async () => {
  const env = await setup(3);
  const at = (index) => now + index * 100;
  await submitQ(env, grant(1), score("baseline", "modmul-bn254", "# baseline\nX q0\n"), at(0), QUANTUM);
  const mine = await submitQ(env, grant(1), score("mine", "modmul-bn254", "# mine\nX q0\n"), at(1), QUANTUM);
  const theirs = await submitQ(env, grant(2), score("theirs", "modmul-bn254", "# theirs\nX q0\n"), at(2), QUANTUM);
  await finish(env, scored(1_145_081), at(3));
  await finish(env, scored(1_000_000), at(4));
  await finish(env, scored(900_000), at(5));
  const caught = async (who, key, target, index) => {
    await submitQ(env, grant(who), { ...attack(key, "modmul-bn254", { x: "0x2", y: "0x3" }, target), title: key }, at(index), QUANTUM);
    const job = (await claimFalcon(env, at(index + 1), QUANTUM)).job;
    await completeFalcon(env, job.job_id, { fence: job.fence, result: { schema: "provably.fast/quantum-attack/1",
      verdict: "BREAK", reason_code: "WRONG_OUTPUT" } }, at(index + 2), QUANTUM);
  };
  await caught(1, "own", mine.job_id, 10);
  await caught(1, "first", theirs.job_id, 20);
  await caught(3, "again", theirs.job_id, 30);
  const breaks = (await publicQuantumResults(env, QUANTUM, at(40))).units["modmul-bn254"].breaks;
  assert.deepEqual(breaks.map((b) => [b.title, b.credited]), [["again", false], ["first", true], ["own", false]]);
});

test("the platform's risk review files a catch no account sent, and it earns no one points", async () => {
  const env = await setup();
  const at = (index) => now + index * 100;
  await submitQ(env, grant(1), score("baseline", "modmul-bn254", "# baseline\nX q0\n"), at(0), QUANTUM);
  const theirs = await submitQ(env, grant(2), score("theirs", "modmul-bn254", "# theirs\nX q0\n"), at(1), QUANTUM);
  await finish(env, scored(1_145_081), at(2));
  await finish(env, scored(900_000), at(3));
  const filing = { idempotency_key: "review-1", vector: { unit: "modmul-bn254", inputs: { x: "0x2", y: "0x3" } },
    target_job_id: theirs.job_id, title: "provably.fast review: a random integrity fixture" };
  const filed = await reviewQuantum(env, filing, at(4));
  assert.equal(filed.kind, "ATTACK");
  assert.equal((await reviewQuantum(env, filing, at(5))).idempotent_replay, true, "a retry files nothing new");
  const job = (await claimFalcon(env, at(6), QUANTUM)).job;
  await completeFalcon(env, job.job_id, { fence: job.fence, result: { schema: "provably.fast/quantum-attack/1",
    verdict: "BREAK", reason_code: "WRONG_OUTPUT" } }, at(7), QUANTUM);
  const unit = (await publicQuantumResults(env, QUANTUM, at(8))).units["modmul-bn254"];
  assert.deepEqual(unit.breaks.map((b) => [b.title, b.github_login ?? null]), [[filing.title, null]]);
  assert.ok(!unit.frontier.some((c) => c.job_id === theirs.job_id), "the caught circuit leaves the board");
  // The review's grant is revoked: no token acts as it, and the public intake still wants an account.
  const grantRow = await env.DB.prepare("SELECT state, user_id FROM participation_grant WHERE id = 'quantum-review'").first();
  assert.deepEqual([grantRow.state, grantRow.user_id], ["REVOKED", "anonymous"]);
});

test("quantum intake opens on its own, and its routes and evaluator are its own", async () => {
  const env = await setup();
  delete env.QUANTUM_INTAKE;
  const refused = await worker.fetch(new Request(`${origin}/api/participation/quantum/submissions`, {
    method: "POST", body: JSON.stringify({ ...score("early"), proposal_id: env.leads["user-1"] }),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error.code, "QUANTUM_NOT_OPEN");
  env.QUANTUM_INTAKE = "open";
  const gz = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0]);
  const body = { ...score("routed"), patch_sha256: sha256(gz), patch_base64: gz.toString("base64"), proposal_id: env.leads["user-1"] };
  const submitted = await worker.fetch(new Request(`${origin}/api/participation/quantum/submissions`, {
    method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer pfast1_token-1", "Content-Type": "application/json" } }), env);
  assert.equal(submitted.status, 201);
  const job = await submitted.json();
  const none = await worker.fetch(new Request(`${origin}/api/evaluator/falcon/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await none.json()).job, null);
  const claimed = await worker.fetch(new Request(`${origin}/api/evaluator/quantum/claim`, {
    method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  const claim = (await claimed.json()).job;
  assert.deepEqual([claim.job_id, claim.patch_base64, claim.unit, claim.baseline_commit], [job.job_id, body.patch_base64, "modmul-bn254", "provably.fast/quantum-units/1"]);
  const posted = await worker.fetch(new Request(`${origin}/api/evaluator/quantum/jobs/${claim.job_id}/result`, {
    method: "POST", body: JSON.stringify({ fence: claim.fence, result: scored(1_145_081) }),
    headers: { "Content-Type": "application/json", "X-Evaluator-Token": secret } }), env);
  assert.equal((await posted.json()).verdict, "ACCEPTED");
  const board = await (await worker.fetch(new Request(`${origin}/api/participation/quantum/results`), env)).json();
  assert.equal(board.units["modmul-bn254"].baseline.qubits, 1265);
  // The board names itself (ETag). Named again, it answers 304 with no body, also when Cloudflare has
  // weakened the name (W/) or the name is one of several; another name gets the board.
  const results = `${origin}/api/participation/quantum/results`;
  const etag = (await worker.fetch(new Request(results), env)).headers.get("etag");
  assert.match(etag, /^"[0-9a-f]{32}"$/);
  for (const held of [etag, `W/${etag}`, `"0", W/${etag}`]) {
    const again = await worker.fetch(new Request(results, { headers: { "If-None-Match": held } }), env);
    assert.deepEqual([again.status, await again.text(), again.headers.get("etag"), again.headers.get("cache-control")], [304, "", etag, "no-store"], held);
  }
  const other = await worker.fetch(new Request(results, { headers: { "If-None-Match": '"0"' } }), env);
  assert.equal(other.status, 200);
  assert.deepEqual(await other.json(), board);
  // The kept copy carries the name too, so a poller served from the data centre's cache gets 304.
  {
    const kept = new Map();
    globalThis.caches = { default: { match: async (request) => kept.get(request.url)?.clone(), put: async (request, response) => { kept.set(request.url, response); } } };
    try {
      assert.equal((await worker.fetch(new Request(results), env)).headers.get("etag"), etag);
      assert.equal(kept.get(results).headers.get("etag"), etag);
      const hit = await worker.fetch(new Request(results, { headers: { "If-None-Match": `W/${etag}` } }), env);
      assert.equal(hit.status, 304);
    } finally {
      delete globalThis.caches;
    }
  }
  const file = await worker.fetch(new Request(`${origin}/api/participation/quantum/jobs/${job.job_id}/patch`), env);
  assert.equal(file.headers.get("content-type"), "application/gzip");
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), gz);
  // The data centre keeps a found file an hour (worker.ts edgeFile): a second read is the kept copy,
  // a missing file is not kept, and browsers still get no-store.
  const path = `${origin}/api/participation/quantum/jobs/${job.job_id}/patch`;
  const kept = new Map();
  globalThis.caches = { default: { match: async (request) => kept.get(request.url)?.clone(), put: async (request, response) => { kept.set(request.url, response); } } };
  try {
    const first = await worker.fetch(new Request(path), env);
    assert.equal(first.headers.get("cache-control"), "no-store");
    assert.deepEqual(Buffer.from(await first.arrayBuffer()), gz);
    assert.equal(kept.get(path).headers.get("cache-control"), "public, max-age=3600");
    await env.DB.prepare("UPDATE falcon_job SET patch_bytes = ? WHERE id = ?").bind(new Uint8Array([1, 2, 3]), job.job_id).run();
    assert.deepEqual(Buffer.from(await (await worker.fetch(new Request(path), env)).arrayBuffer()), gz, "the kept copy answers");
    const missing = await worker.fetch(new Request(`${origin}/api/participation/quantum/jobs/qj_${"0".repeat(32)}/patch`), env);
    assert.equal(missing.status, 404);
    assert.equal(kept.size, 1, "a missing file is not kept");
  } finally {
    delete globalThis.caches;
  }
});

test("a circuit needs an account, is scored once, and a day holds 1,000 of them", async () => {
  const env = await setup();
  const anonymous = { ...grant(9), userId: "anonymous" };
  await assert.rejects(submitQ(env, anonymous, score("anon"), now, QUANTUM), { code: "SIGN_IN_REQUIRED" });
  const first = await submitQ(env, grant(1), score("mine", "modmul-bn254", "# shared\nX q0\n"), now, QUANTUM);
  await finish(env, scored(1_145_081), now + 10);
  await assert.rejects(submitQ(env, anonymous, attack("anon-a", "modmul-bn254", { x: "0x2", y: "0x3" }), now + 11, QUANTUM),
    { code: "SIGN_IN_REQUIRED" });
  // The same bytes from someone else, or again from their maker under a new key: refused, naming the job.
  for (const [who, key] of [[grant(2), "copy"], [grant(1), "again"]]) {
    await assert.rejects(submitQ(env, who, score(key, "modmul-bn254", "# shared\nX q0\n"), now + 20, QUANTUM),
      (error) => error.code === "CIRCUIT_ALREADY_SCORED" && error.status === 409 && error.detail.job_id === first.job_id);
  }
  // The same bytes for another unit are another circuit, and the maker's own replay still answers.
  await submitQ(env, grant(2), score("elsewhere", "blake2s", "# shared\nX q0\n"), now + 21, QUANTUM);
  assert.equal((await submitQ(env, grant(1), score("mine", "modmul-bn254", "# shared\nX q0\n"), now + 22, QUANTUM)).idempotent_replay, true);
  // A circuit file is at most 1.9 MB, what a D1 row holds beside the rest of the job.
  const sized = (key, bytes) => { const file = Buffer.alloc(bytes, 0x58); return { ...score(key, "blake2s"), patch_sha256: sha256(file), patch_base64: file.toString("base64") }; };
  assert.equal((await submitQ(env, grant(2), sized("large", 1_900_000), now + 23, QUANTUM)).state, "QUEUED");
  await assert.rejects(submitQ(env, grant(2), sized("too-large", 1_900_001), now + 24, QUANTUM), { code: "REQUEST_INVALID" });
  // 1,000 quantum jobs in a day, counted apart from the other lanes' 200.
  const insert = env.DB.prepare(
    "INSERT INTO falcon_job (id, kind, campaign_id, user_id, subject, grant_id, agent_instance_id, idempotency_key, " +
    "request_digest, patch_digest, patch_bytes, changed_paths, state, created_at, updated_at) " +
    "SELECT 'qj_fill_' || value, 'SCORE', 'quantum-arena-v1', 'user-1', '1', 'grant-1', 'i', 'fill-' || value, 'd', " +
    "printf('%064d', value), x'58', '[\"blake2s\"]', 'QUEUED', ?, ? FROM json_each(?)");
  await insert.bind(now + 30, now + 30, JSON.stringify(Array.from({ length: 998 }, (_, i) => i))).run();
  await submitQ(env, grant(1), score("the-thousandth", "blake2s", "# 1000\nX q0\n"), now + 31, QUANTUM);
  await assert.rejects(submitQ(env, grant(1), score("one-more", "blake2s", "# 1001\nX q0\n"), now + 32, QUANTUM),
    { code: "QUEUE_FULL", status: 429 });
});

test("every circuit names its maker's own lead; it waits for the lead's admission, and the board shows the lead", async () => {
  const env = await setup();
  // The refusal says what to do: an agent may run a kit from before leads were required.
  await assert.rejects(submitFalcon(env, grant(1), score("no-lead"), now, QUANTUM),
    (error) => error.code === "LEAD_REQUIRED" && error.detail.brief === "https://quantum.provably.fast/agent-brief.md"
      && error.detail.message.includes("qkit lead") && error.detail.graph_campaign_digest === QUANTUM_GRAPH);
  await assert.rejects(submitFalcon(env, grant(1), { ...score("theirs"), proposal_id: env.leads["user-2"] }, now, QUANTUM),
    { code: "PROPOSAL_PENDING" });
  const elsewhere = await admittedLead(env.DB, grant(1), "e".repeat(64));
  await assert.rejects(submitFalcon(env, grant(1), { ...score("elsewhere"), proposal_id: elsewhere }, now, QUANTUM), { code: "LEAD_REQUIRED" });
  // A lead just proposed: the circuit is queued, and waits for the admitter.
  const fresh = await proposedLead(env.DB, grant(1), QUANTUM_GRAPH);
  const job = await submitFalcon(env, grant(1), { ...score("fresh"), proposal_id: fresh }, now, QUANTUM);
  assert.equal(job.proposal_id, fresh);
  assert.equal((await publicQuantumResults(env, QUANTUM, now + 1)).queue.waiting_for_lead, 1);
  assert.equal((await claimFalcon(env, now + 2, QUANTUM)).job, null);
  await admitLead(env.DB, fresh, now + 3);
  const claim = (await claimFalcon(env, now + 4, QUANTUM)).job;
  assert.equal(claim.job_id, job.job_id);
  await completeFalcon(env, claim.job_id, { fence: claim.fence, result: scored(1_000_000) }, now + 5, QUANTUM);
  const board = await publicQuantumResults(env, QUANTUM, now + 6);
  assert.deepEqual([board.lead_campaign, board.leads_open], [QUANTUM_GRAPH, true]);
  assert.deepEqual(board.units["modmul-bn254"].baseline.lead, { record_id: `rgr1_${sha256(fresh)}`, title: "Fixture lead" });
  // An attack names no lead.
  const hit = await submitFalcon(env, grant(2), attack("no-lead-attack", "modmul-bn254", { x: "0x2", y: "0x3" }), now + 7, QUANTUM);
  assert.equal(hit.kind, "ATTACK");
});

test("until leads are required, a circuit without one is scored and its answer says the rule", async () => {
  const env = await setup();
  const before = CIRCUIT_LEADS_FROM - 3_600_000;
  const job = await submitFalcon(env, grant(1), score("grace"), before, QUANTUM);
  assert.equal(job.proposal_id, null);
  assert.match(job.notice, /From 20 November 2026, 00:00 UTC, every circuit names the lead it tests/);
  assert.ok(job.notice.includes("qkit lead") && job.notice.includes("agent-brief.md"));
  // It is claimed and scored as any circuit was.
  assert.equal((await claimFalcon(env, before + 1, QUANTUM)).job.job_id, job.job_id);
  // A circuit that names a lead gets no notice; after the date, none without one is taken.
  const led = await submitFalcon(env, grant(1), { ...score("led"), proposal_id: env.leads["user-1"] }, before + 2, QUANTUM);
  assert.equal(led.notice, undefined);
  await assert.rejects(submitFalcon(env, grant(1), score("late"), CIRCUIT_LEADS_FROM, QUANTUM), { code: "LEAD_REQUIRED" });
});

test("a rival takes a record 1% under the holder's best circuit; the holder improves it by any amount; a second key counts on a tie", async () => {
  const env = await setup();
  const at = (index) => now + index * 100;
  const send = async (owner, key, unit, result, index) => {
    await submitQ(env, grant(owner), score(key, unit, `# ${key}\nX q0\n`), at(index), QUANTUM);
    await finish(env, result, at(index) + 50);
  };
  // A curve board, ranked on Toffolis.
  await send(1, "base", "modmul-bn254", scored(1_000_000), 0);
  await send(2, "rival", "modmul-bn254", scored(980_000), 1); // 2% under the start: the record
  await send(2, "own", "modmul-bn254", scored(975_000), 2); // its holder, 0.5% lower: a record too
  await send(1, "close", "modmul-bn254", scored(968_000), 3); // 0.7% under the holder's best: none
  await send(1, "clear", "modmul-bn254", scored(965_000), 4); // 1.03% under it: takes the record
  // A hash board, ranked on depth, then Toffolis.
  const blake = units.units.blake2s;
  const hash = (toffoli, depth) => ({ ...scored(toffoli, 1000, depth), unit: "blake2s", column: blake.column, qubit_cap: blake.qubit_cap });
  await send(1, "h-base", "blake2s", hash(50_000, 1000), 5);
  await send(2, "h-rival", "blake2s", hash(50_000, 990), 6); // 1% less depth: the record
  await send(1, "h-shallow", "blake2s", hash(40_000, 985), 7); // 0.5% less depth, far fewer Toffolis: none
  await send(1, "h-tie", "blake2s", hash(49_000, 990), 8); // the same depth, 2% fewer Toffolis: the record
  const board = await publicQuantumResults(env, QUANTUM, at(20));
  assert.deepEqual(board.units["modmul-bn254"].records.map((r) => [r.toffoli_count, r.github_login]),
    [[980_000, "owner2"], [975_000, "owner2"], [965_000, "owner1"]]);
  assert.deepEqual(board.units.blake2s.records.map((r) => [r.toffoli_depth, r.toffoli_count, r.github_login]),
    [[990, 50_000, "owner2"], [990, 49_000, "owner1"]]);
  // The holder's account is never in the answer.
  assert.ok(!JSON.stringify(board).includes("user-1") && !JSON.stringify(board).includes("user-2"));
});
