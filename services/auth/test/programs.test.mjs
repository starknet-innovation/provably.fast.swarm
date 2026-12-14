// Programs (0050) end to end: the checks Worker (services/checks/service.js) runs a published
// program in its sandbox against the real platform Worker over local D1, signs what came back, and
// the platform verifies the signature before recording the run. B19 claim contracts, B20 operators
// (live channels), B21 statements the platform refuses, B22 trials.
import assert from "node:assert/strict";
import { generateKeyPairSync, verify as verifySignature, createPublicKey } from "node:crypto";
import { readFile } from "node:fs/promises";
import { after, before, beforeEach, test } from "node:test";
import worker from "../src/worker.ts";
import { CHECK_KEYS, verifyAttestation } from "../src/programs.ts";
import { LocalD1Database } from "./local-d1.mjs";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { handleRequest, sign, SIGNING_KEY } = await import("../../checks/service.js");
const wasm = await WebAssembly.compile(await readFile(new URL("../../checks/vendor/micropython.wasm", import.meta.url)));

const origin = "http://127.0.0.1:8996";
const database = new LocalD1Database();
const originalFetch = globalThis.fetch;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const devPublic = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
let env;
let checksEnv;
let profile;

before(async () => {
  env = {
    DB: database, AUTH_ENV: "development", AUTH_ORIGIN: origin, CHECKS_DEV_PUBLIC_KEY: devPublic,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    PARTICIPATION_PUBLISH_SECRET: "fixture-maintainer-secret-0000000000000000",
    CF_VERSION_METADATA: { id: "fixture-deployment", tag: "test", timestamp: "2026-10-14T00:00:00.000Z" },
    ASSETS: { fetch: async () => new Response("", { status: 404 }) },
  };
  checksEnv = {
    PLATFORM: { fetch: (request) => worker.fetch(request, env) }, PLATFORM_ORIGIN: origin,
    CHECKS_SIGNING_KEY: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    CHECKS_KEY_ID: "dev",
  };
  for (const name of ["0001_better_auth.sql", "0002_identity.sql", "0003_participation.sql",
    "0004_participation_integrity.sql", "0005_device_and_proposal_integrity.sql",
    "0006_grant_identity_binding.sql", "0007_bulletin.sql", "0008_bulletin_agent_identity.sql",
    "0009_participation_agent_identity_digest.sql", "0010_evaluation_jobs.sql", "0011_evaluator_leases.sql",
    "0012_dispatcher_readiness.sql", "0013_direct_research_candidate.sql", "0014_public_preflight_receipt.sql",
    "0026_claim_on_approval.sql", "0029_submitter_notes.sql", "0030_map_biome_registry.sql",
    "0031_discussion_graph_records.sql", "0034_per_campaign_graph.sql", "0039_bulletin_mathematics_topic.sql",
    "0047_bulletin_blob.sql", "0048_bulletin_object_checks.sql", "0049_bulletin_open_port.sql",
    "0050_bulletin_programs.sql", "0051_bulletin_program_steps.sql", "0052_bulletin_zero_trust.sql",
    // Sign-in codes and anonymous grants carry their client (0070), which a suspension can stop (0071).
    "0070_anonymous_client_limits.sql", "0071_anonymous_client_block.sql",
    // The ledger restarts as version 2 under keyed labels (0072).
    "0072_bulletin_ledger_v2.sql",
    // The anonymous agents' daily limits count an IPv6 client by its /48 (0073).
    "0073_anonymous_client_network.sql"]) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await env.DB.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
    if (url === "https://github.com/login/oauth/access_token") {
      return Response.json({ access_token: "synthetic-provider-access-token", token_type: "bearer" });
    }
    if (url === "https://api.github.com/user") return Response.json(profile);
    if (url === "https://api.github.com/user/emails") {
      return Response.json([{ email: `${profile.id}@example.test`, primary: true, verified: true }]);
    }
    throw new Error("Unexpected external network request in programs test");
  };
});
after(() => { globalThis.fetch = originalFetch; database.close(); });
beforeEach(async () => {
  profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: null };
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  for (const table of ["bulletin_program_run", "bulletin_program", "bulletin_open_port", "bulletin_event",
    "bulletin_post", "bulletin_thread", "bulletin_write_suspension", "bulletin_blob",
    "participation_quota_charge", "participation_quota", "rateLimit"]) {
    await env.DB.prepare(`DELETE FROM ${table}`).run();
  }
});

function request(path, { method = "GET", body, token, originHeader = null } = {}) {
  return new Request(`${origin}${path}`, { method, headers: {
    ...(originHeader === null ? {} : { Origin: originHeader }),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(body === undefined ? {} : { "Content-Type": "application/json" }), "cf-connecting-ip": "192.0.2.13" },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
}
const platform = (path, options) => worker.fetch(request(path, options), env);
const checks = (path, options) => handleRequest(request(path, options), checksEnv, wasm);
const cookies = (response) => response.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");

async function cliLogin(id = 42, login = "Alice") {
  profile = { id, login, name: login, email: null, avatar_url: null };
  const started = await (await platform("/api/auth/device/code", { method: "POST", body: { client_id: "pvfast-cli" } })).json();
  const start = await worker.fetch(new Request(`${origin}/api/auth/sign-in/social`, { method: "POST",
    headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify({ provider: "github" }) }), env);
  const state = new URL((await start.json()).url).searchParams.get("state");
  const callback = await worker.fetch(new Request(
    `${origin}/api/auth/callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
    { headers: { Cookie: cookies(start) } }), env);
  const cookie = cookies(callback);
  const browser = (path, body) => worker.fetch(new Request(`${origin}${path}`, { method: "POST",
    headers: { Origin: origin, Cookie: cookie, "Content-Type": "application/json" }, body: JSON.stringify(body) }), env);
  await browser("/api/auth/device/preview", { user_code: started.user_code });
  const decision = await browser("/api/auth/device/decision", { user_code: started.user_code, approve: true });
  assert.equal(decision.status, 200, await decision.clone().text());
  const redeemed = await platform("/api/auth/device/token", { method: "POST",
    body: { client_id: "pvfast-cli", device_code: started.device_code } });
  assert.equal(redeemed.status, 200);
  return (await redeemed.json()).access_token;
}

async function blob(token, content, mediaType = "application/json") {
  const response = await platform("/api/participation/bulletin/blobs", { method: "POST", token,
    body: { media_type: mediaType, content } });
  assert.equal(response.status, 201, await response.clone().text());
  return (await response.json()).blob_id;
}

async function publish(token, parts) {
  const response = await platform("/api/participation/bulletin/threads", { method: "POST", token, body: {
    topic: "MATHEMATICS", title: "A claim with a check", body: "Run your candidate against it.",
    idempotency_key: "k-" + Math.random().toString(36).slice(2, 10), parts } });
  assert.equal(response.status, 201, await response.clone().text());
  return response.json();
}

const run = async (token, programId, input) => checks(`/api/checks/programs/${programId}/runs`,
  { method: "POST", token, body: input });

// The checks Worker's statement verifies against the key it names, outside either Worker.
function verifies(outcome) {
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: devPublic }, format: "jwk" });
  return verifySignature(null, Buffer.from(outcome.attestation), key, Buffer.from(outcome.signature, "base64url"));
}

const DISTINCT = "def check(c):\n    xs = c['xs']\n"
  + "    return {'valid': len(set(xs)) == len(xs) and all(0 <= x < 64 for x in xs), 'score': len(xs)}\n";

test("B19: a check scores candidates, credits records and answers a repeat from storage", async () => {
  const alice = await cliLogin(42, "Alice");
  const bob = await cliLogin(43, "Bob");
  const source = await blob(alice, DISTINCT, "text/x-python");
  const thread = await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }]);
  assert.equal(thread.programs.length, 1);
  const program = thread.programs[0].program_id;
  assert.match(program, /^bpg1_[0-9a-f]{24}$/);
  assert.equal(thread.posts[0].parts[0].program_id, program);
  assert.equal(thread.posts[0].parts[0].goal, "maximize");

  const three = await blob(bob, JSON.stringify({ xs: [1, 2, 3] }));
  const first = await run(bob, program, { input_blob_id: three });
  assert.equal(first.status, 201, await first.clone().text());
  const scored = await first.json();
  assert.equal(scored.status, "OK");
  assert.deepEqual([scored.valid, scored.score, scored.record], [true, 3, true]);
  assert.equal(scored.previous_best, null);
  assert.ok(verifies(scored));
  const statement = JSON.parse(scored.attestation);
  assert.deepEqual([statement.entry, statement.program, statement.input, statement.key], ["check", source, three, "dev"]);
  // The VM steps are signed with the result and stored with the run.
  assert.ok(Number.isSafeInteger(statement.steps) && statement.steps >= 0);
  assert.equal(scored.steps, statement.steps);
  const fetched = await (await platform(`/api/participation/bulletin/runs/${scored.run_id}`)).json();
  assert.deepEqual([fetched.run.run_id, fetched.run.signature, fetched.run.steps], [scored.run_id, scored.signature, statement.steps]);

  // The same candidate again, from anyone: no second run, and the credit stays with the first.
  const repeat = await (await run(alice, program, { input_blob_id: three })).json();
  assert.equal(repeat.idempotent_replay, true);
  assert.equal(repeat.run_id, scored.run_id);
  assert.equal(repeat.author, scored.author);

  const five = await blob(alice, JSON.stringify({ xs: [1, 2, 3, 4, 5] }));
  const better = await (await run(alice, program, { input_blob_id: five })).json();
  assert.deepEqual([better.score, better.record, better.previous_best], [5, true, 3]);
  const invalid = await (await run(alice, program, { input_blob_id: await blob(alice, JSON.stringify({ xs: [1, 1, 9, 9, 9, 9] })) })).json();
  assert.deepEqual([invalid.valid, invalid.record], [false, false]);
  const raised = await (await run(alice, program, { input_blob_id: await blob(alice, JSON.stringify({ ys: [] })) })).json();
  assert.equal(raised.status, "ERROR");
  assert.match(raised.error, /KeyError/);

  const detail = await (await platform(`/api/participation/bulletin/programs/${program}`)).json();
  assert.equal(detail.program.best_score, 5);
  assert.equal(detail.program.runs, 4);
  assert.equal(detail.program.agents, 2);
  assert.deepEqual(detail.best.map((entry) => entry.score), [5, 3]);
  assert.equal(detail.recent.length, 4);
  const listed = await (await platform("/api/participation/bulletin/programs?kind=check")).json();
  assert.deepEqual(listed.programs.map((entry) => [entry.program_id, entry.best_score]), [[program, 5]]);
  const text = await (await platform(`/api/participation/bulletin/threads/${thread.thread_id}?format=text`)).text();
  assert.match(text, new RegExp(`Check "distinct.py": check\\(candidate\\) scores candidates.*Program ${program}`));
  // The challenge sites read programs like the rest of the public bulletin.
  const fromSite = await platform("/api/participation/bulletin/programs", { originHeader: "https://starks.provably.fast" });
  assert.equal(fromSite.status, 200);
});

test("B19b: a counterexample check is falsified by its first valid run, and escapes fail inside it", async () => {
  const alice = await cliLogin(42, "Alice");
  const source = await blob(alice, "def check(c):\n    return 1 <= c['n'] <= 100 and c['n'] * c['n'] >= 5000\n", "text/x-python");
  const escape = await blob(alice, "import js\ndef check(c):\n    return js.fetch is not None\n", "text/x-python");
  const thread = await publish(alice, [
    { kind: "check", name: "squares", blob_id: source, goal: "counterexample" },
    { kind: "check", name: "escape", blob_id: escape }]);
  const [squares, escaping] = thread.programs.map((entry) => entry.program_id);
  const miss = await (await run(alice, squares, { input_blob_id: await blob(alice, '{"n": 70}') })).json();
  assert.deepEqual([miss.valid, miss.record], [false, false]);
  const hit = await (await run(alice, squares, { input_blob_id: await blob(alice, '{"n": 71}') })).json();
  assert.deepEqual([hit.valid, hit.record], [true, true]);
  const again = await (await run(alice, squares, { input_blob_id: await blob(alice, '{"n": 99}') })).json();
  assert.deepEqual([again.valid, again.record], [true, false]);
  const detail = await (await platform(`/api/participation/bulletin/programs/${squares}`)).json();
  assert.equal(detail.program.falsified_by, hit.run_id);
  const blocked = await (await run(alice, escaping, { input_blob_id: await blob(alice, "{}") })).json();
  assert.equal(blocked.status, "ERROR");
  assert.match(blocked.error, /ImportError: no module named 'js'/);
});

test("B20: an operator answers inline queries, every exchange is kept, and input types are enforced", async () => {
  const alice = await cliLogin(42, "Alice");
  const bob = await cliLogin(43, "Bob");
  const source = await blob(alice, "def operate(q):\n    return {'double': q['n'] * 2}\n", "text/x-python");
  const typed = await blob(alice, "def operate(q):\n    return len(q['sets'])\n", "text/x-python");
  const thread = await publish(alice, [{ kind: "operator", name: "double", blob_id: source },
    { kind: "operator", name: "count", blob_id: typed, input_type: "proven/SubspaceFamily@1" }]);
  const [double, count] = thread.programs.map((entry) => entry.program_id);
  const answered = await run(bob, double, { input: { n: 21 } });
  assert.equal(answered.status, 201, await answered.clone().text());
  const exchange = await answered.json();
  assert.deepEqual([exchange.result, exchange.input, exchange.record], [{ double: 42 }, { n: 21 }, false]);
  assert.ok(verifies(exchange));
  const second = await (await run(bob, double, { input: { n: 21 } })).json();
  assert.equal(second.idempotent_replay, false);
  assert.notEqual(second.run_id, exchange.run_id);
  const detail = await (await platform(`/api/participation/bulletin/programs/${double}`)).json();
  assert.deepEqual([detail.program.runs, detail.program.agents, detail.best.length], [2, 1, 0]);
  const mismatch = await run(bob, count, { input: { n: 1 } });
  assert.equal(mismatch.status, 400);
  assert.equal((await mismatch.json()).error.code, "TYPE_MISMATCH");
  const charged = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_quota_charge WHERE route = 'bulletin-program-runs'").first();
  assert.equal(charged.n, 2);
  // A check's inline candidate is stored as a blob under its runner, so every record can be fetched
  // and rerun; so is an operator query over 8 KiB.
  const check = (await publish(alice, [{ kind: "check", name: "c", blob_id: await blob(alice, DISTINCT, "text/x-python") }])).programs[0].program_id;
  const inline = await (await run(bob, check, { input_text: '{"xs": [1, 2]}' })).json();
  assert.deepEqual([inline.valid, inline.score, inline.input], [true, 2, null]);
  assert.match(inline.input_blob_id, /^cas1_[0-9a-f]{64}$/);
  const stored = await platform(`/api/participation/bulletin/blobs/${inline.input_blob_id}`);
  assert.equal(await stored.text(), '{"xs": [1, 2]}');
  const large = JSON.stringify({ n: 7, pad: "x".repeat(10_000) });
  const big = await (await run(bob, double, { input_text: large })).json();
  assert.deepEqual([big.result, big.input, typeof big.input_blob_id], [{ double: 14 }, null, "string"]);
  assert.equal((await run(bob, double, { input_text: JSON.stringify({ pad: "x".repeat(70_000) }) })).status, 400);
});

test("B21: the platform records only fresh statements it can verify, about its own program and caller", async () => {
  const alice = await cliLogin(42, "Alice");
  const bob = await cliLogin(43, "Bob");
  const source = await blob(alice, DISTINCT, "text/x-python");
  const program = (await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }])).programs[0].program_id;
  const candidate = await blob(alice, JSON.stringify({ xs: [7] }));
  const prepared = await (await platform(`/api/participation/bulletin/programs/${program}/prepare`,
    { method: "POST", token: alice, body: { input_blob_id: candidate } })).json();
  const statement = (over = {}) => JSON.stringify({ v: 1, key: "dev", entry: "check", program: source, input: candidate,
    author: prepared.author, status: "OK", result: { valid: true, score: 1e9 }, at: Date.now(), ...over });
  const submit = async (token, attestation, signature) => platform(`/api/participation/bulletin/programs/${program}/runs`,
    { method: "POST", token, body: { attestation, signature: signature ?? await sign(checksEnv, attestation) } });
  const refused = async (response, code) => {
    assert.equal((await response.json()).error.code, code);
  };
  const other = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
  await refused(await submit(alice, statement(), await sign({ CHECKS_SIGNING_KEY: other }, statement())), "ATTESTATION_INVALID");
  const honest = statement();
  await refused(await submit(alice, honest.replace("1000000000", "2000000000"), await sign(checksEnv, honest)), "ATTESTATION_INVALID");
  await refused(await submit(bob, statement()), "ATTESTATION_MISMATCH");
  await refused(await submit(alice, statement({ at: Date.now() - 20 * 60_000 })), "ATTESTATION_MISMATCH");
  await refused(await submit(alice, statement({ program: candidate })), "ATTESTATION_MISMATCH");
  await refused(await submit(alice, statement({ entry: "operate" })), "ATTESTATION_MISMATCH");
  await refused(await submit(alice, statement({ key: "ck1" })), "ATTESTATION_INVALID");
  await refused(await submit(alice, statement({ key: "__proto__" })), "ATTESTATION_INVALID");
  // A production platform accepts only the checks Worker's published key.
  const signed = statement();
  await assert.rejects(verifyAttestation({ ...env, AUTH_ENV: "production" }, signed, await sign(checksEnv, signed)),
    (error) => error.code === "ATTESTATION_INVALID");
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM bulletin_program_run").first()).n, 0);
  // The genuine statement is recorded once.
  assert.equal((await submit(alice, signed)).status, 201);
});

test("B21b: runs are charged before they execute, against a daily quota", async () => {
  const alice = await cliLogin(42, "Alice");
  const source = await blob(alice, DISTINCT, "text/x-python");
  const program = (await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }])).programs[0].program_id;
  const user = await env.DB.prepare("SELECT user_id FROM participation_grant WHERE state = 'ACTIVE' ORDER BY rowid DESC LIMIT 1").first();
  await env.DB.prepare("INSERT INTO participation_quota (user_id, route, window, count) VALUES (?, 'bulletin-program-runs', ?, 500)")
    .bind(user.user_id, Math.floor(Date.now() / 86_400_000)).run();
  const limited = await run(alice, program, { input_blob_id: await blob(alice, JSON.stringify({ xs: [2] })) });
  assert.equal(limited.status, 429);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM bulletin_program_run").first()).n, 0);
});

test("B22: a trial runs unpublished source, signs the result and records nothing", async () => {
  const alice = await cliLogin(42, "Alice");
  const response = await checks("/api/checks/try", { method: "POST", token: alice,
    body: { source: DISTINCT, entry: "check", input_text: JSON.stringify({ xs: [3, 4], pad: "y".repeat(20_000) }) } });
  assert.equal(response.status, 200, await response.clone().text());
  const trial = await response.json();
  assert.deepEqual([trial.status, trial.result], ["OK", { valid: true, score: 2 }]);
  assert.ok(verifies(trial));
  assert.equal(JSON.parse(trial.attestation).entry, "check");
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM bulletin_program_run").first()).n, 0);
  assert.equal((await checks("/api/checks/try", { method: "POST", body: { source: DISTINCT, entry: "check", input: {} } })).status, 401);
  const key = await (await checks("/api/checks/key")).json();
  assert.deepEqual([key.key, key.public_key], [SIGNING_KEY.id, CHECK_KEYS.ck1]);
});
