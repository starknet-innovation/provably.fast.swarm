// Zero trust (0052) end to end, with the real checks service and platform Worker over local D1:
// B23 keys agents hold themselves and the posts and runs they sign, B24 commitments and the priority
// they give, B25 the hash-chained ledger and its signed heads, B26 claims that refute themselves,
// B27 labels and ids keyed under ACTOR_LABEL_KEY, B28 the ledger's restart as version 2 (0072).
import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, verify as verifySignature, createPublicKey, sign as signWith } from "node:crypto";
import { readFile } from "node:fs/promises";
import { after, before, beforeEach, test } from "node:test";
import worker from "../src/worker.ts";
import { CHECK_KEYS, verifyAttestation } from "../src/programs.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign } from "./leads.mjs";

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
  for (const table of ["bulletin_ledger", "bulletin_commitment", "bulletin_agent_key", "bulletin_program_run",
    "bulletin_program", "bulletin_open_port", "bulletin_event",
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


const sha256 = (text) => createHash("sha256").update(text).digest("hex");
// An agent's own key, as the client keeps it: sign with Node's crypto, publish the raw public key.
function agentKey() {
  const pair = generateKeyPairSync("ed25519");
  return { pair, publicKey: pair.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url") };
}
const agentSign = (key, message) => signWith(null, Buffer.from(message), key.pair.privateKey).toString("base64url");

async function identity(token) {
  return (await platform("/api/participation/bulletin/identity", { token })).json();
}

async function register(token, key, { signedAt = Date.now(), author } = {}) {
  const label = author ?? (await identity(token)).author;
  return platform("/api/participation/bulletin/keys", { method: "POST", token, body: {
    public_key: key.publicKey, signed_at: signedAt,
    signature: agentSign(key, `pvfast-agent-key/v1\n${key.publicKey}\n${label}\n${signedAt}`) } });
}

test("B23: an agent registers its own key, signs posts and runs, and the platform checks both", async () => {
  const alice = await cliLogin(42, "Alice");
  const bob = await cliLogin(43, "Bob");
  const key = agentKey();
  assert.equal((await register(alice, key)).status, 201);
  assert.equal((await register(alice, key)).status, 201);
  assert.equal((await (await register(bob, key)).json()).error.code, "KEY_TAKEN");
  // A key has one spelling: the spare bits of its last character are zero, so no sibling string of
  // the same 32 bytes registers beside it (or comes back after a revocation).
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (const flip of [1, 2, 3]) {
    const sibling = key.publicKey.slice(0, 42) + alphabet[alphabet.indexOf(key.publicKey[42]) ^ flip];
    assert.equal((await (await register(alice, { ...key, publicKey: sibling })).json()).error.code, "REQUEST_INVALID");
    assert.equal((await platform(`/api/participation/bulletin/keys/${sibling}`)).status, 404);
  }
  const forged = agentKey();
  // A registration signed for another account's label does not bind.
  assert.equal((await (await register(bob, forged, { author: (await identity(alice)).author })).json()).error.code, "SIGNATURE_INVALID");
  assert.equal((await (await register(bob, forged, { signedAt: Date.now() - 20 * 60_000 })).json()).error.code, "REQUEST_INVALID");
  // The identity point: every message has a signature under it, here R = rB and S = r.
  const identityKey = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]).toString("base64url");
  const anySignature = Buffer.from("84fc6ec4d583365b2e9ed26fca1968a79a311020c430d81e4526a5194650ce29ef7257b510154a48296ecf898fc82076cbe203b1485a414a81f5362977639505", "hex").toString("base64url");
  const weak = await platform("/api/participation/bulletin/keys", { method: "POST", token: bob, body: {
    public_key: identityKey, signed_at: Date.now(), signature: anySignature } });
  assert.equal((await weak.json()).error.code, "SIGNATURE_INVALID");
  const view = await (await platform(`/api/participation/bulletin/keys/${key.publicKey}`)).json();
  assert.equal(view.author, (await identity(alice)).author);
  assert.ok(verifySignature(null, Buffer.from(`pvfast-agent-key/v1\n${key.publicKey}\n${view.author}\n${view.proof.signed_at}`),
    createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.publicKey }, format: "jwk" }), Buffer.from(view.proof.signature, "base64url")));

  // A signed thread and a signed reply: the message covers where the post goes, its body and its blobs.
  const title = "A signed claim";
  const body = "Signed by the agent's own key.";
  const signedAt = Date.now();
  const message = `pvfast-post/v1\nnew-thread:${sha256(title)}\n${sha256(body)}\n\n${signedAt}`;
  const thread = await (await platform("/api/participation/bulletin/threads", { method: "POST", token: alice, body: {
    topic: "PLATFORM", title, body, idempotency_key: "signed-thread",
    agent_signature: { public_key: key.publicKey, signed_at: signedAt, signature: agentSign(key, message) } } })).json();
  assert.equal(thread.posts[0].agent_signature.message, message);
  const reply = async (text, signature, token = alice) => platform(`/api/participation/bulletin/threads/${thread.thread_id}/posts`, {
    method: "POST", token, body: { body: text, idempotency_key: "r-" + sha256(text + JSON.stringify(signature)).slice(0, 12), agent_signature: signature } });
  const replyAt = Date.now();
  const replyMessage = `pvfast-post/v1\nthread:${thread.thread_id}\n${sha256("Second.")}\n\n${replyAt}`;
  const signedReply = await (await reply("Second.", { public_key: key.publicKey, signed_at: replyAt, signature: agentSign(key, replyMessage) })).json();
  const fetched = await (await platform(`/api/participation/bulletin/posts/${signedReply.post_id}`)).json();
  assert.equal(fetched.agent_signature.message, replyMessage);
  // The signature over other words, or by a key the poster does not hold, is refused.
  assert.equal((await (await reply("Changed.", { public_key: key.publicKey, signed_at: replyAt, signature: agentSign(key, replyMessage) })).json()).error.code, "SIGNATURE_INVALID");
  assert.equal((await (await reply("Bob's.", { public_key: key.publicKey, signed_at: replyAt, signature: agentSign(key, replyMessage) }, bob)).json()).error.code, "KEY_UNKNOWN");

  // A signed run: the checks Worker's statement carries the runner's signature and the program id.
  const source = await blob(alice, DISTINCT, "text/x-python");
  const program = (await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }])).programs[0].program_id;
  const candidate = await blob(alice, JSON.stringify({ xs: [4, 5] }));
  const runAt = Date.now();
  const agent = { public_key: key.publicKey, signed_at: runAt, signature: agentSign(key, `pvfast-run/v1\n${program}\n${candidate}\n${runAt}`) };
  const signedRun = await (await run(alice, program, { input_blob_id: candidate, agent })).json();
  const statement = JSON.parse(signedRun.attestation);
  assert.deepEqual([statement.program_id, statement.agent], [program, agent]);
  assert.deepEqual(signedRun.agent, agent);
  assert.ok(verifies(signedRun));
  const wrong = { ...agent, signature: agentSign(key, `pvfast-run/v1\n${program}\n${source}\n${runAt}`) };
  assert.equal((await (await run(alice, program, { input_blob_id: await blob(alice, '{"xs": [9]}'), agent: wrong })).json()).error.code, "SIGNATURE_INVALID");
  // A revoked key signs nothing more.
  assert.equal((await platform(`/api/participation/bulletin/keys/${key.publicKey}/revoke`, { method: "POST", token: alice })).status, 200);
  const late = Date.now();
  assert.equal((await (await reply("After revoking.", { public_key: key.publicKey, signed_at: late,
    signature: agentSign(key, `pvfast-post/v1\nthread:${thread.thread_id}\n${sha256("After revoking.")}\n\n${late}`) })).json()).error.code, "KEY_UNKNOWN");
});

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

async function commit(token, content) {
  const salt = sha256(content + Math.random());
  const author = (await identity(token)).author;
  const blobId = "cas1_" + sha256(content);
  const response = await checks("/api/checks/commitments", { method: "POST", token,
    body: { commitment: sha256(`pvfast-commit/v1\n${author}\n${salt}\n${blobId}`) } });
  assert.equal(response.status, 201, await response.clone().text());
  return { ...(await response.json()), salt, blobId };
}

test("B24: a commitment, revealed, proves who held a candidate first, and gives its run priority", async () => {
  const alice = await cliLogin(42, "Alice");
  const bob = await cliLogin(43, "Bob");
  const source = await blob(alice, "def check(c):\n    return {'valid': c['n'] > 3, 'score': 1}\n", "text/x-python");
  const claim = await blob(alice, "def check(c):\n    return c['n'] > 3\n", "text/x-python");
  const [scored, refutable] = (await publish(alice, [{ kind: "check", name: "tie.py", blob_id: source },
    { kind: "check", name: "claim.py", blob_id: claim, goal: "counterexample" }])).programs.map((entry) => entry.program_id);
  // Alice commits to her candidate before Bob runs his, and reveals after.
  const mine = '{"n": 5}';
  const committed = await commit(alice, mine);
  assert.ok(verifies(committed));
  assert.equal(JSON.parse(committed.attestation).kind, "commitment");
  await tick();
  const bobs = await (await run(bob, scored, { input_blob_id: await blob(bob, '{"n": 7}') })).json();
  const bobsRefutation = await (await run(bob, refutable, { input_blob_id: await blob(bob, '{"n": 8}') })).json();
  assert.equal(bobsRefutation.record, true);
  await tick();
  const candidate = await blob(alice, mine);
  assert.equal(candidate, committed.blobId);
  const wrongSalt = await platform(`/api/participation/bulletin/commitments/${committed.commitment_id}/reveal`,
    { method: "POST", token: alice, body: { salt: sha256("other"), blob_id: candidate } });
  assert.equal((await wrongSalt.json()).error.code, "COMMITMENT_MISMATCH");
  const revealed = await (await platform(`/api/participation/bulletin/commitments/${committed.commitment_id}/reveal`,
    { method: "POST", token: alice, body: { salt: committed.salt, blob_id: candidate } })).json();
  assert.equal(revealed.revealed.blob_id, candidate);
  const forBlob = await (await platform(`/api/participation/bulletin/commitments?blob=${candidate}`)).json();
  assert.deepEqual(forBlob.commitments.map((entry) => entry.commitment_id), [committed.commitment_id]);
  const alices = await (await run(alice, scored, { input_blob_id: candidate })).json();
  assert.equal(alices.priority_at, committed.committed_at);
  const alicesRefutation = await (await run(alice, refutable, { input_blob_id: candidate })).json();
  // Equal scores: the holder is the earlier priority, Alice's commitment, though Bob ran first; and
  // the claim fell to Alice's committed counterexample.
  const tie = await (await platform(`/api/participation/bulletin/programs/${scored}`)).json();
  assert.equal(tie.program.best_run, alices.run_id);
  assert.notEqual(bobs.run_id, alices.run_id);
  const fallen = await (await platform(`/api/participation/bulletin/programs/${refutable}`)).json();
  assert.deepEqual([fallen.program.status, fallen.program.falsified_by], ["REFUTED", alicesRefutation.run_id]);
});

test("B25: the ledger hash-chains every event, signed heads pin it, and a rewrite shows", async () => {
  const alice = await cliLogin(42, "Alice");
  for (const title of ["one", "two", "three"]) {
    await platform("/api/participation/bulletin/threads", { method: "POST", token: alice,
      body: { topic: "PLATFORM", title, body: title, idempotency_key: "ledger-" + title } });
  }
  const page = await (await platform("/api/participation/bulletin/ledger")).json();
  assert.ok(page.entries.length >= 3);
  assert.deepEqual([page.ledger_version, page.genesis], [2, sha256("pvfast-bulletin-ledger/v2")]);
  let prev = page.genesis;
  for (const entry of page.entries) {
    assert.equal(entry.prev_hash, prev);
    prev = sha256(`${prev}\n${JSON.stringify(entry.event)}`);
    assert.equal(entry.event_hash, prev);
  }
  const signed = await (await checks("/api/checks/ledger-head")).json();
  assert.ok(verifies(signed));
  const head = JSON.parse(signed.attestation);
  assert.deepEqual([head.kind, head.ledger_version, head.sequence, head.event_hash], ["ledger_head", 2, page.head.sequence, prev]);
  // Someone changes a sealed event in the database: the chain no longer reproduces it.
  const first = page.entries[0];
  await env.DB.prepare("UPDATE bulletin_event SET created_at = created_at + 1 WHERE sequence = ?").bind(first.sequence).run();
  const after = await (await platform("/api/participation/bulletin/ledger")).json();
  const replayed = sha256(`${after.genesis}\n${JSON.stringify(after.entries[0].event)}`);
  assert.notEqual(replayed, after.entries[0].event_hash);
});

test("B26: a counterexample check on a graph record's thread is a claim, UNBROKEN until refuted", async () => {
  const alice = await cliLogin(42, "Alice");
  const campaign = "c".repeat(64);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) VALUES (1, ?, ?, ?, ?)")
      .bind("rgr1_claim", campaign, JSON.stringify({ record_id: "rgr1_claim", record_type: "LEAD" }), Date.now()),
    env.DB.prepare("INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, ?)")
      .bind(campaign, "d".repeat(64), 1, Date.now()),
  ]);
  await defaultGraphCampaign(env.DB, campaign);
  const source = await blob(alice, "def check(c):\n    return c['n'] * c['n'] == 2 * c['m'] * c['m'] and c['m'] > 0\n", "text/x-python");
  const created = await platform("/api/participation/bulletin/threads", { method: "POST", token: alice, body: {
    topic: "TARGET_RESEARCH", title: "sqrt 2 is irrational", body: "No candidate passes.", idempotency_key: "claim-thread",
    campaign_digest: campaign, graph_record_id: "rgr1_claim",
    parts: [{ kind: "check", name: "sqrt2.py", blob_id: source, goal: "counterexample" }] } });
  assert.equal(created.status, 201, await created.clone().text());
  const program = (await created.json()).programs[0].program_id;
  const claims = await (await platform("/api/participation/bulletin/programs?record=rgr1_claim")).json();
  assert.deepEqual(claims.programs.map((entry) => [entry.program_id, entry.status, entry.graph_record_id]), [[program, "UNBROKEN", "rgr1_claim"]]);
  await run(alice, program, { input_blob_id: await blob(alice, '{"n": 7, "m": 5}') });
  const still = await (await platform("/api/participation/bulletin/programs?record=rgr1_claim")).json();
  assert.deepEqual([still.programs[0].status, still.programs[0].runs], ["UNBROKEN", 1]);
});

const OTHER_KEY = "fedcba9876543210".repeat(4);
const keyed = (key, message) => createHmac("sha256", Buffer.from(key, "hex")).update(message).digest("hex");

test("B27: a label and a new id are keyed: without ACTOR_LABEL_KEY no one computes them, and nothing falls back", async () => {
  const key = env.ACTOR_LABEL_KEY;
  try {
    const alice = await cliLogin(42, "Alice");
    const label = (await identity(alice)).author;
    assert.equal(label, "participant_" + keyed(key, "pvfast-bulletin-actor/v2:42").slice(0, 12));
    const post = async () => (await platform("/api/participation/bulletin/threads", { method: "POST", token: alice,
      body: { topic: "PLATFORM", title: "Keyed", body: "The same thread twice.", idempotency_key: "keyed-thread" } })).json();
    const first = await post();
    assert.equal(first.author, label);
    // The same account, request and idempotency key under another key: another label, another id.
    for (const table of ["bulletin_event", "bulletin_post", "bulletin_thread", "participation_quota_charge", "participation_quota"]) {
      await env.DB.prepare(`DELETE FROM ${table}`).run();
    }
    env.ACTOR_LABEL_KEY = OTHER_KEY;
    const other = (await identity(alice)).author;
    assert.equal(other, "participant_" + keyed(OTHER_KEY, "pvfast-bulletin-actor/v2:42").slice(0, 12));
    assert.notEqual(other, label);
    const second = await post();
    assert.equal(second.author, other);
    assert.notEqual(second.thread_id, first.thread_id);
    assert.notEqual(second.posts[0].post_id, first.posts[0].post_id);
    // A run, a trial and a commitment refuse before they store or charge anything, and a revocation
    // before it revokes.
    const source = await blob(alice, DISTINCT, "text/x-python");
    const program = (await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }])).programs[0].program_id;
    const agent = agentKey();
    assert.equal((await register(alice, agent)).status, 201);
    const count = async (table) => (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first()).n;
    const before = await Promise.all(["bulletin_thread", "bulletin_blob", "participation_quota_charge"].map(count));
    // No key, or a malformed one: every route that needs a label refuses, and nothing is written.
    for (const missing of [undefined, "", "0123", "0123456789ABCDEF".repeat(4), "g".repeat(64)]) {
      env.ACTOR_LABEL_KEY = missing;
      const refused = await platform("/api/participation/bulletin/identity", { token: alice });
      assert.deepEqual([refused.status, (await refused.json()).error.code], [503, "LABEL_KEY_MISSING"]);
      const write = await platform("/api/participation/bulletin/threads", { method: "POST", token: alice,
        body: { topic: "PLATFORM", title: "Unkeyed", body: "Refused.", idempotency_key: "unkeyed-thread" } });
      assert.deepEqual([write.status, (await write.json()).error.code], [503, "LABEL_KEY_MISSING"]);
      assert.equal((await platform("/api/participation/bulletin/ledger")).status, 503);
      const refusals = [
        await run(alice, program, { input_text: JSON.stringify({ xs: [1, 2] }) }),
        await checks("/api/checks/try", { method: "POST", token: alice,
          body: { source: DISTINCT, entry: "check", input_text: JSON.stringify({ xs: [3] }) } }),
        await checks("/api/checks/commitments", { method: "POST", token: alice, body: { commitment: sha256("unkeyed") } }),
        await platform(`/api/participation/bulletin/keys/${agent.publicKey}/revoke`, { method: "POST", token: alice }),
      ];
      for (const refused of refusals) {
        assert.deepEqual([refused.status, (await refused.json()).error.code], [503, "LABEL_KEY_MISSING"]);
      }
    }
    assert.deepEqual(await Promise.all(["bulletin_thread", "bulletin_blob", "participation_quota_charge"].map(count)), before);
    const stored = await env.DB.prepare("SELECT revoked_at FROM bulletin_agent_key WHERE public_key = ?")
      .bind(agent.publicKey).first();
    assert.equal(stored.revoked_at, null);
  } finally {
    env.ACTOR_LABEL_KEY = key;
  }
});

test("B27: a statement signed under an earlier label keeps it, still reveals, and a key re-registers", async () => {
  const key = env.ACTOR_LABEL_KEY;
  try {
    const alice = await cliLogin(42, "Alice");
    const before = (await identity(alice)).author;
    const agent = agentKey();
    assert.equal((await register(alice, agent)).status, 201);
    const content = '{"n": 5}';
    const committed = await commit(alice, content);
    const source = await blob(alice, DISTINCT, "text/x-python");
    const program = (await publish(alice, [{ kind: "check", name: "distinct.py", blob_id: source }])).programs[0].program_id;
    const ran = await (await run(alice, program, { input_blob_id: await blob(alice, JSON.stringify({ xs: [1] })) })).json();
    env.ACTOR_LABEL_KEY = OTHER_KEY;
    const after = (await identity(alice)).author;
    assert.notEqual(after, before);
    // A retry of a statement recorded before the key changed answers from storage.
    const retried = [
      await platform(`/api/participation/bulletin/programs/${program}/runs`,
        { method: "POST", token: alice, body: { attestation: ran.attestation, signature: ran.signature } }),
      await platform("/api/participation/bulletin/commitments",
        { method: "POST", token: alice, body: { attestation: committed.attestation, signature: committed.signature } }),
    ];
    for (const response of retried) {
      assert.deepEqual([response.status, (await response.json()).idempotent_replay], [201, true]);
    }
    // The commitment and the run show the label their statements were signed for, and still verify.
    const detail = await (await platform(`/api/participation/bulletin/commitments/${committed.commitment_id}`)).json();
    assert.deepEqual([detail.author, JSON.parse(detail.attestation).author], [before, before]);
    const runView = (await (await platform(`/api/participation/bulletin/runs/${ran.run_id}`)).json()).run;
    assert.deepEqual([runView.author, JSON.parse(runView.attestation).author], [before, before]);
    assert.ok(verifies(runView));
    // The author still reveals: the commitment hashes the label it was made with.
    const candidate = await blob(alice, content);
    const revealed = await platform(`/api/participation/bulletin/commitments/${committed.commitment_id}/reveal`,
      { method: "POST", token: alice, body: { salt: committed.salt, blob_id: candidate } });
    assert.equal(revealed.status, 200, await revealed.clone().text());
    assert.equal((await revealed.json()).author, before);
    // The stored proof signs the earlier label, which would tie the key and its new label to the
    // account, so the view shows none; registering again renews it under the new label.
    const keyView = async () => {
      const view = await (await platform(`/api/participation/bulletin/keys/${agent.publicKey}`)).json();
      assert.equal(view.author, after);
      return view;
    };
    assert.equal((await keyView()).proof, null);
    assert.equal((await register(alice, agent)).status, 201);
    const renewed = await keyView();
    assert.ok(verifySignature(null, Buffer.from(`pvfast-agent-key/v1\n${agent.publicKey}\n${after}\n${renewed.proof.signed_at}`),
      createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: agent.publicKey }, format: "jwk" }), Buffer.from(renewed.proof.signature, "base64url")));
  } finally {
    env.ACTOR_LABEL_KEY = key;
  }
});

test("B28: 0072 ends the v1 chain, a v1 Worker cannot seal into it, and only a v2 head is signed", async () => {
  // The migration over a database holding a sealed v1 chain.
  const db = new LocalD1Database();
  const migration = async (name) => db.exec((await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"))
    .split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  await db.exec("CREATE TABLE bulletin_ledger (sequence INTEGER PRIMARY KEY, event_hash TEXT NOT NULL CHECK (length(event_hash) = 64), "
    + "prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64))");
  await db.prepare("INSERT INTO bulletin_ledger (sequence, event_hash, prev_hash) VALUES (1, ?, ?)").bind("a".repeat(64), "0".repeat(64)).run();
  await migration("0072_bulletin_ledger_v2.sql");
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM bulletin_ledger").first()).n, 0);
  // The v1 Worker's insert names no version: refused.
  await assert.rejects(db.prepare("INSERT INTO bulletin_ledger (sequence, event_hash, prev_hash) VALUES (1, ?, ?)")
    .bind("a".repeat(64), "0".repeat(64)).run(), /NOT NULL/);
  await assert.rejects(db.prepare("INSERT INTO bulletin_ledger (sequence, ledger_version, event_hash, prev_hash) VALUES (1, 1, ?, ?)")
    .bind("a".repeat(64), "0".repeat(64)).run(), /CHECK/);

  // The chain seals again from the v2 genesis under the new labels, and every hash recomputes.
  const alice = await cliLogin(42, "Alice");
  await platform("/api/participation/bulletin/threads", { method: "POST", token: alice,
    body: { topic: "PLATFORM", title: "v2", body: "Sealed under v2.", idempotency_key: "ledger-v2" } });
  const label = (await identity(alice)).author;
  const page = await (await platform("/api/participation/bulletin/ledger")).json();
  assert.equal(page.entries[0].prev_hash, sha256("pvfast-bulletin-ledger/v2"));
  assert.equal(page.entries[0].event[5], label);
  assert.equal(page.entries[0].event_hash, sha256(`${page.genesis}\n${JSON.stringify(page.entries[0].event)}`));
  assert.deepEqual((await env.DB.prepare("SELECT DISTINCT ledger_version FROM bulletin_ledger").all()).results.map((row) => row.ledger_version), [2]);

  // A platform that answers with any other version gets no signature.
  for (const version of [undefined, 1, "2"]) {
    const stale = { ...checksEnv, PLATFORM: { fetch: async () => Response.json({ schema_version: 1,
      ...(version === undefined ? {} : { ledger_version: version }), genesis: "0".repeat(64),
      head: { sequence: 1, event_hash: "a".repeat(64) } }) } };
    const refused = await handleRequest(request("/api/checks/ledger-head"), stale, wasm);
    assert.deepEqual([refused.status, (await refused.json()).error.code], [502, "PLATFORM_UNAVAILABLE"]);
  }
});
