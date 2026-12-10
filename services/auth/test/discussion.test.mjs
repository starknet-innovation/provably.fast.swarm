// Discussion as graph nodes (internal #349): the Worker writes DISCUSSION_* records
// from D1, the Python validator accepts what it writes, the body never leaves
// D1, and hidden or erased content reads as WITHHELD without the graph moving.
// Runs the real Worker over local D1 with every migration applied.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdir, readFile } from "node:fs/promises";
import { beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";
import { publicActor } from "../src/bulletin.ts";
import { researchRecordId } from "../src/graph-record.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign } from "./leads.mjs";

const origin = "http://127.0.0.1:8996";
const token = "fixture-maintainer-secret-0000000000000000";
const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
const fixturePath = `${labRoot}tests/fixtures/research-graph-v2.jsonl`;
// The fixture up to its v2 LEAD: a v1 lead, seed, intervention, SOURCE,
// memory capsule and lead, all valid under the demo campaign.
const prefix = (await readFile(fixturePath, "utf8")).trim().split("\n").slice(0, 6).map((line) => JSON.parse(line));
const [, , , source, , lead] = prefix;
const campaign = lead.campaign_digest;
// A distinctive body marker: it must never reach the graph or any projection.
const MARKER = "ZEBRA-MARKER-349-body-text";
const thread = `bt1_${"1".repeat(24)}`;
const posts = { opening: `bp1_${"a".repeat(24)}`, plain: `bp1_${"b".repeat(24)}`, citing: `bp1_${"c".repeat(24)}` };
const agent = `agt_${"e".repeat(32)}`;

let env;

async function freshDatabase() {
  const database = new LocalD1Database();
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter((n) => n.endsWith(".sql")).sort()) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await database.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  return database;
}

const reference = (record) => ({ kind: "reference", target: { kind: "graph_record", campaign_digest: campaign, record_id: record.record_id } });

async function insertPost(id, { parent = null, subject = "101", parts = [], sequence, agentId = null, model = null, threadId = thread }) {
  await env.DB.prepare(
    "INSERT INTO bulletin_post (id, thread_id, parent_post_id, author_user_id, author_subject, agent_instance_id, "
    + "agent_label, model_label, body, parts_json, idempotency_key, request_digest, identity_digest_version, "
    + "moderation, sequence, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 2, 'VISIBLE', ?, 0)",
  ).bind(id, threadId, parent, `user-${subject}`, subject, agentId, null, model,
    `${MARKER} in ${id}`, JSON.stringify(parts), `key-${id}`, "0".repeat(64), sequence).run();
}

async function insertThread(id, { topic = "TARGET_RESEARCH", pinned = lead.record_id, sequence = 1 } = {}) {
  await env.DB.prepare(
    "INSERT INTO bulletin_thread (id, topic, campaign_digest, graph_record_id, title, author_user_id, author_subject, "
    + "post_count, sequence, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'user-101', '101', 1, ?, 0, 0)",
  ).bind(id, topic, pinned === null ? null : campaign, pinned, `${MARKER} title`, sequence).run();
}

beforeEach(async () => {
  env = {
    DB: await freshDatabase(), AUTH_ENV: "development", AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    PARTICIPATION_PUBLISH_SECRET: token, MAINTAINER_GITHUB_SUBJECT: "100",
    ASSETS: { fetch: async () => new Response("not used") },
  };
  for (const [index, record] of prefix.entries()) {
    await env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
      + "VALUES (?, ?, 'proposal', ?, ?, ?, 0)",
    ).bind(index + 1, record.record_id, `p-${index}`, campaign, JSON.stringify(record)).run();
  }
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, 0)",
  ).bind(campaign, "b".repeat(64), prefix.length).run();
  await defaultGraphCampaign(env.DB, campaign);
  // A research thread pinned to the lead; a plain reply by an agent; and a
  // reply to that reply citing the SOURCE and the lead.
  await insertThread(thread);
  await insertPost(posts.opening, { sequence: 1 });
  await insertPost(posts.plain, { parent: posts.opening, subject: "102", sequence: 2, agentId: agent, model: "fixture-model 1.0" });
  await insertPost(posts.citing, { parent: posts.plain, subject: "103", sequence: 3, parts: [reference(source), reference(lead)] });
  await env.DB.prepare(
    "INSERT INTO bulletin_outcome (id, thread_id, work_state, release_id, summary, credit_json, evidence_json, created_at, updated_at) "
    + "VALUES (?, ?, 'RELEASED', NULL, ?, ?, '[]', 0, 0)",
  ).bind(`bo1_${"d".repeat(24)}`, thread, `${MARKER} outcome`, JSON.stringify([
    { role: "helper", subject: "102" }, { role: "tester", subject: "103" },
  ])).run();
});

function call(path, { method = "GET", body, maintainer = true } = {}) {
  return worker.fetch(new Request(`${origin}${path}`, {
    method,
    headers: { ...(maintainer ? { "X-Maintainer-Token": token } : {}),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }), env);
}

async function snapshot() {
  return env.DB.prepare("SELECT snapshot_id, sequence FROM publication_state").first();
}

async function discussion(kind, id, records = null) {
  const head = await snapshot();
  return call("/api/participation/admin/discussion", { method: "POST", body: {
    campaign_digest: campaign, expected_snapshot_id: head.snapshot_id, kind, id, records } });
}

async function preview(kind, id) {
  const response = await discussion(kind, id);
  assert.equal(response.status, 200, await response.clone().text());
  return (await response.json()).records;
}

async function admit(kind, id) {
  const records = await preview(kind, id);
  const response = await discussion(kind, id, records);
  assert.equal(response.status, 200, await response.clone().text());
  return records;
}

async function refusal(response) {
  return { status: response.status, code: (await response.json()).error?.code };
}

async function publishedRecords() {
  const { results } = await env.DB.prepare("SELECT record_json FROM published_graph_record ORDER BY sequence").all();
  return results.map((row) => JSON.parse(row.record_json));
}

function python(script, input) {
  return JSON.parse(execFileSync("python3", ["-I", "-S", "-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
${script}
`, labRoot], { input: JSON.stringify(input), encoding: "utf8" }));
}

async function graphPage() {
  const response = await call("/api/participation/graph?cursor=0&limit=100", { maintainer: false });
  assert.equal(response.status, 200);
  return response.json();
}

test("the Worker writes thread, lazy reply, cited reply and outcome nodes the validator accepts", async () => {
  const candidates = await (await call("/api/participation/admin/export?kind=discussion&cursor=0")).json();
  // The plain reply cites nothing, so it is not a candidate of its own.
  assert.deepEqual(candidates.rows.map((row) => [row.kind, row.id]),
    [["DISCUSSION_THREAD", thread], ["DISCUSSION_REPLY", posts.citing]]);
  const [threadNode] = await admit("DISCUSSION_THREAD", thread);
  assert.deepEqual(threadNode.parents, [{ edge_type: "DISCUSSES", record_id: lead.record_id, note: null }]);
  assert.equal(threadNode.author.contributor, "github-101");
  assert.equal(threadNode.author.role, "HUMAN");

  const [plain, citing] = await admit("DISCUSSION_REPLY", posts.citing);
  // The reply-to parent became a node first, so DERIVED_FROM points backward.
  assert.equal(plain.payload.post_id, posts.plain);
  assert.ok(plain.sequence < citing.sequence);
  assert.deepEqual(plain.author, { contributor: "github-102", role: "OPEN_EXPLORER", provenance: {
    instance_id: agent, agent: null, model: null, harness: null } });
  assert.deepEqual(citing.parents, [
    { edge_type: "DISCUSSES", record_id: threadNode.record_id, note: null },
    { edge_type: "DERIVED_FROM", record_id: plain.record_id, note: null },
    { edge_type: "INFORMED_BY", record_id: source.record_id, note: null },
    { edge_type: "DERIVED_FROM", record_id: lead.record_id, note: null },
  ]);

  const outcomes = await (await call("/api/participation/admin/export?kind=discussion-outcome&cursor=0")).json();
  assert.deepEqual(outcomes.rows.map((row) => [row.kind, row.id]), [["DISCUSSION_OUTCOME", thread]]);
  const [outcome] = await admit("DISCUSSION_OUTCOME", thread);
  assert.equal(outcome.author.contributor, "github-100");
  assert.deepEqual(outcome.payload.credit, [
    { role: "HELPER", contributor: "github-102" }, { role: "TESTER", contributor: "github-103" }]);

  // Nothing is left waiting, and replaying any admission is refused.
  assert.deepEqual((await (await call("/api/participation/admin/export?kind=discussion&cursor=0")).json()).rows, []);
  assert.deepEqual((await (await call("/api/participation/admin/export?kind=discussion-outcome&cursor=0")).json()).rows, []);
  for (const [kind, id] of [["DISCUSSION_THREAD", thread], ["DISCUSSION_REPLY", posts.citing],
    ["DISCUSSION_REPLY", posts.plain], ["DISCUSSION_OUTCOME", thread]]) {
    assert.deepEqual(await refusal(await discussion(kind, id)), { status: 409, code: "DISCUSSION_EXISTS" });
  }

  // Parity: the Python graph validator accepts every record the Worker wrote,
  // and computes the same body_digest from the same retained content.
  const records = await publishedRecords();
  const opening = await env.DB.prepare("SELECT body, parts_json FROM bulletin_post WHERE id = ?").bind(posts.opening).first();
  const verdict = python(`
from pathlib import Path
from pvfast_lab.core import load_json, load_results, validate_campaign
from pvfast_lab.research_graph import validate_research_graph, discussion_body_digest, site_research_graph
from pvfast_lab.attribution import graph_activity
data = json.loads(sys.stdin.read())
root = Path(sys.argv[1])
campaign = validate_campaign(load_json(root / "campaigns/stwo-simd-kernel-v1/campaign.json"))
results = load_results(root / "artifacts/demo/results.jsonl")
validated = validate_research_graph(data["records"], campaign, results)
print(json.dumps({"count": len(validated), "digest": discussion_body_digest(data["content"]),
                  "projection": site_research_graph(validated, evidence_class="RETAINED_RESEARCH_GRAPH"),
                  "activity": graph_activity(validated)}))
`, { records, content: { kind: "DISCUSSION_THREAD", thread_id: thread, post_id: posts.opening,
    title: `${MARKER} title`, body: opening.body, parts_json: opening.parts_json } });
  assert.equal(verdict.count, prefix.length + 4);
  assert.equal(verdict.digest, threadNode.payload.body_digest);
  // The body text never appears in the graph, the graph route, the site
  // projection or the activity roll-up.
  const page = await graphPage();
  for (const surface of [records, page, verdict.projection, verdict.activity, candidates, outcomes]) {
    assert.ok(!JSON.stringify(surface).includes(MARKER), "post content left D1");
  }
  assert.deepEqual(page.discussion_content, Object.fromEntries(
    [threadNode, plain, citing, outcome].map((record) => [record.record_id, "AVAILABLE"])));
  // The thread names its own node beside the record it discusses.
  const summary = await (await call(`/api/participation/bulletin/threads/${thread}`, { maintainer: false })).json();
  assert.equal(summary.discussion_record_id, threadNode.record_id);
  assert.equal(summary.graph_record_id, lead.record_id);
});

async function withheldWithoutTheGraphMoving() {
  const [threadNode] = await admit("DISCUSSION_THREAD", thread);
  const [plain, citing] = await admit("DISCUSSION_REPLY", posts.citing);
  const [outcome] = await admit("DISCUSSION_OUTCOME", thread);
  const before = { records: await publishedRecords(), head: await snapshot() };
  const states = async () => (await graphPage()).discussion_content;

  // Moderation hides the cited reply.
  const hidden = await call("/api/participation/admin/bulletin/moderate", { method: "POST",
    body: { kind: "post", id: posts.citing, hidden: true } });
  assert.equal(hidden.status, 200);
  // Erasure blanks the plain reply's body in D1.
  await env.DB.prepare("UPDATE bulletin_post SET body = '' WHERE id = ?").bind(posts.plain).run();
  // A later outcome edit overwrites the content the first outcome node hashed.
  await env.DB.prepare("UPDATE bulletin_outcome SET summary = 'Revised.' WHERE thread_id = ?").bind(thread).run();
  assert.deepEqual(await states(), {
    [threadNode.record_id]: "AVAILABLE", [plain.record_id]: "WITHHELD",
    [citing.record_id]: "WITHHELD", [outcome.record_id]: "WITHHELD" });
  assert.deepEqual({ records: await publishedRecords(), head: await snapshot() }, before);
  // The revised outcome is new content, so it can become a node of its own.
  const [revised] = await admit("DISCUSSION_OUTCOME", thread);
  assert.notEqual(revised.payload.body_digest, outcome.payload.body_digest);
  assert.equal((await states())[revised.record_id], "AVAILABLE");

  // Hiding the thread withholds every node in it; unhiding restores what
  // still matches its digest.
  await call("/api/participation/admin/bulletin/moderate", { method: "POST", body: { kind: "thread", id: thread, hidden: true } });
  assert.ok(Object.values(await states()).every((state) => state === "WITHHELD"));
  await call("/api/participation/admin/bulletin/moderate", { method: "POST", body: { kind: "thread", id: thread, hidden: false } });
  assert.equal((await states())[threadNode.record_id], "AVAILABLE");
  // Deleting the post row outright is erasure too.
  await env.DB.prepare("DELETE FROM bulletin_post WHERE id = ?").bind(posts.citing).run();
  assert.equal((await states())[citing.record_id], "WITHHELD");
  // A discussion record with no link row (here the fixture's hand-made
  // thread, published around the admission route) is never available.
  const unlinked = JSON.parse((await readFile(fixturePath, "utf8")).trim().split("\n")[6]);
  const sequence = (await snapshot()).sequence + 1;
  await env.DB.prepare(
    "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) VALUES (?, ?, ?, ?, 0)",
  ).bind(sequence, unlinked.record_id, campaign, JSON.stringify(unlinked)).run();
  await env.DB.prepare("UPDATE publication_state SET sequence = ?").bind(sequence).run();
  const page = await graphPage();
  assert.equal(page.discussion_content[unlinked.record_id], "WITHHELD");
  assert.equal(Object.keys(page.discussion_content).length, 6);
}
test("hiding, erasing or editing content leaves the graph unchanged and shows WITHHELD", withheldWithoutTheGraphMoving);
// The Worker keeps graph pages by snapshot (worker.ts, snapshotCached): moderation moves no
// snapshot, so the same pages come from the cache and must still say what is withheld now.
test("a cached graph page still shows what is withheld now", async () => {
  const stored = new Map(); let hits = 0;
  globalThis.caches = { default: {
    async match(key) { const hit = stored.get(key.url); if (hit) hits += 1; return hit?.clone(); },
    async put(key, response) { stored.set(key.url, response); },
  } };
  try {
    await withheldWithoutTheGraphMoving();
    assert.ok(hits > 0, "the moderation checks read cached graph pages");
  } finally { delete globalThis.caches; }
});

test("a body_digest or record that does not match the retained content is refused", async () => {
  await admit("DISCUSSION_THREAD", thread);
  const head = await snapshot();
  const records = await preview("DISCUSSION_REPLY", posts.citing);
  const forged = structuredClone(records);
  forged[1].payload.body_digest = "f".repeat(64);
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing, forged)),
    { status: 409, code: "BODY_DIGEST_MISMATCH" });
  // Content edited between preview and admission no longer matches either.
  await env.DB.prepare("UPDATE bulletin_post SET body = 'edited' WHERE id = ?").bind(posts.plain).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing, records)),
    { status: 409, code: "BODY_DIGEST_MISMATCH" });
  await env.DB.prepare("UPDATE bulletin_post SET body = ? WHERE id = ?").bind(`${MARKER} in ${posts.plain}`, posts.plain).run();
  // The caller cannot choose the author, parents or credit: any other change
  // changes the identity the Worker rebuilds.
  for (const mutate of [
    (copy) => { copy[1].author.contributor = "github-999"; },
    (copy) => { copy[1].parents.pop(); },
    (copy) => { copy.pop(); },
  ]) {
    const tampered = structuredClone(records);
    mutate(tampered);
    assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing, tampered)),
      { status: 409, code: "DISCUSSION_RECORD_MISMATCH" });
  }
  // A preview older than its window is stale, never re-stamped.
  const stale = structuredClone(records).map((record) => ({ ...record, admitted_at: "2026-01-01T00:00:00.000Z" }));
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing, stale)),
    { status: 409, code: "DISCUSSION_PREVIEW_STALE" });
  assert.deepEqual(await snapshot(), head, "nothing was published");
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM discussion_graph_record").first()).n, 1);
});

test("outcome credit naming a non-participant is refused, in D1 and in the graph", async () => {
  await admit("DISCUSSION_THREAD", thread);
  // The bulletin's own rule: credit only someone who posted or volunteered.
  const outcome = await call("/api/participation/admin/bulletin/outcome", { method: "POST",
    body: { thread_id: thread, work_state: "RELEASED", summary: "Done.", credit: [{ role: "helper", subject: "999" }] } });
  assert.equal(outcome.status, 400);
  // A stored subject that is no participant never becomes credit.
  await env.DB.prepare("UPDATE bulletin_outcome SET credit_json = ? WHERE thread_id = ?")
    .bind(JSON.stringify([{ role: "helper", subject: "999" }]), thread).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_OUTCOME", thread)),
    { status: 409, code: "CREDIT_NOT_PARTICIPANT" });
  // Credit stored as a label, before migration 0072, names nobody the Worker can resolve.
  await env.DB.prepare("UPDATE bulletin_outcome SET credit_json = ? WHERE thread_id = ?")
    .bind(JSON.stringify([{ role: "helper", actor: await publicActor(env, "102") }]), thread).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_OUTCOME", thread)),
    { status: 503, code: "STORED_DATA_INVALID" });
  for (const credit of [[{ role: "reviewer", subject: "102" }], [{ role: "constructor", subject: "102" }],
    [{ role: "helper", subject: "102" }, { role: "helper", subject: "102" }]]) {
    await env.DB.prepare("UPDATE bulletin_outcome SET credit_json = ? WHERE thread_id = ?").bind(JSON.stringify(credit), thread).run();
    assert.deepEqual(await refusal(await discussion("DISCUSSION_OUTCOME", thread)), { status: 409, code: "CREDIT_INVALID" });
  }
  // Without a configured maintainer identity the outcome has no author.
  await env.DB.prepare("UPDATE bulletin_outcome SET credit_json = '[]' WHERE thread_id = ?").bind(thread).run();
  delete env.MAINTAINER_GITHUB_SUBJECT;
  assert.deepEqual(await refusal(await discussion("DISCUSSION_OUTCOME", thread)),
    { status: 409, code: "MAINTAINER_IDENTITY_REQUIRED" });
});

test("citations and admission state fail closed", async () => {
  // A reply needs its thread's node first.
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing)),
    { status: 409, code: "DISCUSSION_THREAD_REQUIRED" });
  await admit("DISCUSSION_THREAD", thread);
  // A reply citing a record that is not (yet) published in this graph, a
  // record of another campaign, or another discussion thread is refused.
  const [threadNode] = await publishedRecords().then((all) => all.slice(-1));
  for (const [index, target] of [
    { kind: "graph_record", campaign_digest: campaign, record_id: `rgr1_${"9".repeat(64)}` },
    { kind: "graph_record", campaign_digest: "c".repeat(64), record_id: lead.record_id },
    { kind: "graph_record", campaign_digest: campaign, record_id: threadNode.record_id },
  ].entries()) {
    const id = `bp1_${String(index).repeat(24)}`;
    await insertPost(id, { parent: posts.opening, sequence: 10 + index, parts: [{ kind: "reference", target }] });
    assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", id)), { status: 409, code: "CITATION_INVALID" });
  }
  // A reply that cites nothing is not a node of its own, and the opening post
  // is the thread.
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.plain)),
    { status: 409, code: "DISCUSSION_NOT_CITING" });
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.opening)),
    { status: 409, code: "DISCUSSION_KIND_MISMATCH" });
  // A hidden ancestor stops the lazy chain rather than publishing it.
  await env.DB.prepare("UPDATE bulletin_post SET moderation = 'HIDDEN' WHERE id = ?").bind(posts.plain).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing)),
    { status: 409, code: "DISCUSSION_NOT_VISIBLE" });
  // Platform threads have no campaign identity; hidden threads are not written.
  const platform = `bt1_${"2".repeat(24)}`;
  await insertThread(platform, { topic: "PLATFORM", pinned: null, sequence: 2 });
  await insertPost(`bp1_${"f".repeat(24)}`, { threadId: platform, sequence: 20 });
  assert.deepEqual(await refusal(await discussion("DISCUSSION_THREAD", platform)),
    { status: 409, code: "DISCUSSION_TOPIC_UNSUPPORTED" });
  const hiddenThread = `bt1_${"3".repeat(24)}`;
  await insertThread(hiddenThread, { pinned: null, sequence: 3 });
  await insertPost(`bp1_${"9".repeat(24)}`, { threadId: hiddenThread, sequence: 21 });
  await env.DB.prepare("UPDATE bulletin_thread SET moderation = 'HIDDEN' WHERE id = ?").bind(hiddenThread).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_THREAD", hiddenThread)),
    { status: 409, code: "DISCUSSION_NOT_VISIBLE" });
});

test("the admission route takes only ids, at the current snapshot, from the maintainer", async () => {
  const head = await snapshot();
  const body = { campaign_digest: campaign, expected_snapshot_id: head.snapshot_id, kind: "DISCUSSION_THREAD", id: thread, records: null };
  assert.equal((await call("/api/participation/admin/discussion", { method: "POST", body, maintainer: false })).status, 401);
  for (const invalid of [{ ...body, author: { contributor: "github-1" } }, { ...body, body_digest: "0".repeat(64) },
    { ...body, kind: "LEAD" }, { ...body, id: posts.opening }, { ...body, records: [] }]) {
    assert.deepEqual(await refusal(await call("/api/participation/admin/discussion", { method: "POST", body: invalid })),
      { status: 400, code: "REQUEST_INVALID" });
  }
  assert.deepEqual(await refusal(await call("/api/participation/admin/discussion", { method: "POST",
    body: { ...body, expected_snapshot_id: "c".repeat(64) } })), { status: 409, code: "SNAPSHOT_STALE" });
  assert.deepEqual(await refusal(await call("/api/participation/admin/discussion", { method: "POST",
    body: { ...body, campaign_digest: "c".repeat(64) } })), { status: 409, code: "CAMPAIGN_UNKNOWN" });
  // Registered, but with no graph yet: a discussion node joins an existing one (internal #461).
  await env.DB.prepare("INSERT INTO research_graph_campaign VALUES (?, 0, 0)").bind("c".repeat(64)).run();
  assert.deepEqual(await refusal(await call("/api/participation/admin/discussion", { method: "POST",
    body: { ...body, campaign_digest: "c".repeat(64) } })), { status: 409, code: "CAMPAIGN_UNKNOWN" });
  // A preview writes nothing.
  await preview("DISCUSSION_THREAD", thread);
  assert.deepEqual(await snapshot(), head);
  // Two admissions from one preview: the second sees the moved snapshot.
  const records = await preview("DISCUSSION_THREAD", thread);
  const first = await call("/api/participation/admin/discussion", { method: "POST", body: { ...body, records } });
  assert.equal(first.status, 200);
  assert.deepEqual(await refusal(await call("/api/participation/admin/discussion", { method: "POST", body: { ...body, records } })),
    { status: 409, code: "SNAPSHOT_STALE" });
  // The link rows are append-only.
  await assert.rejects(env.DB.prepare("UPDATE discussion_graph_record SET body_digest = ?").bind("0".repeat(64)).run(), /immutable/);
  await assert.rejects(env.DB.prepare("DELETE FROM discussion_graph_record").run(), /immutable/);
});

test("a label with a host path is not published, and corrupt storage is not a refusal", async () => {
  await admit("DISCUSSION_THREAD", thread);
  const id = `bp1_${"7".repeat(24)}`;
  await insertPost(id, { parent: posts.opening, sequence: 30, agentId: agent, model: "built in /opt/build/x",
    parts: [reference(lead)] });
  await env.DB.prepare("UPDATE bulletin_post SET agent_label = '!not a label' WHERE id = ?").bind(id).run();
  const [record] = await admit("DISCUSSION_REPLY", id);
  assert.deepEqual(record.author.provenance, { instance_id: agent, agent: null, model: null, harness: null });
  const count = python(`
from pathlib import Path
from pvfast_lab.core import load_json, load_results, validate_campaign
from pvfast_lab.research_graph import validate_research_graph
root = Path(sys.argv[1])
campaign = validate_campaign(load_json(root / "campaigns/stwo-simd-kernel-v1/campaign.json"))
results = load_results(root / "artifacts/demo/results.jsonl")
print(len(validate_research_graph(json.loads(sys.stdin.read()), campaign, results)))
`, await publishedRecords());
  assert.equal(count, prefix.length + 2);
  // Unparseable stored parts are a storage fault (503), never a decision.
  const broken = `bp1_${"8".repeat(24)}`;
  await insertPost(broken, { parent: posts.opening, sequence: 31 });
  await env.DB.prepare("UPDATE bulletin_post SET parts_json = '{' WHERE id = ?").bind(broken).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", broken)), { status: 503, code: "STORED_DATA_INVALID" });
});

// An expired MEMORY_CAPSULE published after the fixture prefix, built by the
// Python research core so the graph stays valid.
async function publishExpiredMemory() {
  const memory = python(`
from pathlib import Path
from pvfast_lab.core import load_json, validate_campaign
from pvfast_lab.research_graph import make_research_record
root = Path(sys.argv[1])
template = json.loads(sys.stdin.read())
record = make_research_record(
    campaign=validate_campaign(load_json(root / "campaigns/stwo-simd-kernel-v1/campaign.json")),
    sequence=6, created_at="2026-08-29T14:00:00Z", record_type="MEMORY_CAPSULE",
    title=template["title"], summary=template["summary"], author=template["author"],
    visibility="CAMPAIGN", island_id=None, parents=[], evidence_refs=template["evidence_refs"],
    payload={**template["payload"], "expires_at": "2026-09-15T00:00:00Z"}, schema_version=2,
    biomes=template["biomes"])
print(json.dumps(record))
`, prefix[4]);
  await env.DB.prepare(
    "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) VALUES (7, ?, ?, ?, 0)",
  ).bind(memory.record_id, campaign, JSON.stringify(memory)).run();
  await env.DB.prepare("UPDATE publication_state SET sequence = 7").run();
  return memory;
}

function validCount(records) {
  return python(`
from pathlib import Path
from pvfast_lab.core import load_json, load_results, validate_campaign
from pvfast_lab.research_graph import validate_research_graph
root = Path(sys.argv[1])
campaign = validate_campaign(load_json(root / "campaigns/stwo-simd-kernel-v1/campaign.json"))
results = load_results(root / "artifacts/demo/results.jsonl")
print(len(validate_research_graph(json.loads(sys.stdin.read()), campaign, results)))
`, records);
}

test("a lazily written ancestor drops citations that cannot be edges instead of blocking its replies (internal #349 review)", async () => {
  const memory = await publishExpiredMemory();
  const [threadNode] = await admit("DISCUSSION_THREAD", thread);
  // Stored before the write-time rule, or no longer valid: a thread node,
  // another campaign, an unpublished record and an expired memory, beside one
  // citation that is fine.
  await env.DB.prepare("UPDATE bulletin_post SET parts_json = ? WHERE id = ?").bind(JSON.stringify([
    reference(threadNode), { kind: "reference", target: { kind: "graph_record", campaign_digest: "c".repeat(64), record_id: lead.record_id } },
    reference({ record_id: `rgr1_${"9".repeat(64)}` }), reference(memory), reference(lead),
  ]), posts.plain).run();
  const [plain, citing] = await admit("DISCUSSION_REPLY", posts.citing);
  assert.deepEqual(plain.parents, [
    { edge_type: "DISCUSSES", record_id: threadNode.record_id, note: null },
    { edge_type: "DERIVED_FROM", record_id: lead.record_id, note: null },
  ]);
  assert.equal(citing.parents[1].record_id, plain.record_id);
  // An ancestor with unreadable parts is written without citations.
  const broken = `bp1_${"5".repeat(24)}`;
  const below = `bp1_${"6".repeat(24)}`;
  await insertPost(broken, { parent: posts.opening, sequence: 40 });
  await env.DB.prepare("UPDATE bulletin_post SET parts_json = '{' WHERE id = ?").bind(broken).run();
  await insertPost(below, { parent: broken, sequence: 41, parts: [reference(lead)] });
  const [brokenNode] = await admit("DISCUSSION_REPLY", below);
  assert.deepEqual(brokenNode.parents, [{ edge_type: "DISCUSSES", record_id: threadNode.record_id, note: null }]);
  assert.equal(validCount(await publishedRecords()), prefix.length + 6);
});

test("the reply being admitted still refuses a citation that cannot be an edge (internal #349 review)", async () => {
  const memory = await publishExpiredMemory();
  await admit("DISCUSSION_THREAD", thread);
  await env.DB.prepare("UPDATE bulletin_post SET parts_json = ? WHERE id = ?")
    .bind(JSON.stringify([reference(memory)]), posts.citing).run();
  assert.deepEqual(await refusal(await discussion("DISCUSSION_REPLY", posts.citing)),
    { status: 409, code: "CITATION_INVALID" });
});

test("a thread pinned to a discussion node before the write-time rule is still admitted (internal #349 review)", async () => {
  const [threadNode] = await admit("DISCUSSION_THREAD", thread);
  const legacy = `bt1_${"4".repeat(24)}`;
  await insertThread(legacy, { pinned: threadNode.record_id, sequence: 4 });
  await insertPost(`bp1_${"4".repeat(24)}`, { threadId: legacy, sequence: 50 });
  const [node] = await admit("DISCUSSION_THREAD", legacy);
  assert.deepEqual(node.parents, []);
  assert.equal(validCount(await publishedRecords()), prefix.length + 2);
});

test("one corrupt post is reported by the export, never fails it (internal #349 review)", async () => {
  const broken = `bp1_${"5".repeat(24)}`;
  await insertPost(broken, { parent: posts.opening, sequence: 40 });
  await env.DB.prepare("UPDATE bulletin_post SET parts_json = '{' WHERE id = ?").bind(broken).run();
  const response = await call("/api/participation/admin/export?kind=discussion&cursor=0");
  assert.equal(response.status, 200, await response.clone().text());
  const page = await response.json();
  assert.deepEqual(page.rows.map((row) => [row.kind, row.id]),
    [["DISCUSSION_THREAD", thread], ["DISCUSSION_REPLY", posts.citing]]);
  assert.deepEqual(page.corrupt, [{ sequence: 40, id: broken, reason: "STORED_DATA_INVALID" }]);
});

// The preview's records restamped as a caller could, with a matching identity.
async function restamped(records, stamp) {
  const [record] = structuredClone(records);
  Object.assign(record, { created_at: stamp, admitted_at: stamp });
  record.record_id = await researchRecordId(record);
  return [record];
}

test("an admission stamp must be canonical ISO and not before the graph head (internal #349 review)", async () => {
  // A Date.parse-able stamp the Python validator refuses would poison the
  // hosted graph and halt every later admission.
  const nonIso = await restamped(await preview("DISCUSSION_THREAD", thread),
    new Date(Date.now() - 2000).toUTCString());
  assert.deepEqual(await refusal(await discussion("DISCUSSION_THREAD", thread, nonIso)),
    { status: 409, code: "DISCUSSION_PREVIEW_STALE" });
  const [head] = await admit("DISCUSSION_THREAD", thread);
  const other = `bt1_${"4".repeat(24)}`;
  await insertThread(other, { pinned: null, sequence: 4 });
  await insertPost(`bp1_${"4".repeat(24)}`, { threadId: other, sequence: 50 });
  const backdated = await restamped(await preview("DISCUSSION_THREAD", other),
    new Date(Date.parse(head.admitted_at) - 2000).toISOString());
  assert.deepEqual(await refusal(await discussion("DISCUSSION_THREAD", other, backdated)),
    { status: 409, code: "DISCUSSION_PREVIEW_STALE" });
  assert.equal(validCount(await publishedRecords()), prefix.length + 1);
});

test("self-reported agent and model labels never reach a discussion node (internal #349 review)", async () => {
  // Labels are free participant text, and the graph cannot erase them later.
  const LABEL = "Jane Doe lives at 12 Elm Street";
  await env.DB.prepare("UPDATE bulletin_post SET model_label = ?, agent_label = ? WHERE id IN (?, ?)")
    .bind(LABEL, LABEL, posts.opening, posts.plain).run();
  const exports = [await (await call("/api/participation/admin/export?kind=discussion&cursor=0")).json()];
  const previews = [await preview("DISCUSSION_THREAD", thread)];
  const [threadNode] = await admit("DISCUSSION_THREAD", thread);
  previews.push(await preview("DISCUSSION_REPLY", posts.citing));
  const [plain] = await admit("DISCUSSION_REPLY", posts.citing);
  // Only the server-derived instance stays; the role is still derived.
  assert.deepEqual(threadNode.author.provenance, { instance_id: null, agent: null, model: null, harness: null });
  assert.equal(threadNode.author.role, "OPEN_EXPLORER");
  assert.deepEqual(plain.author.provenance, { instance_id: agent, agent: null, model: null, harness: null });
  const projection = python(`
from pvfast_lab.research_graph import site_research_graph
print(json.dumps(site_research_graph(json.loads(sys.stdin.read()), evidence_class="RETAINED_RESEARCH_GRAPH")))
`, await publishedRecords());
  const before = await graphPage();
  await call("/api/participation/admin/bulletin/moderate", { method: "POST", body: { kind: "post", id: posts.plain, hidden: true } });
  const after = await graphPage();
  for (const surface of [await publishedRecords(), before, after, projection, exports, previews]) {
    assert.ok(!JSON.stringify(surface).includes(LABEL), "a self-reported label left D1");
  }
});
