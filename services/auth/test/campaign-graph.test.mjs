// Research graphs keyed by campaign (internal #461, migration 0034). Challenge 1's
// graph reads byte-identically across the migration; a second registered
// campaign publishes its own contiguous sequence and snapshot chain; claims
// and proposals name a registered campaign and that campaign's head; people
// and profiles count every registered graph.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import worker from "../src/worker.ts";
import { agentInstanceId, createClaim } from "../src/participation.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign, registerGraphCampaign } from "./leads.mjs";

const origin = "http://127.0.0.1:8996";
const serviceRoot = fileURLToPath(new URL("../", import.meta.url));
const fixture = (await readFile(fileURLToPath(new URL(
  "../../../research/discovery/tests/fixtures/research-graph-v2.jsonl", import.meta.url)), "utf8"))
  .trim().split("\n").map((line) => JSON.parse(line));
const C1 = fixture[0].campaign_digest;
const C2 = "c2".repeat(32);
const SECRET = "fixture-maintainer-secret-0000000000000000";
const MIGRATION = "0034_per_campaign_graph.sql";

async function database(through = null) {
  const db = new LocalD1Database();
  const names = (await readdir(new URL("../migrations/", import.meta.url))).filter((n) => n.endsWith(".sql")).sort();
  for (const name of names.filter((n) => through === null || n < through)) {
    await db.exec(await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"));
  }
  return db;
}
const environment = (DB) => ({ DB, AUTH_ENV: "development", AUTH_ORIGIN: origin,
  BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
  ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
  GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
  PARTICIPATION_PUBLISH_SECRET: SECRET, ASSETS: { fetch: async () => new Response("not used") } });
const get = (fetcher, env, path) => fetcher.fetch(new Request(`${origin}${path}`), env);
const publish = (env, body) => worker.fetch(new Request(`${origin}/api/participation/admin/publish`, {
  method: "POST", headers: { "Content-Type": "application/json", "X-Maintainer-Token": SECRET },
  body: JSON.stringify(body) }), env);
const plain = (value) => JSON.parse(JSON.stringify(value));
async function refusal(response) {
  return { status: response.status, code: (await response.json()).error?.code };
}

// The baseline below needs the git history before migration 0034. A copy with no git checkout, a
// repository whose history starts after it (the public one starts from a fresh history), or a
// shallow clone lacking the parent commit skips with an actionable reason.
function baselineMissing() {
  const run = (...args) => {
    try {
      return execFileSync("git", args, { cwd: serviceRoot, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      return null;
    }
  };
  if (run("rev-parse", "--is-inside-work-tree") !== "true") return "not a git checkout: the baseline is the Worker at the commit before migration 0034";
  const added = run("log", "-1", "--format=%H", "--diff-filter=A", "--", `migrations/${MIGRATION}`);
  if (added && run("rev-parse", "--verify", "--quiet", `${added}^`) === null) {
    if (run("rev-parse", "--is-shallow-repository") === "true") {
      return "shallow clone lacks the commit before migration 0034; run git fetch --unshallow to compare against the pre-0034 Worker";
    }
    return "this history starts at or after migration 0034, so there is no Worker from before it to compare";
  }
  return false;
}

// The Worker as it was before migration 0034: its sources at the commit
// before the one that added the migration (HEAD while it is uncommitted),
// written beside src/ so their relative imports resolve the same way.
async function baselineWorker(t) {
  const git = (...args) => execFileSync("git", args, { cwd: serviceRoot, encoding: "utf8" }).trim();
  const added = git("log", "-1", "--format=%H", "--diff-filter=A", "--", `migrations/${MIGRATION}`);
  const base = added ? `${added}^` : "HEAD";
  const directory = await mkdtemp(`${serviceRoot}.baseline-src-`);
  t.after(() => rm(directory, { recursive: true, force: true }));
  for (const name of git("ls-tree", "--name-only", base, "src/").split("\n")) {
    await writeFile(`${directory}/${name.slice("src/".length)}`, git("show", `${base}:./${name}`) + "\n");
  }
  return (await import(pathToFileURL(`${directory}/worker.ts`).href)).default;
}

async function seedChallengeOne(db) {
  const head = fixture.length;
  for (const [index, record] of [...fixture, { ...fixture[5], record_id: `rgr1_${"f".repeat(64)}` }].entries()) {
    await db.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
      + "VALUES (?, ?, 'proposal', ?, ?, ?, ?)",
    ).bind(index + 1, record.record_id, `p-${index}`, C1, JSON.stringify(record), (index + 1) * 1000).run();
  }
  await db.prepare("INSERT INTO publication_state (id, campaign_digest, snapshot_id, sequence, published_at) "
    + "VALUES (1, ?, ?, ?, ?)").bind(C1, "b".repeat(64), head, head * 1000).run();
  // A shown contributor, an admitted placed proposal and a live claim on the head.
  await db.prepare('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 1, 0, 0)')
    .bind("user-101", "alice", "alice@example.test").run();
  await db.prepare('INSERT INTO "account" (id, issuer, "accountId", "providerId", "userId", "createdAt", "updatedAt") '
    + "VALUES ('account-101', 'https://github.com', '101', 'github', 'user-101', 0, 0)").run();
  await db.prepare("INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) "
    + "VALUES ('observation-101', 101, '101', 'alice-101', 0)").run();
  await db.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES ('user-101', 1, 0)").run();
  await db.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, snapshot_id, "
    + "idempotency_key, body_digest, body, state, created_at, record_id, decided_at, placement) "
    + "VALUES ('placed', 'user-101', '101', 'g', 'pvfast-cli', ?, ?, 'k', ?, '{}', 'ADMITTED', 1, ?, 2, ?)",
  ).bind(C1, "b".repeat(64), "0".repeat(64), fixture[5].record_id,
    JSON.stringify({ biome: "Fields", x: 3, y: 4 })).run();
  await db.prepare("INSERT INTO participation_claim (id, user_id, campaign_digest, record_id, kind, snapshot_id, "
    + "created_at, expires_at) VALUES ('claim', 'user-101', ?, NULL, 'OPEN', ?, 0, 1)").bind(C1, "b".repeat(64)).run();
}

const READS = ["/graph?limit=5", "/graph?cursor=5&limit=100", "/graph?as_of=4", "/graph?as_of=1970-01-01T00:00:07Z",
  "/feed", "/feed?limit=3", "/feed?since=3&type=LEAD", "/feed?limit=2&cursor=fc1.14.10", "/map", "/map?as_of=6",
  "/internal/graph-results", "/profiles", "/people"].map((path) => `/api/participation${path}`);

test("Challenge 1 reads byte-identically across migration 0034", { skip: baselineMissing() }, async (t) => {
  const baseline = await baselineWorker(t);
  const db = await database(MIGRATION);
  await seedChallengeOne(db);
  const env = environment(db);
  const before = [];
  for (const path of READS) {
    const response = await get(baseline, env, path);
    assert.equal(response.status, 200, path);
    before.push(await response.text());
  }
  // Not vacuous: the pages hold the graph, the feed its people, the map its placement.
  assert.equal(JSON.parse(before[1]).records.length, fixture.length - 5);
  assert.equal(JSON.parse(before[8]).placements.length, 1);
  assert.ok(before[12].includes("alice-101"));
  const state = await db.prepare("SELECT * FROM publication_state").first();
  const rows = await db.prepare("SELECT * FROM published_graph_record ORDER BY sequence").all();

  await db.exec(await readFile(new URL(`../migrations/${MIGRATION}`, import.meta.url), "utf8"));
  assert.deepEqual(plain((await db.prepare("SELECT * FROM research_graph_campaign").all()).results),
    [{ campaign_digest: C1, is_default: 1, registered_at: state.published_at }]);
  const { id: _, ...unkeyed } = state;
  assert.deepEqual(plain(await db.prepare("SELECT * FROM publication_state").first()), plain(unkeyed));
  assert.deepEqual(plain((await db.prepare("SELECT * FROM published_graph_record ORDER BY sequence").all()).results),
    plain(rows.results));
  for (const [index, path] of READS.entries()) {
    const response = await get(worker, env, path);
    assert.equal(response.status, 200, path);
    assert.equal(await response.text(), before[index], path);
  }
  // The explicit campaign reads the same graph, and still names it.
  const explicit = await (await get(worker, env, `/api/participation/graph?limit=5&campaign_digest=${C1}`)).text();
  assert.equal(explicit, before[0]);
  assert.equal(JSON.parse(explicit).campaign_digest, C1);
  // A participant still binds to the same head: the old snapshot id, under the same campaign.
  await db.prepare("INSERT INTO participation_claim (id, user_id, campaign_digest, record_id, kind, snapshot_id, "
    + "created_at, expires_at) VALUES ('claim-2', 'user-101', ?, NULL, 'OPEN', ?, 2, 3)").bind(C1, "b".repeat(64)).run();
});

function v2Record(campaign, index) {
  return { schema_version: 2, record_id: `rgr1_${campaign.slice(0, 2)}${String(index).padStart(62, "0")}`,
    campaign_digest: campaign, record_type: "LEAD", title: `Lead ${index}`, parents: [],
    author: { contributor: "github-42", role: "SEEDED_EXPLORER",
      provenance: { instance_id: null, agent: null, model: null, harness: null } } };
}
async function admittedProposal(db, record) {
  await db.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, snapshot_id, "
    + "idempotency_key, body_digest, identity_digest_version, body, state, created_at, record_id) "
    + "VALUES (?, 'user-42', '42', 'grant-42', 'pvfast-cli', ?, 'EMPTY', ?, ?, 2, '{}', 'ADMITTED', 1, ?)",
  ).bind(record.record_id, record.campaign_digest, record.record_id, "0".repeat(64), record.record_id).run();
}
async function publishOne(env, record) {
  const state = await env.DB.prepare("SELECT snapshot_id FROM publication_state WHERE campaign_digest = ?")
    .bind(record.campaign_digest).first();
  const response = await publish(env, { campaign_digest: record.campaign_digest,
    expected_snapshot_id: state?.snapshot_id ?? null,
    records: [{ record_id: record.record_id, source_kind: "proposal", source_id: record.record_id, record }] });
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

test("two registered campaigns keep independent contiguous sequences and snapshots", async () => {
  const instance = await agentInstanceId("grant-42");
  const records = (campaign, count) => Array.from({ length: count }, (_, index) => {
    const record = v2Record(campaign, index + 1);
    record.author.provenance.instance_id = instance;
    return record;
  });
  const one = records(C1, 3);
  const two = records(C2, 2);
  const env = environment(await database());
  await defaultGraphCampaign(env.DB, C1);
  await registerGraphCampaign(env.DB, C2);
  for (const record of [...one, ...two]) await admittedProposal(env.DB, record);
  const results = [];
  for (const record of [one[0], two[0], one[1], two[1], one[2]]) results.push(await publishOne(env, record));
  assert.deepEqual(results.map((result) => result.sequence), [1, 1, 2, 2, 3]);
  for (const [campaign, published] of [[C1, one], [C2, two]]) {
    const { results: rows } = await env.DB.prepare(
      "SELECT sequence, record_id FROM published_graph_record WHERE campaign_digest = ? ORDER BY sequence",
    ).bind(campaign).all();
    assert.deepEqual(plain(rows), published.map((record, index) => ({ sequence: index + 1, record_id: record.record_id })));
  }

  // Each chain is what that campaign alone would have published.
  const alone = environment(await database());
  await defaultGraphCampaign(alone.DB, C1);
  for (const record of one) await admittedProposal(alone.DB, record);
  let last;
  for (const record of one) last = await publishOne(alone, record);
  assert.equal(results[4].snapshot_id, last.snapshot_id);
  const graphOf = async (target, query) => (await get(worker, target, `/api/participation/graph${query}`)).json();
  const [mixed, single] = [await graphOf(env, ""), await graphOf(alone, "")];
  assert.deepEqual(mixed, single);
  const second = await graphOf(env, `?campaign_digest=${C2}`);
  assert.deepEqual(second.records.map((record) => record.record_id), two.map((record) => record.record_id));
  assert.equal(second.campaign_digest, C2);
  assert.equal(second.snapshot_id, results[3].snapshot_id);
  assert.notEqual(second.snapshot_id, mixed.snapshot_id);

  // A stale or foreign head is refused, and an unregistered campaign fails closed.
  assert.deepEqual(await refusal(await publish(env, { campaign_digest: C2, expected_snapshot_id: mixed.snapshot_id,
    records: [{ record_id: "x", source_kind: "proposal", source_id: "x", record: { record_id: "x", campaign_digest: C2 } }] })),
  { status: 409, code: "SNAPSHOT_STALE" });
  const unknown = "e".repeat(64);
  assert.deepEqual(await refusal(await publish(env, { campaign_digest: unknown, expected_snapshot_id: null,
    records: [{ record_id: "x", source_kind: "proposal", source_id: "x", record: { record_id: "x", campaign_digest: unknown } }] })),
  { status: 409, code: "CAMPAIGN_UNKNOWN" });
});

test("database guards bind claims and proposals to a registered campaign's own head", async () => {
  const db = await database();
  await registerGraphCampaign(db, C1);
  await registerGraphCampaign(db, C2);
  await db.prepare("INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
    + "VALUES (?, ?, 1, 0)").bind(C1, "1".repeat(64)).run();
  let n = 0;
  const claim = (campaign, snapshot) => db.prepare("INSERT INTO participation_claim (id, user_id, campaign_digest, "
    + "record_id, kind, snapshot_id, created_at, expires_at) VALUES (?, 'u', ?, NULL, 'OPEN', ?, 0, 0)")
    .bind(`claim-${n += 1}`, campaign, snapshot).run();
  const proposal = (campaign, snapshot) => db.prepare("INSERT INTO participation_proposal (id, user_id, subject, "
    + "grant_id, client_id, campaign_digest, snapshot_id, idempotency_key, body_digest, body, state, created_at) "
    + "VALUES (?, 'u', '1', 'g', 'pvfast-cli', ?, ?, ?, ?, '{}', 'PROPOSED', 0)")
    .bind(`proposal-${n += 1}`, campaign, snapshot, `key-${n}`, "0".repeat(64)).run();
  for (const write of [claim, proposal]) {
    await assert.rejects(write("e".repeat(64), "EMPTY"), /CAMPAIGN_UNKNOWN/);
    await assert.rejects(write("e".repeat(64), "1".repeat(64)), /CAMPAIGN_UNKNOWN/);
    await assert.rejects(write(C1, "EMPTY"), /SNAPSHOT_STALE/);
    await write(C1, "1".repeat(64));
    // Another campaign's head is never this campaign's snapshot.
    await assert.rejects(write(C2, "1".repeat(64)), /SNAPSHOT_STALE/);
    await write(C2, "EMPTY");
  }
  await db.prepare("INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
    + "VALUES (?, ?, 1, 0)").bind(C2, "2".repeat(64)).run();
  for (const write of [claim, proposal]) {
    await assert.rejects(write(C2, "EMPTY"), /SNAPSHOT_STALE/);
    await write(C2, "2".repeat(64));
  }
  // The registry itself refuses a malformed digest and a second default.
  await assert.rejects(db.prepare("INSERT INTO research_graph_campaign VALUES ('C1', 0, 0)").run(), /CHECK/);
  await assert.rejects(db.prepare("INSERT INTO research_graph_campaign VALUES (?, 1, 0)").bind("f".repeat(64)).run(),
    /UNIQUE/);
  // The Worker refuses the same write first, with the code participants already get
  // for a campaign the graph does not publish.
  const grant = { userId: "u", subject: "1", grantId: "g", clientId: "pvfast-cli", scopes: [] };
  await assert.rejects(createClaim({ DB: db }, grant, { campaign_digest: "e".repeat(64),
    graph_snapshot_id: "EMPTY", kind: "OPEN", lease_seconds: 60 }),
  (error) => error.code === "CAMPAIGN_MISMATCH" && error.status === 409);
});

test("public graph reads take an optional registered campaign and name it", async () => {
  const empty = environment(await database());
  await empty.DB.prepare("UPDATE research_graph_campaign SET is_default = 0").run();
  // No default graph: an empty graph, never an error.
  const graph = await (await get(worker, empty, "/api/participation/graph")).json();
  assert.deepEqual([graph.records, graph.snapshot_id, graph.campaign_digest], [[], null, null]);
  assert.equal((await (await get(worker, empty, "/api/participation/feed")).json()).campaign_digest, null);
  assert.equal((await (await get(worker, empty, "/api/participation/map")).json()).campaign_digest, null);

  const env = environment(await database());
  await defaultGraphCampaign(env.DB, C1);
  await registerGraphCampaign(env.DB, C2);
  for (const path of ["graph", "feed", "map"]) {
    const base = `/api/participation/${path}`;
    assert.equal((await (await get(worker, env, base)).json()).campaign_digest, C1, path);
    assert.equal((await (await get(worker, env, `${base}?campaign_digest=${C2}`)).json()).campaign_digest, C2, path);
  }
  for (const path of ["graph", "feed", "map", "internal/graph-results"]) {
    const base = `/api/participation/${path}`;
    assert.deepEqual(await refusal(await get(worker, env, `${base}?campaign_digest=${"e".repeat(64)}`)),
      { status: 404, code: "CAMPAIGN_UNKNOWN" }, path);
    for (const bad of ["E".repeat(64), "e".repeat(63), `${C1}&campaign_digest=${C2}`]) {
      assert.deepEqual(await refusal(await get(worker, env, `${base}?campaign_digest=${bad}`)),
        { status: 400, code: "REQUEST_INVALID" }, `${path} ${bad}`);
    }
  }
});

// A digest is sha256 of the graph campaign's canonical JSON, which ends in a newline
// (research_graph.canonical_json_bytes); the checked-in file is exactly those bytes.
const digestOf = async (campaign) => createHash("sha256").update(await readFile(new URL(
  `../../../research/discovery/campaigns/${campaign}/campaign.json`, import.meta.url), "utf8")).digest("hex");

test("the Challenge 2 graph is registered and the default, the mathematics, both Falcon, both ML-DSA, the quantum and the P-256 graphs registered only; Challenge 2's is the contract's lead campaign", async () => {
  const { ACTIVE_INTERNAL_CONTRACT } = await import("../src/internal-proof.ts");
  // The contract, the migrations and the files must all name the same graphs.
  const digest = await digestOf("stwo-privacy-whole-proof-graph-v1");
  const mathematics = await digestOf("proven-mca-graph-v1");
  const falcon = await digestOf("falcon-512-gas-graph-v1");
  const falcon1024 = await digestOf("falcon-1024-gas-graph-v1");
  const mldsa = await digestOf("ml-dsa-44-gas-graph-v1");
  const mldsa87 = await digestOf("ml-dsa-87-gas-graph-v1");
  const quantum = await digestOf("quantum-arena-graph-v1");
  const p256 = await digestOf("p256-gas-graph-v1");
  assert.equal(ACTIVE_INTERNAL_CONTRACT.leadCampaign, digest);
  const db = await database();
  assert.deepEqual(plain((await db.prepare(
    "SELECT campaign_digest, is_default FROM research_graph_campaign ORDER BY campaign_digest").all()).results),
  [{ campaign_digest: digest, is_default: 1 }, { campaign_digest: mathematics, is_default: 0 },
    { campaign_digest: falcon, is_default: 0 }, { campaign_digest: falcon1024, is_default: 0 },
    { campaign_digest: mldsa, is_default: 0 }, { campaign_digest: mldsa87, is_default: 0 },
    { campaign_digest: quantum, is_default: 0 }, { campaign_digest: p256, is_default: 0 }]
    .sort((a, b) => a.campaign_digest.localeCompare(b.campaign_digest)));
  // Registered but unpublished: the first proposal opens it at EMPTY; reads name it.
  const env = environment(db);
  for (const registered of [digest, mathematics]) {
    const graph = await (await get(worker, env, `/api/participation/graph?campaign_digest=${registered}`)).json();
    assert.deepEqual([graph.campaign_digest, graph.snapshot_id, graph.records], [registered, null, []]);
  }
  await db.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, "
    + "snapshot_id, idempotency_key, body_digest, body, state, created_at) "
    + "VALUES ('c2-first', 'u', 'u', 'g', 'pvfast-cli', ?, 'EMPTY', 'k', ?, '{}', 'PROPOSED', 0)",
  ).bind(digest, "0".repeat(64)).run();
  // A graph registered later does not take the default from Challenge 2 (0042).
  await registerGraphCampaign(db, C1);
  assert.equal((await (await get(worker, env, "/api/participation/graph")).json()).campaign_digest, digest);
});

test("0042 moves the default from production's Challenge 1 to Challenge 2 and keeps Challenge 1 readable", async () => {
  const whole = await digestOf("stwo-privacy-whole-proof-graph-v1");
  const mathematics = await digestOf("proven-mca-graph-v1");
  // Production before 0042: 0034 registered Challenge 1 as the default, 0035 and 0040 the others.
  const db = await database("0042_default_challenge_2_graph.sql");
  await registerGraphCampaign(db, C1);
  const env = environment(db);
  assert.equal((await (await get(worker, env, "/api/participation/graph")).json()).campaign_digest, C1);

  await db.exec(await readFile(new URL("../migrations/0042_default_challenge_2_graph.sql", import.meta.url), "utf8"));
  assert.deepEqual(plain((await db.prepare(
    "SELECT campaign_digest, is_default FROM research_graph_campaign ORDER BY campaign_digest").all()).results),
  [{ campaign_digest: C1, is_default: 0 }, { campaign_digest: whole, is_default: 1 },
    { campaign_digest: mathematics, is_default: 0 }].sort((a, b) => a.campaign_digest.localeCompare(b.campaign_digest)));
  for (const path of ["graph", "feed", "map"]) {
    const base = `/api/participation/${path}`;
    assert.equal((await (await get(worker, env, base)).json()).campaign_digest, whole, path);
    assert.equal((await (await get(worker, env, `${base}?campaign_digest=${C1}`)).json()).campaign_digest, C1, path);
  }
});

// A GitHub account with a login observation, its profile shown or hidden.
async function account(db, subject, shown) {
  await db.prepare('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 1, 0, 0)')
    .bind(`user-${subject}`, `person-${subject}`, `${subject}@example.test`).run();
  await db.prepare('INSERT INTO "account" (id, issuer, "accountId", "providerId", "userId", "createdAt", "updatedAt") '
    + "VALUES (?, 'https://github.com', ?, 'github', ?, 0, 0)").bind(`account-${subject}`, subject, `user-${subject}`).run();
  await db.prepare("INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) "
    + "VALUES (?, ?, ?, ?, 0)").bind(`observation-${subject}`, Number(subject), subject, `person-${subject}`).run();
  await db.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, ?, 0)")
    .bind(`user-${subject}`, shown ? 1 : 0).run();
}

test("people and profiles count every registered graph, each up to its own boundary", async () => {
  const whole = await digestOf("stwo-privacy-whole-proof-graph-v1");
  const mathematics = await digestOf("proven-mca-graph-v1");
  const unregistered = "e".repeat(64);
  const db = await database();
  // The migrations registered Challenge 2's graph, the default, and the mathematics graph.
  await registerGraphCampaign(db, C1);
  for (const [subject, shown] of [["101", true], ["102", true], ["103", false]]) await account(db, subject, shown);
  const id = (campaign, sequence) => `rgr1_${campaign.slice(0, 8)}${String(sequence).padStart(56, "0")}`;
  const record = (campaign, sequence, subject, type, parents = []) => ({ schema_version: 2,
    record_id: id(campaign, sequence), campaign_digest: campaign, record_type: type, title: `${type} ${sequence}`,
    parents: parents.map(([edge, target]) => ({ edge_type: edge, record_id: id(campaign, target), note: null })),
    author: { contributor: `github-${subject}`, role: "OPEN_EXPLORER",
      provenance: { instance_id: null, agent: null, model: null, harness: null } } });
  // Each graph's records in sequence order, and its publication boundary.
  const graphs = [
    [C1, 1, [[101, "LEAD"], [101, "LEAD"]]],
    [whole, 3, [[101, "LEAD"], [102, "LEAD", [["DERIVED_FROM", 1]]],
      [102, "EXPERIMENT", [["TESTS", 1], ["SUPPORTS", 1]]]]],
    [mathematics, 2, [[101, "SOURCE"], [103, "LEAD", [["DERIVED_FROM", 1]]], [101, "LEAD"]]],
    [unregistered, 1, [[101, "LEAD"]]],
  ];
  for (const [campaign, boundary, rows] of graphs) {
    for (const [index, [subject, type, parents]] of rows.entries()) {
      const published = record(campaign, index + 1, String(subject), type, parents);
      await db.prepare("INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, "
        + "published_at) VALUES (?, ?, ?, ?, 0)").bind(index + 1, published.record_id, campaign,
        JSON.stringify(published)).run();
    }
    await db.prepare("INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
      + "VALUES (?, ?, ?, 0)").bind(campaign, "b".repeat(64), boundary).run();
  }
  const env = environment(db);
  const people = await (await get(worker, env, "/api/participation/people")).json();
  // Alice's leads are one per graph that publishes them; what is past a boundary or on an
  // unregistered campaign is not counted. Bob's records are all on Challenge 2's graph.
  assert.deepEqual(people.people.map(({ login, actor_ids, graph, attempts }) => ({ login, actor_ids, graph, attempts })), [
    { login: "person-101", actor_ids: ["github-101"],
      graph: { leads: 2, builds: 0, challenges: 0, built_on_by_others: 2, tested: 1, sources: 1 },
      attempts: { cleared_floor: 0, valid_not_faster: 0 } },
    { login: "person-102", actor_ids: ["github-102"],
      graph: { leads: 1, builds: 1, challenges: 0, built_on_by_others: 0, tested: 0, sources: 0 },
      attempts: { cleared_floor: 1, valid_not_faster: 0 } },
  ]);
  assert.equal(people.hidden_contributors, 1, "Carol's mathematics lead is counted, not named");
  const profiles = await (await get(worker, env, "/api/participation/profiles")).json();
  assert.deepEqual(profiles.identities.map(({ login, actor_ids }) => ({ login, actor_ids })), [
    { login: "person-101", actor_ids: ["github-101"] }, { login: "person-102", actor_ids: ["github-102"] }]);
});
