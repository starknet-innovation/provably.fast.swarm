// Public contribution feed and as-of graph (internal #351): what is published inside
// the boundary, scrubbed, consented, in admission order, and nothing else.
// Runs the real Worker over local D1 with every migration applied.
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";
import { FEED_LIMITS } from "../src/feed.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign } from "./leads.mjs";

const origin = "http://127.0.0.1:8996";
const root = fileURLToPath(new URL("../../../", import.meta.url));
const fixture = (await readFile(`${root}research/discovery/tests/fixtures/research-graph-v2.jsonl`, "utf8"))
  .trim().split("\n").map((line) => JSON.parse(line));
const schema = JSON.parse(await readFile(`${root}research/discovery/docs/contribution-feed-schema-v1.json`, "utf8"));
const campaign = fixture[0].campaign_digest;
const MARKER = "ZEBRA-MARKER-351";
const BIOME = `bim1_${"a".repeat(64)}`;
const id = (character) => `rgr1_${character.repeat(64)}`;
const [seed, experiment, reproduction, combination, source] = [fixture[1], fixture[9], fixture[10], fixture[12], fixture[3]];
const lead = fixture[5];

// Past the fixture: a four-way combination lead, an island copy of a lead
// that carries the marker, and an intervention that redacts the seed.
const wide = { ...fixture[11], record_id: id("c"), title: "Four-way combination",
  parents: [fixture[11], lead, source, seed].map((parent) => ({ edge_type: "COMBINES", record_id: parent.record_id, note: null })) };
const island = { ...fixture[11], record_id: id("d"), visibility: "ISLAND", island_id: "island-1", title: `${MARKER} title`,
  parents: [{ edge_type: "DERIVED_FROM", record_id: lead.record_id, note: `${MARKER} note` }] };
const redaction = { ...fixture[2], record_id: id("e"),
  payload: { action: "REDACT", reason: "r", redaction_note: "n" },
  parents: [{ edge_type: "DERIVED_FROM", record_id: seed.record_id, note: null }] };
const published = [...fixture, wide, island, redaction];
const HEAD = published.length;
const at = (sequence) => sequence * 1000;

let env;

async function insertRecord(sequence, record) {
  await env.DB.prepare(
    "INSERT INTO published_graph_record (sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
    + "VALUES (?, ?, 'proposal', ?, ?, ?, ?)",
  ).bind(sequence, record.record_id, `p-${sequence}`, campaign, JSON.stringify(record), at(sequence)).run();
}

async function person(subject, login, shown) {
  const user = `user-${subject}`;
  await env.DB.prepare('INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES (?, ?, ?, 1, 0, 0)')
    .bind(user, login, `${login}@example.test`).run();
  await env.DB.prepare('INSERT INTO "account" (id, issuer, "accountId", "providerId", "userId", "createdAt", "updatedAt") '
    + "VALUES (?, 'https://github.com', ?, 'github', ?, 0, 0)").bind(`account-${subject}`, subject, user).run();
  await env.DB.prepare("INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) VALUES (?, ?, ?, ?, 0)")
    .bind(`observation-${subject}`, Number(subject), subject, login).run();
  await env.DB.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, ?, 0)")
    .bind(user, shown ? 1 : 0).run();
}

beforeEach(async () => {
  const database = new LocalD1Database();
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter((n) => n.endsWith(".sql")).sort()) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await database.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  env = { DB: database, AUTH_ENV: "development", AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    ASSETS: { fetch: async () => new Response("not used") } };
  for (const [index, record] of published.entries()) await insertRecord(index + 1, record);
  // A row past the publication boundary must never be read.
  await insertRecord(HEAD + 1, { ...fixture[11], record_id: id("f"), title: `${MARKER} uncommitted` });
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, ?)",
  ).bind(campaign, "b".repeat(64), HEAD, at(HEAD)).run();
  await defaultGraphCampaign(env.DB, campaign);
  await person("101", "alice-101", true);
  await person("102", "bob-102", false);
});

const get = (path) => worker.fetch(new Request(`${origin}${path}`), env);
async function ok(path) {
  const response = await get(path);
  const body = await response.json();
  assert.equal(response.status, 200, `${path}: ${JSON.stringify(body)}`);
  return body;
}
async function refused(path, status, code) {
  const response = await get(path);
  assert.equal(response.status, status, path);
  assert.equal((await response.json()).error.code, code, path);
}
const item = (feed, record) => feed.items.find((entry) => entry.record_id === record.record_id);

test("the feed is the published graph, newest first, scrubbed and consented", async () => {
  const feed = await ok("/api/participation/feed");
  assert.equal(feed.truth_label, "CONSENTED_PUBLIC_ACTIVITY_NOT_MERIT");
  assert.equal(feed.boundary_sequence, HEAD);
  assert.deepEqual(feed.items.map((entry) => entry.sequence), [...Array(HEAD).keys()].map((n) => HEAD - n));
  assert.equal(feed.next_cursor, null);
  // Nothing past the boundary, and no island or redacted content, anywhere.
  assert.ok(!JSON.stringify(feed).includes(MARKER));
  for (const entry of feed.items) {
    assert.deepEqual(Object.keys(entry).sort(), Object.keys(schema.$defs.item.properties).sort());
  }
  assert.deepEqual(Object.keys(feed).sort(), Object.keys(schema.properties).sort());

  const hidden = item(feed, island);
  assert.equal(hidden.redacted, true);
  assert.equal(hidden.title, "Private Lead");
  assert.deepEqual(hidden.contributor, { actor_id: "private-island", login: null });
  assert.deepEqual(hidden.biomes, []);
  assert.equal(hidden.parents[0].note, null);
  const seedItem = item(feed, seed);
  assert.equal(seedItem.redacted, true);
  assert.equal(seedItem.title, "Redacted Human Seed");
  assert.equal(seedItem.contributor.actor_id, "redacted-human-seed");

  // A login only with current consent; the graph id is already public.
  assert.deepEqual(item(feed, source).contributor, { actor_id: "github-101", login: "alice-101" });
  assert.deepEqual(item(feed, lead).contributor, { actor_id: "github-102", login: null });
  await env.DB.prepare("UPDATE participant_consent SET public_profile = 0 WHERE user_id = 'user-101'").run();
  assert.equal(item(await ok("/api/participation/feed"), source).contributor.login, null);
});

test("items carry verdicts, cited-by counts and compact combinations", async () => {
  const feed = await ok("/api/participation/feed");
  assert.equal(item(feed, experiment).verdict, "REFUTES");
  assert.equal(item(feed, reproduction).verdict, "REPRODUCED");
  assert.equal(item(feed, lead).verdict, null);
  const citers = published.filter((record) => record.parents.some((edge) => edge.record_id === lead.record_id));
  assert.equal(item(feed, lead).cited_by_count, citers.length);
  assert.ok(citers.length >= 3);

  assert.deepEqual(item(feed, combination).combines,
    { count: 2, record_ids: combination.parents.map((edge) => edge.record_id), truncated: false });
  assert.ok(item(feed, combination).parents.every((edge) => edge.edge_type !== "COMBINES"));
  const compact = item(feed, wide).combines;
  assert.equal(compact.count, 4);
  assert.equal(compact.record_ids.length, FEED_LIMITS.combinesShown);
  assert.equal(compact.truncated, true);
  const full = await ok(`/api/participation/feed?record=${wide.record_id}`);
  assert.deepEqual(full.items[0].combines.record_ids, wide.parents.map((edge) => edge.record_id));
  // The experiment shows what the lead it tests combines (none here).
  assert.equal(item(feed, experiment).combines, null);

  // cites= lists every record with any edge to the target, cited_by_count of them.
  const citing = await ok(`/api/participation/feed?cites=${lead.record_id}&limit=100`);
  assert.deepEqual(citing.items.map((entry) => entry.record_id),
    [...citers].reverse().map((record) => record.record_id));
  assert.equal(citing.items.length, item(feed, lead).cited_by_count);
  const users = await ok(`/api/participation/feed?combines=${lead.record_id}`);
  assert.deepEqual(users.items.map((entry) => entry.record_id), [wide.record_id, combination.record_id]);
});

test("a re-run is independent only across contributors, and hidden when either side is", async () => {
  // Past the boundary: a v1 experiment, an island experiment, and re-runs of
  // each kind. The fixture re-run is github-104 re-running github-102.
  const v1 = { ...experiment, record_id: id("1"), schema_version: 1, author: { actor_id: "github-102", model: null } };
  const privateExperiment = { ...experiment, record_id: id("2"), visibility: "ISLAND", island_id: "island-1" };
  const rerun = (character, target, extra = {}) => ({ ...reproduction, record_id: id(character),
    parents: [{ edge_type: "REPRODUCES", record_id: target, note: null }], ...extra });
  const own = rerun("3", experiment.record_id, { author: { ...reproduction.author, contributor: "github-102" } });
  const ofV1 = rerun("4", v1.record_id);
  const ofPrivate = rerun("5", privateExperiment.record_id);
  const privateRerun = rerun("6", experiment.record_id, { visibility: "ISLAND", island_id: "island-1" });
  const orphan = rerun("7", id("8"));
  const extra = [v1, privateExperiment, own, ofV1, ofPrivate, privateRerun, orphan];
  for (const [index, record] of extra.entries()) await insertRecord(HEAD + 2 + index, record);
  await env.DB.prepare("UPDATE publication_state SET sequence = ?").bind(HEAD + 1 + extra.length).run();

  const feed = await ok("/api/participation/feed?limit=100");
  assert.equal(item(feed, reproduction).independent, true);
  assert.equal(item(feed, own).independent, false);
  assert.equal(item(feed, ofV1).independent, false);
  assert.equal(item(feed, orphan).independent, false);
  assert.equal(item(feed, ofPrivate).independent, null);
  assert.equal(item(feed, privateRerun).independent, null);
  for (const entry of feed.items.filter((entry) => entry.record_type !== "REPRODUCTION")) {
    assert.equal(entry.independent, null, entry.record_type);
  }
  // A single-record read sees the same target as a page.
  assert.equal((await ok(`/api/participation/feed?record=${own.record_id}`)).items[0].independent, false);
});

test("filters never match the content a redaction hides", async () => {
  const experiments = await ok("/api/participation/feed?type=EXPERIMENT");
  assert.deepEqual(experiments.items.map((entry) => entry.record_id), [experiment.record_id]);
  const tagged = await ok(`/api/participation/feed?biome=${BIOME}`);
  assert.ok(!tagged.items.some((entry) => entry.redacted));
  assert.ok(tagged.items.length > 0);
  const byPerson = await ok("/api/participation/feed?contributor=github-104");
  assert.ok(byPerson.items.length > 0 && !byPerson.items.some((entry) => entry.record_id === island.record_id));
  const bySeeder = await ok("/api/participation/feed?contributor=github-101");
  assert.ok(!bySeeder.items.some((entry) => entry.record_id === seed.record_id));
  const recent = await ok(`/api/participation/feed?since=${HEAD - 3}`);
  assert.deepEqual(recent.items.map((entry) => entry.sequence), [HEAD, HEAD - 1, HEAD - 2]);
  const since = await ok(`/api/participation/feed?since=${new Date(at(HEAD - 2)).toISOString()}`);
  assert.deepEqual(since.items.map((entry) => entry.sequence), [HEAD, HEAD - 1]);

  for (const query of ["type=WINNER", "biome=bim1_x", "contributor=a%20b", "combines=rgr1_x", "cites=rgr1_x", "record=x",
    "limit=0", `limit=${FEED_LIMITS.maxPage + 1}`, "limit=05", "unknown=1", "type=LEAD&type=SEED", "since=yesterday"]) {
    await refused(`/api/participation/feed?${query}`, 400, "REQUEST_INVALID");
  }
  await refused(`/api/participation/feed?since=${HEAD + 1}`, 422, "AS_OF_FUTURE");
});

test("pages stay on one boundary while records arrive, and tampered cursors are refused", async () => {
  const seen = [];
  let page = await ok("/api/participation/feed?limit=5");
  seen.push(...page.items.map((entry) => entry.sequence));
  // A new record publishes mid-walk: later pages keep the first boundary.
  await env.DB.prepare("UPDATE publication_state SET sequence = ?").bind(HEAD + 1).run();
  while (page.next_cursor) {
    page = await ok(`/api/participation/feed?limit=5&cursor=${page.next_cursor}`);
    assert.equal(page.boundary_sequence, HEAD);
    seen.push(...page.items.map((entry) => entry.sequence));
  }
  assert.deepEqual(seen, [...Array(HEAD).keys()].map((n) => HEAD - n));
  assert.equal((await ok("/api/participation/feed?limit=1")).items[0].sequence, HEAD + 1);

  // A cursor pinned before the REDACT still reads the seed scrubbed.
  const pinned = await ok(`/api/participation/feed?cursor=fc1.${HEAD - 1}.3`);
  assert.equal(item(pinned, seed).title, "Redacted Human Seed");
  assert.equal(item(pinned, seed).contributor.actor_id, "redacted-human-seed");

  for (const cursor of [`fc1.${HEAD + 2}.3`, "fc1.10.11", "fc1.10.x", "fc1.010.5", "fc1.0.0", "fc2.10.5", "10", "%00"]) {
    await refused(`/api/participation/feed?cursor=${cursor}`, 400, "CURSOR_INVALID");
  }
});

test("the graph and map as of a sequence or instant, with explicit edges", async () => {
  const early = await ok("/api/participation/graph?as_of=5&limit=100");
  assert.deepEqual(early.records.map((record) => record.record_id), published.slice(0, 5).map((record) => record.record_id));
  assert.deepEqual(early.as_of, { sequence: 5, at: at(5) });
  const instant = await ok(`/api/participation/graph?as_of=${new Date(at(7) + 500).toISOString()}&limit=100`);
  assert.equal(instant.as_of.sequence, 7);
  assert.equal(instant.records.length, 7);
  const now = await ok("/api/participation/graph?limit=100");
  assert.equal(now.records.length, HEAD);
  assert.equal(now.as_of, undefined);
  // Before the first record: an explicit empty graph, not an error.
  for (const before of ["0", "1970-01-01T00:00:00Z"]) {
    const empty = await ok(`/api/participation/graph?as_of=${before}`);
    assert.deepEqual(empty.records, []);
    assert.equal(empty.as_of.sequence, 0);
  }
  await refused(`/api/participation/graph?as_of=${HEAD + 1}`, 422, "AS_OF_FUTURE");
  await refused(`/api/participation/graph?as_of=${new Date(Date.now() + 86_400_000).toISOString()}`, 422, "AS_OF_FUTURE");
  assert.equal(early.snapshot_id, null);
  assert.equal(now.snapshot_id, "b".repeat(64));
  for (const bad of ["-1", "1.5", "abc", "2026-10-01", "2026-10-01T00:00:00+02:00",
    "2026-02-31T00:00:00Z", "2025-02-29T00:00:00Z", "2026-04-31T12:00:00Z", "2026-01-01T24:00:00Z"]) {
    await refused(`/api/participation/graph?as_of=${encodeURIComponent(bad)}`, 400, "REQUEST_INVALID");
    await refused(`/api/participation/feed?since=${encodeURIComponent(bad)}`, 400, "REQUEST_INVALID");
  }
  // A real leap day is accepted (fixture records are in 1970: the head).
  assert.equal((await ok("/api/participation/graph?as_of=2024-02-29T00:00:00Z")).as_of.sequence, HEAD);

  // A territory declared after sequence 5 and co-signed after 8.
  await env.DB.prepare(
    "INSERT INTO map_biome_claim (id, user_id, subject, grant_id, model, campaign_digest, idempotency_key, body_digest, "
    + "name, normalized_name, summary, origin_record_id, state, created_at, cosigned_by_user_id, cosigned_by_subject, cosigned_at) "
    + "VALUES ('claim-1', 'user-101', '101', 'grant-1', NULL, ?, 'k', ?, 'Fields', 'fields', 's', ?, 'ACTIVE', ?, 'user-102', '102', ?)",
  ).bind(campaign, "0".repeat(64), lead.record_id, at(5) + 500, at(8) + 500).run();
  assert.deepEqual((await ok("/api/participation/map?as_of=5")).biome_claims, []);
  const pending = (await ok("/api/participation/map?as_of=8")).biome_claims[0];
  assert.equal(pending.state, "PENDING");
  assert.equal(pending.cosigned_by, null);
  assert.equal((await ok("/api/participation/map?as_of=9")).biome_claims[0].state, "ACTIVE");
  assert.equal((await ok("/api/participation/map")).biome_claims[0].state, "ACTIVE");
  assert.equal((await ok("/api/participation/map?as_of=9")).snapshot_id, null);
  await refused(`/api/participation/map?as_of=${HEAD + 1}`, 422, "AS_OF_FUTURE");
});

test("the feed reads only published records and consented identity", async () => {
  // AWAITING_REVIEW submissions and the internal proof queue live in other
  // tables; the feed cannot name them.
  const sourceText = await readFile(new URL("../src/feed.ts", import.meta.url), "utf8");
  const tables = new Set([...sourceText.matchAll(/(?:FROM|JOIN)\s+"?([a-z_]+)"?/g)].map((match) => match[1])
    .filter((name) => name !== "json_each"));
  assert.deepEqual([...tables].sort(), ["account", "github_observation", "participant_consent", "published_graph_record"]);
});

test("corrupt storage and database failures fail closed, never as a partial feed", async () => {
  for (const corrupt of [
    { ...fixture[11], visibility: "PRIVATE", title: `${MARKER} unknown visibility` },
    { ...fixture[11], visibility: undefined, title: `${MARKER} missing visibility` },
    { ...fixture[11], parents: [null], title: `${MARKER} bad edge` },
  ]) {
    await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE sequence = 12")
      .bind(JSON.stringify(corrupt)).run();
    const response = await get("/api/participation/feed");
    const text = await response.text();
    assert.equal(response.status, 503);
    assert.equal(JSON.parse(text).error.code, "STORED_DATA_INVALID");
    assert.ok(!text.includes(MARKER));
  }
  await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE sequence = 12")
    .bind(JSON.stringify(fixture[11])).run();
  // A page reads only its own rows: a corrupt row outside it does not touch
  // it, and fails the page that does reach it.
  await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE sequence = 3")
    .bind(JSON.stringify({ ...fixture[3], visibility: "PRIVATE" })).run();
  assert.equal((await ok("/api/participation/feed?limit=3")).items.length, 3);
  await refused("/api/participation/feed", 503, "STORED_DATA_INVALID");
  const prepare = env.DB.prepare.bind(env.DB);
  env.DB.prepare = (sql) => {
    if (sql.includes("ORDER BY sequence DESC LIMIT")) throw new Error("D1 unavailable");
    return prepare(sql);
  };
  const failed = await get("/api/participation/feed");
  assert.equal(failed.status, 503);
  assert.equal((await failed.json()).error.code, "INTAKE_UNAVAILABLE");
});

test("graph and feed pages are kept by snapshot, and nothing a snapshot does not fix is kept", async () => {
  const stored = new Map();
  const counted = { feedScan: 0, graphPage: 0, logins: 0 };
  const realDb = env.DB;
  env.DB = new Proxy(realDb, {
    get(target, property) {
      if (property !== "prepare") { const value = Reflect.get(target, property); return typeof value === "function" ? value.bind(target) : value; }
      return (sql) => {
        if (/json_each\(r\.record_json, '\$\.parents'\)/.test(sql)) counted.feedScan += 1;
        if (/sequence > \? AND sequence <= \? ORDER BY sequence LIMIT/.test(sql)) counted.graphPage += 1;
        if (/FROM account a/.test(sql)) counted.logins += 1;
        return target.prepare(sql);
      };
    },
  });
  globalThis.caches = { default: {
    async match(key) { return stored.get(key.url)?.clone(); },
    async put(key, response) { stored.set(key.url, response); },
  } };
  const publish = async (sequence) => realDb.prepare("UPDATE publication_state SET sequence = ?, snapshot_id = ? WHERE campaign_digest = ?")
    .bind(sequence, sequence.toString(16).padStart(64, "c"), campaign).run();
  try {
    // A repeated page is served from the cache: the page is not read again.
    const first = await ok("/api/participation/feed");
    const scans = counted.feedScan;
    assert.deepEqual(await ok("/api/participation/feed"), first, "the same feed page");
    assert.equal(counted.feedScan, scans, "a cached feed page is not recomputed");
    const graphFirst = await ok(`/api/participation/graph?campaign_digest=${campaign}&cursor=0&limit=100`);
    const pages = counted.graphPage;
    assert.deepEqual(await ok(`/api/participation/graph?campaign_digest=${campaign}&cursor=0&limit=100`), graphFirst, "the same graph page");
    assert.equal(counted.graphPage, pages, "a cached graph page is not recomputed");
    const logins = (url) => url.includes("/__snapshot-cache/feed-logins/");
    assert.ok([...stored].every(([url, response]) => response.headers.get("cache-control") === `public, max-age=${logins(url) ? 15 : 600}`),
      "pages for the snapshot ceiling, a page's logins for the identity window");

    // A consented login is kept no longer than /people keeps an identity: a withdrawn consent
    // shows until the page's short login entry lapses, never for the page's lifetime.
    assert.equal(item(await ok("/api/participation/feed"), source).contributor.login, "alice-101", "a cached page still names a consented login");
    const loginReads = counted.logins;
    await realDb.prepare("UPDATE participant_consent SET public_profile = 0 WHERE user_id = 'user-101'").run();
    assert.equal(item(await ok("/api/participation/feed"), source).contributor.login, "alice-101", "within the identity window");
    assert.equal(counted.logins, loginReads, "the logins come from the cache");
    for (const url of [...stored.keys()].filter(logins)) stored.delete(url);
    assert.equal(item(await ok("/api/participation/feed"), source).contributor.login, null, "a withdrawn consent hides the login once the window lapses");
    assert.equal(counted.feedScan, scans, "still from the cache");
    assert.ok(counted.logins > loginReads);

    // A publication moves the snapshot, so the next page has it: here a new seed, then its REDACT.
    const seed2 = { ...seed, record_id: id("g"), title: "A second seed" };
    await insertRecord(HEAD + 2, seed2); await publish(HEAD + 2);
    assert.equal(item(await ok("/api/participation/feed"), seed2).title, "A second seed", "a new record appears at once");
    assert.ok((await ok(`/api/participation/graph?campaign_digest=${campaign}&cursor=0&limit=100`)).records.some((r) => r.record_id === seed2.record_id),
      "and on the graph");
    await insertRecord(HEAD + 3, { ...redaction, record_id: id("h"), parents: [{ edge_type: "DERIVED_FROM", record_id: seed2.record_id, note: null }] });
    await publish(HEAD + 3);
    const redacted = item(await ok("/api/participation/feed"), seed2);
    assert.equal(redacted.redacted, true, "a REDACT takes effect at once");
    assert.equal(redacted.title, "Redacted Human Seed");

    // A bad query is refused and never kept.
    const size = stored.size;
    await refused("/api/participation/feed?cursor=fc1.999999.1", 400, "CURSOR_INVALID");
    assert.equal(stored.size, size);
  } finally { delete globalThis.caches; env.DB = realDb; }
});

test("a failing cache never fails a read", async () => {
  const uncached = await ok("/api/participation/feed");
  const graphUncached = await ok(`/api/participation/graph?campaign_digest=${campaign}&cursor=0&limit=100`);
  globalThis.caches = { default: {
    async match() { throw new Error("cache down"); },
    async put() { throw new Error("cache down"); },
  } };
  try {
    assert.deepEqual(await ok("/api/participation/feed"), uncached);
    assert.deepEqual(await ok(`/api/participation/graph?campaign_digest=${campaign}&cursor=0&limit=100`), graphUncached);
  } finally { delete globalThis.caches; }
  // A corrupt entry reads the page too.
  globalThis.caches = { default: { async match() { return new Response("not json"); }, async put() {} } };
  try { assert.deepEqual(await ok("/api/participation/feed"), uncached); } finally { delete globalThis.caches; }
});
