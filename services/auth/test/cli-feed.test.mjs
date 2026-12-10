// The agent CLI's ledger reads (internal #353) against the real Worker (internal #351): the
// Python participant client talks HTTP to this Worker over local D1, seeded
// with the v2 fixture, and every answer is checked against the fixture itself.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { readdir, readFile } from "node:fs/promises";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import worker from "../src/worker.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign } from "./leads.mjs";

const run = promisify(execFile);
const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
const fixture = (await readFile(`${labRoot}tests/fixtures/research-graph-v2.jsonl`, "utf8"))
  .trim().split("\n").map((line) => JSON.parse(line));
const campaign = fixture[0].campaign_digest;
const BIOME = `bim1_${"a".repeat(64)}`;
const lead = fixture[5];
const combination = fixture[12];
// A test of the combination lead that the combination's verdict belongs to.
const comboTest = { ...fixture[9], record_id: `rgr1_${"c".repeat(64)}`,
  parents: [{ edge_type: "TESTS", record_id: combination.record_id, note: null },
    { edge_type: "SUPPORTS", record_id: combination.record_id, note: null }] };
const published = [...fixture, comboTest];

let env;
let server;
let origin;

before(async () => {
  const database = new LocalD1Database();
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter((n) => n.endsWith(".sql")).sort()) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await database.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  env = { DB: database, AUTH_ENV: "development", AUTH_ORIGIN: "http://127.0.0.1:8996",
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    ASSETS: { fetch: async () => new Response("not used") } };
  for (const [index, record] of published.entries()) {
    await env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
      + "VALUES (?, ?, 'proposal', ?, ?, ?, ?)",
    ).bind(index + 1, record.record_id, `p-${index}`, campaign, JSON.stringify(record), (index + 1) * 1000).run();
  }
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, 0)",
  ).bind(campaign, "b".repeat(64), published.length).run();
  await defaultGraphCampaign(env.DB, campaign);
  // Loopback only; the Worker sees the request as from its own origin.
  server = createServer(async (incoming, outgoing) => {
    const response = await worker.fetch(new Request(`${env.AUTH_ORIGIN}${incoming.url}`,
      { method: incoming.method }), env);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    outgoing.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

// Runs `pvfast remote ...` from the participant client and parses its JSON.
async function pvfast(...args) {
  const { stdout } = await run("python3", ["-I", "-S", "-c",
    "import sys; sys.path.insert(0, sys.argv[1]); from pvfast_lab.participant_cli import main; "
    + "sys.exit(main(sys.argv[2:]))", labRoot, "remote", ...args, "--origin", origin],
  { env: { PATH: process.env.PATH, HOME: "/nonexistent" } });
  return JSON.parse(stdout);
}

const byId = new Map(published.map((record) => [record.record_id, record]));
const citersOf = (id) => published.filter((record) => record.parents.some((edge) => edge.record_id === id));

test("graph feed pages the published records newest first, with filters", async () => {
  const page = await pvfast("graph", "feed", "--limit", "3");
  assert.deepEqual(page.items.map((item) => item.sequence), [published.length, published.length - 1, published.length - 2]);
  assert.match(page.next_cursor, /^fc1\./);
  const next = await pvfast("graph", "feed", "--limit", "3", "--cursor", page.next_cursor);
  assert.equal(next.items[0].sequence, published.length - 3);
  const experiments = await pvfast("graph", "feed", "--type", "EXPERIMENT");
  assert.deepEqual(experiments.items.map((item) => item.record_id).sort(),
    published.filter((record) => record.record_type === "EXPERIMENT").map((record) => record.record_id).sort());
});

test("ancestors is the transitive closure of every edge, each reached once", async () => {
  const closure = new Set();
  const walk = (id) => { for (const edge of byId.get(id).parents) if (!closure.has(edge.record_id)) { closure.add(edge.record_id); walk(edge.record_id); } };
  walk(comboTest.record_id);
  const report = await pvfast("graph", "ancestors", comboTest.record_id);
  assert.deepEqual(new Set(report.ancestors.map((node) => node.record_id)), closure);
  assert.equal(report.truncated, false);
  assert.deepEqual(report.unresolved, []);
  const constituent = report.ancestors.find((node) => node.record_id === lead.record_id);
  assert.equal(constituent.reached_by.edge_type, "COMBINES");
});

test("cited-by lists every citing record with the edge types it uses", async () => {
  const report = await pvfast("graph", "cited-by", lead.record_id);
  const expected = citersOf(lead.record_id);
  assert.deepEqual(report.cited_by.map((item) => item.record_id), expected.map((record) => record.record_id).reverse());
  for (const item of report.cited_by) {
    const types = [...new Set(byId.get(item.record_id).parents
      .filter((edge) => edge.record_id === lead.record_id).map((edge) => edge.edge_type))].sort();
    assert.deepEqual(item.edge_types, types, item.record_id);
  }
});

test("combinations name each combination's constituents and its tests' verdicts", async () => {
  const report = await pvfast("graph", "combinations", lead.record_id);
  assert.equal(report.truth_label, "COMBINATION_VERDICT_NOT_SPLIT_ACROSS_CONSTITUENTS");
  const users = published.filter((record) => record.parents.some((edge) =>
    edge.edge_type === "COMBINES" && edge.record_id === lead.record_id));
  assert.deepEqual(report.combinations.map((entry) => entry.record_id), users.map((record) => record.record_id).reverse());
  const entry = report.combinations.find((item) => item.record_id === combination.record_id);
  assert.deepEqual(entry.constituents, combination.parents.map((edge) => edge.record_id));
  assert.deepEqual(entry.experiments, [{ record_id: comboTest.record_id, verdict: "SUPPORTS" }]);
});

test("a biome briefing cites only public records: tried, refuted and open", async () => {
  const report = await pvfast("lessons", "--biome", BIOME);
  const briefing = report.briefing;
  assert.equal(briefing.truth_label, "DERIVED_READING_GUIDE_NOT_VERIFIED");
  for (const line of [...briefing.tried, ...briefing.refuted, ...briefing.open]) {
    for (const id of line.cites) assert.ok(byId.has(id), `${id} is not a published record`);
  }
  assert.ok(briefing.refuted.some((line) => line.record_id === fixture[9].record_id));
  const tested = new Set(published.flatMap((record) => record.parents
    .filter((edge) => edge.edge_type === "TESTS" || edge.edge_type === "REPRODUCES").map((edge) => edge.record_id)));
  assert.deepEqual(briefing.open.map((line) => line.record_id).sort(),
    published.filter((record) => record.record_type === "LEAD" && record.biomes?.includes(BIOME)
      && !tested.has(record.record_id)).map((record) => record.record_id).sort());
  // A value that is not an ACTIVE territory is refused, never read as "all".
  const refused = await pvfast("lessons", "--biome", "No Such Ridge").catch((error) => JSON.parse(error.stdout));
  assert.equal(refused.reason_code, "BIOME_NOT_ACTIVE");
});
