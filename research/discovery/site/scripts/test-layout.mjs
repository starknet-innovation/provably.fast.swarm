#!/usr/bin/env node

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalBytes, createLayout } from "./layout-graph.mjs";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const projectionPath = resolve(scriptDirectory, "../../artifacts/demo/site-index.json");
const projection = JSON.parse(await readFile(projectionPath, "utf8"));
const clone = (value) => structuredClone(value);

const first = canonicalBytes(await createLayout(projection));
const second = canonicalBytes(await createLayout(projection));
assert.equal(second, first, "repeated ELK layout must be byte-identical");
const stageRank = new Map(["ORIGIN", "HYPOTHESIS", "EXPERIMENT", "REPRODUCTION", "GATE"].map((stage, index) => [stage, index]));
const positionOrder = JSON.parse(first).nodes.slice().sort((left, right) => left.x - right.x || left.y - right.y);
for (let index = 1; index < positionOrder.length; index += 1) {
  assert.ok(
    stageRank.get(positionOrder[index].stage) >= stageRank.get(positionOrder[index - 1].stage),
    "presentation stages must never move backwards across the layout",
  );
}

const permuted = clone(projection);
permuted.research_graph.nodes.reverse();
permuted.research_graph.edges.reverse();
assert.equal(
  canonicalBytes(await createLayout(permuted)),
  first,
  "source-array order must not affect the generated layout",
);

const empty = clone(projection);
empty.research_graph.nodes = [];
empty.research_graph.edges = [];
const emptyLayout = await createLayout(empty);
assert.deepEqual(emptyLayout.nodes, [], "an honest empty frontier must produce no visual nodes");
assert.deepEqual(emptyLayout.edges, [], "an honest empty frontier must produce no visual edges");
assert.ok(emptyLayout.canvas.width > 0 && emptyLayout.canvas.height > 0, "an empty frontier must retain a stable canvas");

const unknownNode = clone(projection);
unknownNode.research_graph.nodes[0].type = "UNKNOWN_NODE_TYPE";
await assert.rejects(createLayout(unknownNode), /invalid or duplicate node/);

const duplicateNode = clone(projection);
duplicateNode.research_graph.nodes.push(clone(duplicateNode.research_graph.nodes[0]));
await assert.rejects(createLayout(duplicateNode), /invalid or duplicate node/);

const danglingEdge = clone(projection);
danglingEdge.research_graph.edges[0].target = `rgr1_${"0".repeat(64)}`;
await assert.rejects(createLayout(danglingEdge), /unknown or dangling edge/);

process.stdout.write("graph layout determinism: ok\n");

// Exercise the actual workshop solver (cn-layout.js), independently of the pinned ELK layout.
// A large fan-in spread across territories used to explode to million-unit
// coordinates, so fitting the graph made its records effectively invisible.
const { runInNewContext } = await import("node:vm");
const workshopSource = await readFile(resolve(scriptDirectory, "../v2.js"), "utf8");
const layoutSource = await readFile(resolve(scriptDirectory, "../cn-layout.js"), "utf8");
// The file as the page reads it: window.PvfastCnLayout, with its own address for the worker.
const pageLayout = () => {
  const window = {};
  runInNewContext(layoutSource, { window, document: { currentScript: { src: "https://example.test/cn-layout.js?v=1" } } });
  return window.PvfastCnLayout;
};
const solver = pageLayout().cnLayout;
const hubGraph = () => {
  const nodes = Array.from({ length: 500 }, (_, i) => ({ r: i === 250 ? 90 : 12, band: i % 3 }));
  const links = nodes.filter((_, i) => i !== 250).map((s) => ({ s, t: nodes[250] }));
  return { nodes, links };
};
const hub = hubGraph();
solver(hub.nodes, hub.links, 3);
for (const node of hub.nodes) {
  assert.ok(Number.isFinite(node.x) && Number.isFinite(node.y), "hub layout stays finite");
  assert.ok(Math.abs(node.x) < 20000 && Math.abs(node.y) < 20000, "hub records stay within a usable viewport span");
}
const repeat = hubGraph();
solver(repeat.nodes, repeat.links, 3);
assert.deepEqual(repeat.nodes.map(({ x, y }) => [x, y]), hub.nodes.map(({ x, y }) => [x, y]), "workshop layout remains deterministic");
console.log("workshop hub layout: ok");

// A dense real season (internal #707): two records starting almost on top of each other must not fling
// either one out, or Fit frames the outlier and the graph shrinks to a speck.
const season = JSON.parse(await readFile(resolve(scriptDirectory, "fixtures/layout-memory-season.json"), "utf8"));
const seasonNodes = season.nodes.map((band) => ({ band, builtOn: 0 }));
const seasonLinks = season.links.map(([s, t]) => { seasonNodes[s].builtOn += 1; return { s: seasonNodes[s], t: seasonNodes[t] }; });
for (const d of seasonNodes) d.r = 12 + 5 * Math.sqrt(d.builtOn);
const seasonBox = solver(seasonNodes, seasonLinks, season.bands);
for (const d of seasonNodes) assert.ok(Math.abs(d.x) < 3 * seasonBox.W && Math.abs(d.y) < 3 * seasonBox.H, `a dense season's records stay near the layout box (${Math.round(d.x)}, ${Math.round(d.y)})`);
console.log("dense season layout: ok");

// In a worker the file answers each message with its records' places, as the page's solver lays
// them out, and hands the answer over rather than copying it.
{
  const posted = [];
  const self = { postMessage: (message, transfer) => posted.push({ message, transfer }) };
  runInNewContext(layoutSource, { self });
  self.onmessage({ data: { id: 7, r: seasonNodes.map((d) => d.r), band: season.nodes, links: season.links, bands: season.bands } });
  assert.equal(posted.length, 1);
  assert.equal(posted[0].message.id, 7);
  assert.deepEqual(Array.from(posted[0].message.xy), seasonNodes.flatMap(({ x, y }) => [x, y]), "the worker's layout is the solver's");
  assert.equal(posted[0].transfer[0], posted[0].message.xy.buffer);
}
console.log("layout worker: ok");

// A kept layout (cnLayoutKept) comes back at once, exactly as the solver laid it out; any change to
// what the solver reads, or a store that is off, holds junk or a hole, solves it again: in one
// worker for the page, or on the page when no worker starts or the one it has fails.
{
  const keptSource = workshopSource.slice(workshopSource.indexOf("  // The records' places come from cn-layout.js's solver"), workshopSource.indexOf("  const cnPath"));
  const workers = [];
  class FileWorker {
    constructor(src) {
      this.src = src; this.jobs = 0; workers.push(this);
      this.self = { postMessage: (message) => setTimeout(() => this.onmessage({ data: message }), 0) };
      runInNewContext(layoutSource, { self: this.self });
    }
    postMessage(data) { this.jobs += 1; setTimeout(() => this.self.onmessage({ data: structuredClone(data) }), 0); }
  }
  class FailingWorker { postMessage() { setTimeout(() => this.onerror(new Event("error")), 0); } }
  const page = (context) => runInNewContext(`${keptSource}\ncnLayoutKept`, { window: { PvfastCnLayout: pageLayout() }, setTimeout, ...context });
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)) };
  const memoryGraph = () => {
    const nodes = season.nodes.map((band, i) => ({ band, builtOn: 0, i }));
    const links = season.links.map(([s, t]) => { nodes[s].builtOn += 1; return { s: nodes[s], t: nodes[t] }; });
    for (const d of nodes) d.r = 12 + 5 * Math.sqrt(d.builtOn);
    return { nodes, links };
  };
  const laid = (kept) => { const { nodes, links } = memoryGraph(); return kept(nodes, links, season.bands); };
  const expected = seasonNodes.flatMap(({ x, y }) => [x, y]);
  const kept = page({ localStorage: storage, Worker: FileWorker });
  const first = laid(kept);
  assert.equal(typeof first.then, "function", "a new layout comes later");
  assert.deepEqual([...await first], expected, "the first draw is the solver's");
  assert.equal(workers.length, 1);
  assert.equal(workers[0].src, "https://example.test/cn-layout.js?v=1", "the worker runs the file the page read");
  const again = laid(kept);
  assert.ok(Array.isArray(again), "a kept layout comes back at once");
  assert.deepEqual([...again], expected, "a kept layout is the same layout");
  assert.equal(workers[0].jobs, 1, "a kept layout is not solved again");
  const changed = memoryGraph(); changed.nodes[3].r += 5;
  await kept(changed.nodes, changed.links, season.bands);
  assert.equal(workers.length, 1, "one worker serves the page");
  assert.equal(workers[0].jobs, 2, "a changed record is solved again");
  assert.equal(JSON.parse(store.get("pf-cn-layouts")).length, 2, "both layouts are kept");
  const holed = JSON.parse(store.get("pf-cn-layouts")); holed[1].xy[0] = null; store.set("pf-cn-layouts", JSON.stringify(holed));
  assert.deepEqual([...await laid(kept)], expected, "a kept layout with a hole lays out afresh");
  assert.equal(workers[0].jobs, 3);
  store.set("pf-cn-layouts", "{junk");
  assert.deepEqual([...await laid(kept)], expected, "junk in the store lays out afresh");
  const off = page({ localStorage: { getItem: () => { throw new Error("off"); }, setItem: () => { throw new Error("off"); } }, Worker: FileWorker });
  assert.deepEqual([...await laid(off)], expected, "storage off lays out afresh");
  store.clear();
  assert.deepEqual([...await laid(page({ localStorage: storage }))], expected, "with no worker the page lays it out");
  store.clear();
  assert.deepEqual([...await laid(page({ localStorage: storage, Worker: FailingWorker }))], expected, "a worker that fails leaves it to the page");
  // A small graph is solved on the page at once, with no worker.
  const small = Array.from({ length: 40 }, (_, i) => ({ r: 12, band: i % 2 }));
  const smallLinks = small.slice(1).map((d, i) => ({ s: small[i], t: d }));
  const quick = page({ localStorage: storage, Worker: FileWorker }), before = workers.length;
  const now = quick(small, smallLinks, 2);
  assert.ok(Array.isArray(now), "a small graph comes back at once");
  solver(small, smallLinks, 2);
  assert.deepEqual([...now], small.flatMap(({ x, y }) => [x, y]), "as the solver lays it out");
  assert.equal(workers.length, before, "with no worker");
}
console.log("kept layout: ok");

// Live graph pages are guessed a wave at a time but chained exactly as the
// serial walk: only a cursor an earlier page names is used.
const pagingSource = workshopSource.slice(workshopSource.indexOf("  // A paged list read as fast"), workshopSource.indexOf("  function liveAuthor("));
const DIGEST_HEX = "b".repeat(64);
const pagedRecords = async (sequences, { snapshotAt = () => "a".repeat(64), failAt = new Set() } = {}) => {
  const asked = [];
  const liveJson = async (path) => {
    const cursor = Number(new URL(path, "https://x").searchParams.get("cursor")); asked.push(cursor);
    if (failAt.has(cursor)) throw new Error(`page ${cursor} failed`);
    // As the Worker: the cursor is the last published sequence (1-based), a record's own is 0-based.
    const page = sequences.filter((s) => s + 1 > cursor).slice(0, 100);
    const last = page.length === 100 && page[99] !== sequences[sequences.length - 1] ? page[99] + 1 : null;
    return { schema_version: 1, campaign_digest: DIGEST_HEX, snapshot_id: snapshotAt(cursor), records: page.map((sequence) => ({ sequence })), next_cursor: last };
  };
  const walk = runInNewContext(`${pagingSource}\nliveRecordsFor`, {
    liveJson, LIVE_PAGES: 50, DIGEST: /^[0-9a-f]{64}$/, isCount: (v, min = 0) => Number.isSafeInteger(v) && v >= min,
    liveFail: (why) => { throw new Error(why); },
  });
  const { records } = await walk(DIGEST_HEX);
  return { sequences: Array.from(records, (r) => r.sequence), asked };
};
const dense = Array.from({ length: 545 }, (_, i) => i);
const densePages = await pagedRecords(dense);
assert.deepEqual(densePages.sequences, dense, "parallel paging keeps every record in order");
assert.ok(densePages.asked.length <= 12, "a 545-record graph takes at most two waves");
const gapped = [...Array.from({ length: 150 }, (_, i) => i * 2), ...Array.from({ length: 100 }, (_, i) => 400 + i)];
assert.deepEqual((await pagedRecords(gapped)).sequences, gapped, "a cursor off the guessed grid is fetched in turn");
assert.equal((await pagedRecords(dense, { failAt: new Set([700]) })).sequences.length, 545, "an unused guess may fail");
await assert.rejects(pagedRecords(dense, { failAt: new Set([300]) }), /page 300 failed/, "a used page's failure fails closed");
await assert.rejects(pagedRecords(dense, { snapshotAt: (c) => (c >= 300 ? "c" : "a").repeat(64) }), /moved while paging/, "a snapshot change fails closed");
// A list whose first page has no cursor (the contribution feed) still reads its first page.
const guessedPages = runInNewContext(`${workshopSource.slice(workshopSource.indexOf("  let crowded = false;"), workshopSource.indexOf("  async function liveRecordsFor("))}\nguessedPages`);
const feedAsked = [];
const feedPage = guessedPages(async (cursor) => { feedAsked.push(cursor); return { cursor }; }, (cursor, k) => (cursor ? `${cursor}-${k}` : null));
assert.equal((await feedPage(null)).cursor, null, "the first page is read with no cursor");
assert.deepEqual(feedAsked, [null], "no guesses are made from no cursor");
await feedPage("c"); assert.deepEqual(feedAsked, [null, "c", "c-1", "c-2", "c-3", "c-4", "c-5"], "a cursor brings the next five guesses");
// A crowded wave can miss the deadline on a slow link: a page the walk needs is asked for again,
// alone, and the walk still completes.
let inFlight = 0;
const slowLink = guessedPages(async (at) => { inFlight += 1; await new Promise((r) => setTimeout(r, 1)); const crowded = inFlight > 1; inFlight -= 1; if (crowded) throw new Error("deadline"); return { at, next: at < 500 ? at + 100 : null }; }, (at, k) => at + k * 100);
const walked = []; for (let at = 0; at !== null; ) { const page = await slowLink(at); walked.push(page.at); at = page.next; }
assert.deepEqual(walked, [0, 100, 200, 300, 400, 500], "every page is read even when every wave fails");
const slowAsked = []; const afterSlow = guessedPages(async (at) => { slowAsked.push(at); return { at }; }, (at, k) => at + k * 100);
await afterSlow(0); assert.deepEqual(slowAsked, [0], "once a wave has failed, lists read one page at a time");
// Every address prefetches the open challenge's graph, which the leader card reads (liveOnce
// keeps a repeat to one read). A research address also prefetches its own graph, map and
// biomes: the one its scope names, else this site's own challenge, else the open challenge
// among this site's, never another site's graph.
const prefetchSource = workshopSource.slice(workshopSource.indexOf("  function prefetchResearch("), workshopSource.indexOf("  const liveData = new Map();"));
const prefetched = (hash, siteId, site, topicSite = null, routeName = "home", isPrivate = false) => {
  const asked = [];
  const run = runInNewContext(`${prefetchSource}\nprefetchResearch`, {
    location: { hash }, SITE_ID: siteId, site, topicSite, route: () => ({ name: routeName }), PRIVATE: isPrivate,
    loadGraphData: () => { asked.push("pinned"); return Promise.resolve(); },
    liveOnce: (kind, digest) => asked.push(`${kind}:${digest}`), loadScript: (src) => { asked.push(`script:${src}`); return Promise.resolve(); },
    LIVE_GRAPH: { "proven-mca-graph-v1": "MATH", "stwo-privacy-provable-100-whole-proof-v1": "WP", "stwo-privacy-whole-proof-internal-v1": "WP" },
    SEASON_HISTORY: { "stwo-privacy-provable-100-whole-proof-v1": "h.json" },
  });
  run([{ campaign_id: "proven-mca-graph-v1", status: "OPEN", site: "starks.provably.fast" }, { campaign_id: "stwo-privacy-provable-100-whole-proof-v1", status: "OPEN", site: "stwo.provably.fast" }]);
  return asked;
};
const stwoSite = { site: "stwo.provably.fast" };
const compiler = "script:world-compiler.js";
assert.deepEqual(prefetched("#/workshop", null, stwoSite, null, "workshop"), ["graph:WP", "graph:WP", "map:WP", "biomes:WP", compiler, "results:WP"], "the shared board's open challenge, not the mathematics site's");
assert.deepEqual(prefetched("#/c/stwo-privacy-whole-proof-internal-v1/workshop?view=map", null, stwoSite, null, "workshop"), ["graph:WP", "graph:WP", "map:WP", "biomes:WP", compiler, "results:WP"], "the scoped challenge");
const starks = { site: "starks.provably.fast" }, mathematics = { campaign_id: "proven-mca-graph-v1", topic: "MATHEMATICS" };
assert.deepEqual(prefetched("#/workshop", "proven-mca-graph-v1", starks, mathematics, "workshop"), ["graph:MATH", "graph:MATH", "map:MATH", "biomes:MATH", compiler], "a topic site's own graph, with no season results");
assert.deepEqual(prefetched("#/people", null, stwoSite, null, "people"), ["graph:WP"], "any other address prefetches only the leader card's graph");
// A topic site shows its research page with no #/workshop (starks.provably.fast/workshop): its map
// starts with the boot reads, not after the event pages. Its people, threads and join do not.
assert.deepEqual(prefetched("", "proven-mca-graph-v1", starks, mathematics, "home"), ["graph:MATH", "graph:MATH", "map:MATH", "biomes:MATH", compiler], "a topic site's research page without a hash");
for (const name of ["people", "person", "thread", "join"]) {
  assert.deepEqual(prefetched(`#/${name}`, "proven-mca-graph-v1", starks, mathematics, name), name === "person" ? ["graph:MATH", "pinned"] : ["graph:MATH"], `a topic site's ${name} page reads no map`);
}
// A person's page reads the pinned graph beside the boot reads, for the roles in its header;
// a private workspace has none.
assert.deepEqual(prefetched("#/people/alice", null, stwoSite, null, "person"), ["graph:WP", "pinned"], "a person's page reads the pinned graph early");
assert.deepEqual(prefetched("#/people/alice", null, stwoSite, null, "person", true), ["graph:WP"], "a private workspace reads no pinned graph");
console.log("live graph paging: ok");

// A log longer than the walk boots with its newest window (bulletin.ts bootEventPages): the page
// reads the tail, keeps the window's full pages and its last page while nothing newer was posted,
// and reads any other page.
const eventsSource = workshopSource.slice(workshopSource.indexOf("  const EVENT_PAGES = 40;"), workshopSource.indexOf("  // provably.fast lists the shared board"));
const windowRead = async (held, newest) => {
  const asked = [];
  const pageFor = (at) => ({ events: [at + 1, at + 50].filter((s) => s <= newest).map((sequence) => ({ sequence })), next_cursor: at + 100 < newest ? at + 100 : null });
  const load = runInNewContext(`${eventsSource}\nloadEvents`, {
    withFallback: (read) => read(), topicSite: { topic: "MATHEMATICS" }, B: { validateEventList: (list) => list },
    fromBoot: () => { throw new Error("the walk ran"); }, guessedPages: () => null,
    getJson: async (path) => {
      const query = new URL(path, "https://x").searchParams; asked.push(query.get("tail") ? "tail" : Number(query.get("since")));
      return query.get("tail") ? { events: [{ sequence: newest }], next_cursor: null } : pageFor(Number(query.get("since")));
    },
  });
  const events = await load({ events: null, recent_events: held });
  return { asked, sequences: events.map((e) => e.sequence) };
};
const windowAt = (newest) => {
  const from = Math.max(0, Math.floor((newest - 4000) / 100) * 100), count = Math.min(41, Math.ceil((newest - from) / 100) + 1);
  return { newest, pages: Array.from({ length: count }, (_, k) => from + k * 100).map((at) => ({ at, page: { events: [at + 1, at + 50].filter((s) => s <= newest).map((sequence) => ({ sequence })), next_cursor: at + 100 < newest ? at + 100 : null } })) };
};
const current = await windowRead(windowAt(14950), 14950);
assert.deepEqual(current.asked, ["tail"], "a current window is read whole from the boot");
const moved = await windowRead(windowAt(14950), 15120);
assert.deepEqual(moved.asked, ["tail", 14900, 15000, 15100], "newer posts: the old last page and the pages after it are read");
assert.equal(moved.sequences.at(-1), 15101, "the newest events are in");
assert.ok(moved.sequences.every((s, i, all) => i === 0 || s > all[i - 1]), "in sequence order, once each");
console.log("boot event window: ok");

// Season view: an experiment's season is the one whose history names its job's digest; it brings
// every record it builds on; anything else goes by the day it was admitted.
const seasonSource = workshopSource.slice(workshopSource.indexOf("  function seasonNodeIds("), workshopSource.indexOf("  // Without its results"));
const seasonNodeIds = runInNewContext(`${seasonSource}\nseasonNodeIds`);
const seasons = [
  { id: "s1", opened: "2026-09-28", digests: new Set(["d1"]) },
  { id: "s2", opened: "2026-10-12", digests: new Set(["d2"]) },
];
const node = (id, type, day, payload = null) => ({ id, type, admitted_at: `${day}T09:00:00Z`, payload });
const seasonGraph = {
  nodes: [
    node("early", "LEAD", "2026-09-01"), node("root", "LEAD", "2026-10-01"), node("child", "LEAD", "2026-10-02"),
    node("e1", "EXPERIMENT", "2026-10-03", { attempt_id: "j1", attempt_record_digest: "r1" }),
    node("late", "EXPERIMENT", "2026-10-11", { attempt_id: "j2", attempt_record_digest: "r2" }),
    node("forged", "EXPERIMENT", "2026-10-13", { attempt_id: "j3", attempt_record_digest: "not-r3" }),
    node("stray", "EXPERIMENT", "2026-10-04", { attempt_id: "j4", attempt_record_digest: "r4" }),
    node("idle", "LEAD", "2026-10-12"), node("redacted", "EXPERIMENT", "2026-10-05"),
  ],
  edges: [{ source: "root", target: "child" }, { source: "child", target: "e1" }, { source: "root", target: "late" }],
};
const resultRows = [
  { job_id: "j1", result_digest: "r1", campaign_digest: "d1" },
  { job_id: "j2", result_digest: "r2", campaign_digest: "d2" },
  { job_id: "j3", result_digest: "r3", campaign_digest: "d1" },
  { job_id: "j4", result_digest: "r4", campaign_digest: "unknown" },
];
const seasonOf = (id) => [...seasonNodeIds(seasonGraph, id, seasons, resultRows)].sort();
assert.deepEqual(seasonOf("s1"), ["child", "e1", "early", "redacted", "root", "stray"], "season 1: its experiments, what they build on, and records by admission day");
assert.deepEqual(seasonOf("s2"), ["forged", "idle", "late", "root"], "season 2: an experiment goes by its job's digest, not its admission day, and brings its ancestors");
console.log("season view: ok");

// Graph tabs: a track's seasons share one tab led by its open season, "All seasons" follows the
// tracks, and the address decides which tab is current.
const tabSource = workshopSource.slice(workshopSource.indexOf("  const TRACKS = ["), workshopSource.indexOf("  async function liveResultsFor("))
  + workshopSource.slice(workshopSource.indexOf("  const GRAPH_LABEL = "), workshopSource.indexOf("  function graphTabs("));
const graphTabList = runInNewContext(`${tabSource}\ngraphTabList`, { LIVE_GRAPH: { "stwo-privacy-provable-100-whole-proof-v1": "g", "stwo-privacy-provable-whole-proof-v1": "g", "stwo-privacy-whole-proof-internal-v1": "g" } });
const challenge = (campaign_id, status, name = campaign_id) => ({ campaign_id, status, name });
const listed = [challenge("stwo-privacy-provable-100-whole-proof-v1", "OPEN"), challenge("stwo-privacy-provable-whole-proof-v1", "CLOSED"),
  challenge("stwo-privacy-whole-proof-internal-v1", "CLOSED"), challenge("stwo-simd-kernel-linux-x86-v1", "CLOSED")];
const tabModel = { challenges: listed, challengeById: new Map(listed.map((c) => [c.campaign_id, c])) };
const tabsAt = (scopeId, all) => JSON.parse(JSON.stringify(graphTabList(tabModel, scopeId, all)));
const plain = tabsAt(null, false);
assert.deepEqual(plain.map((t) => t.label), ["Proof time · open", "Peak memory", "All seasons", "SIMD kernel"], "one tab per track, then the unsplit graph, then the pinned challenge");
assert.deepEqual(plain.map((t) => t.href), ["#/c/stwo-privacy-provable-100-whole-proof-v1/workshop", "#/c/stwo-privacy-whole-proof-internal-v1/workshop", "#/workshop?season=all", "#/c/stwo-simd-kernel-linux-x86-v1/workshop"], "a track's tab leads to its open season");
assert.deepEqual(plain.map((t) => t.current), [true, false, false, false], "the unscoped page is the open track");
assert.deepEqual(tabsAt("stwo-privacy-provable-whole-proof-v1", false).map((t) => t.current), [true, false, false, false], "a closed season of the open track keeps its track current");
assert.deepEqual(tabsAt(null, true).map((t) => t.current), [false, false, true, false], "season=all is the unsplit tab");
assert.deepEqual(tabsAt("stwo-simd-kernel-linux-x86-v1", false).map((t) => t.current), [false, false, false, true], "the pinned challenge");
const onStwo = JSON.parse(JSON.stringify(graphTabList(tabModel, "stwo-privacy-provable-100-whole-proof-v1", false, "stwo-privacy-provable-100-whole-proof-v1")));
assert.equal(onStwo[0].href, "#/workshop", "on the site that is the open season, its tab is the site's own research address");
assert.equal(onStwo[0].current, true, "and it is current there");
const siteLinkSource = workshopSource.slice(workshopSource.indexOf("  function graphSiteLinks("), workshopSource.indexOf("  function graphTabs("));
const graphSiteLinks = runInNewContext(`${siteLinkSource}\ngraphSiteLinks`, { LIVE_GRAPH: { "stwo-a": "g" } });
const awayFrom = (elsewhere) => JSON.parse(JSON.stringify(graphSiteLinks({ elsewhere })));
assert.deepEqual(awayFrom([{ campaign_id: "proven-mca-graph-v1", site: "starks.provably.fast", topic: "MATHEMATICS", graph_digest: "e" }]),
  [{ label: "Mathematics research ↗ starks.provably.fast", href: "https://starks.provably.fast/workshop" }], "the Stwo page links the mathematics site's research");
assert.deepEqual(awayFrom([{ campaign_id: "stwo-a", site: "stwo.provably.fast" }, { campaign_id: "stwo-b", site: "stwo.provably.fast", graph_digest: "g2" }, { campaign_id: "none", site: "x.provably.fast" }]),
  [{ label: "Stwo proof research ↗ stwo.provably.fast", href: "https://stwo.provably.fast/workshop" }], "one link per site, only sites with a graph");
console.log("graph tabs: ok");

// Link weights: evidence is how far an experiment's measured time moved when its interval
// excludes no change; influence is how much later work descends; a link has the mean of both.
const weightSource = workshopSource.slice(workshopSource.indexOf("  function linkWeights("), workshopSource.indexOf("  // Without its results or histories"));
const linkWeights = runInNewContext(`${weightSource}\nlinkWeights`);
const expNode = (id, job, digest) => ({ id, type: "EXPERIMENT", payload: { attempt_id: job, attempt_record_digest: digest } });
const weightGraph = {
  nodes: [{ id: "root", type: "LEAD" }, { id: "mid", type: "LEAD" }, { id: "leaf", type: "LEAD" },
    expNode("big", "j1", "r1"), expNode("tie", "j2", "r2"), expNode("forged", "j3", "wrong")],
  edges: [{ source: "root", target: "mid" }, { source: "mid", target: "leaf" }, { source: "mid", target: "big" }, { source: "mid", target: "tie" }, { source: "leaf", target: "forged" }],
};
const resultRow = (job, digest, ratio, low, high) => ({ job_id: job, result_digest: digest, result_json: JSON.stringify({ primary_ratio: ratio, lower95: low, upper95: high }) });
const weighed = linkWeights(weightGraph, [resultRow("j1", "r1", 0.7, 0.69, 0.71), resultRow("j2", "r2", 0.99, 0.95, 1.03), resultRow("j3", "r3", 0.7, 0.69, 0.71)]);
const w = (s, t) => weighed.get(`${s}\u0000${t}`);
// Measured: big and tie (forged's result does not match it). Under mid: both, so mid scores 2.
const one = Math.log(2) / Math.log(3);
assert.equal(w("root", "mid"), 1, "a link into the most measured work is full influence");
assert.equal(w("mid", "leaf"), 0, "work with no measured experiment below it has no influence, however many records build on it");
assert.ok(Math.abs(w("mid", "big") - (one + 1) / 2) < 1e-9, "a decisive 30% move is full evidence");
assert.ok(Math.abs(w("mid", "tie") - one / 2) < 1e-9, "an interval spanning no change is no evidence");
assert.equal(w("leaf", "forged"), 0, "a result that does not match its record counts for nothing");
assert.ok([...weighed.values()].every((v) => v >= 0 && v <= 1));
assert.equal(linkWeights(weightGraph, []), null, "with no measured results the links draw as before");
// In the memory season the goal is peak memory: a run that cut the peak 20% with time unchanged is
// full evidence there, and none in a time season.
const memoryGraph = { nodes: [{ id: "l", type: "LEAD" }, expNode("m", "jm", "rm"), expNode("bare", "jb", "rb")], edges: [{ source: "l", target: "m" }, { source: "l", target: "bare" }] };
const memoryRow = { job_id: "jm", result_digest: "rm", campaign_digest: "MEM", result_json: JSON.stringify({ primary_ratio: 1, lower95: 0.98, upper95: 1.02, peak_memory_bytes: 800, frontier_peak_memory_bytes: 1000 }) };
const bareRow = { job_id: "jb", result_digest: "rb", campaign_digest: "MEM", result_json: JSON.stringify({ primary_ratio: 0.7, lower95: 0.69, upper95: 0.71 }) };
const inMemory = linkWeights(memoryGraph, [memoryRow, bareRow], new Set(["MEM"]));
const inTime = linkWeights(memoryGraph, [memoryRow, bareRow], new Set());
const toM = (map) => map.get("l\u0000m");
assert.ok(Math.abs(toM(inMemory) - (Math.log(2) / Math.log(2) + 1) / 2) < 1e-9, "a 20% lower peak is full evidence in the memory season");
// In a time season both runs are measured (bare by its decisive time), so m's influence is ln 2 / ln 3.
assert.ok(Math.abs(toM(inTime) - Math.log(2) / Math.log(3) / 2) < 1e-9, "the same run's unchanged time is no evidence in a time season");
assert.equal(inMemory.get("l\u0000bare"), 0, "a memory-season run without peaks is not evidence, whatever its time");
console.log("link weights: ok");

// CSV export: one row per record and per link, the evaluator's numbers only, safe to open.
const graphCsv = runInNewContext(`${weightSource}\ngraphCsv`);
const nodeEvidence = runInNewContext(`${weightSource}\nnodeEvidence`);
const rows = [resultRow("j1", "r1", 0.7, 0.69, 0.71), resultRow("j2", "r2", 0.99, 0.95, 1.03), resultRow("j3", "r3", 0.7, 0.69, 0.71)];
const csvGraph = { nodes: weightGraph.nodes.map((n, i) => ({ ...n, sequence: i + 1, admitted_at: "2026-10-15T00:00:00Z",
    title: n.id === "root" ? '=HYPERLINK("x"), with "quotes"' : n.id, author: { contributor: "github-1", model: null }, biomes: n.id === "root" ? ["bim1_a"] : [] })),
  edges: weightGraph.edges.map((e) => ({ ...e, type: "DERIVED_FROM" })) };
const csv = graphCsv(csvGraph, nodeEvidence(csvGraph, rows), linkWeights(csvGraph, rows), new Map([["bim1_a", "Memory"]]));
const records = csv.records.trimEnd().split("\r\n");
assert.equal(records.length, 1 + csvGraph.nodes.length, "one row per record");
assert.equal(csv.links.trimEnd().split("\r\n").length, 1 + csvGraph.edges.length, "one row per link");
assert.ok(records[1].startsWith(`root,1,LEAD,"'=HYPERLINK(""x""), with ""quotes""",`), "a formula is defused and quotes are escaped");
assert.ok(records[1].includes(",Memory,0,1,2,"), "territory by name, link counts, measured work below it");
const big = records.find((r) => r.startsWith("big,"));
assert.ok(big.endsWith(",1,1.000,0.7,0.69,0.71,,"), "a measured experiment carries its evidence and interval");
assert.ok(records.find((r) => r.startsWith("forged,")).endsWith(",0,,,,,,"), "a result that does not match its record is not exported");
assert.equal(graphCsv(csvGraph, null, null, new Map()).records.split("\r\n")[2].split(",").length, 17, "without results the numbers are empty, not zero");
assert.ok(graphCsv(csvGraph, null, null, new Map()).links.includes("root,mid,DERIVED_FROM,\r\n"), "without weights a link's weight is empty");
console.log("graph csv: ok");

// The readable default: a lineage link another path makes is implied, an evidence link never is,
// and a link into work with no measured experiment below it is quiet.
const pruneSource = workshopSource.slice(workshopSource.indexOf("  function cnPrune("), workshopSource.indexOf("  // Territories keep their own background colour"));
const cnPrune = runInNewContext(`${pruneSource}\ncnPrune`);
const link = (src, dst, type = "DERIVED_FROM") => ({ src, dst, type });
const pruned = cnPrune([link("a", "b"), link("b", "c"), link("a", "c"), link("a", "c", "TESTS"), link("c", "d"), link("a", "e", "COMBINES")],
  { evaluated: (id) => ({ a: 1, b: 1, c: 1, d: 1, e: 0 })[id] });
assert.deepEqual(pruned.map((l) => l.implied), [false, false, true, false, false, false], "only the lineage shortcut a→c is implied");
assert.deepEqual(pruned.map((l) => l.quiet), [false, false, false, false, false, true], "a link into unmeasured work is quiet");
assert.ok(cnPrune([link("a", "b")], null).every((l) => !l.quiet), "without results nothing is quiet");
console.log("graph pruning: ok");
