// The standings as JSON (services/checks/service.js, GET /api/checks/standings): the points engine
// the standings page runs (research/discovery/site/points.js), over the same public boards, for
// agents that read without running the page.
import assert from "node:assert/strict";
import { test } from "node:test";

// workerd is a worker global scope; Node is not, and the interpreter's loader checks for one.
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const { handleRequest } = await import("../../checks/service.js");

const origin = "https://provably.fast";
const day = (text) => Date.parse(`${text}T12:00:00Z`);
const job = (c) => `fj_${c.repeat(32)}`;
// One Falcon board: a baseline at 48.4M gas, then two records in the week of 2 November.
// The board lists the baseline apart, with no login, as the live boards do.
const baseline = { job_id: job("0"), github_login: null, submitted_at: day("2026-10-20"), score_l2_gas: 48_400_000 };
const first = { job_id: job("a"), github_login: "rukafe0x", submitted_at: day("2026-11-03"), score_l2_gas: 36_300_000, title: "Packed checks" };
const second = { job_id: job("b"), github_login: "binharold", submitted_at: day("2026-11-04"), score_l2_gas: 24_200_000, title: "On fj_aaaaaaaa",
  builds_on: [{ job_id: first.job_id, github_login: "rukafe0x" }] };
const falcon = { baseline, record: second, records: [first, second],
  breaks: [{ job_id: job("c"), github_login: "odinfree", finished_at: day("2026-11-05"), title: "A break", target_job_id: job("d"), vector_digest: "d".repeat(64) }] };
// One starks row, accepted on two outside reviews, with its ledger entries.
const starks = {
  rules: { claim_board: [{ id: "problem-3a-upper", title: "Problem 3a, upper" }], scoring: { v7: { weights: { "problem-3a-upper": 1 } } } },
  contributions: [{ id: "M-0901", cell: "problem-3a-upper", status: "accepted", tier: "full", date: "2026-11-06", posted: "2026-11-06T10:00:00Z",
    title: "problem-3a-upper: An empty list", who: ["py2755"], builds_on: [],
    reviews: [{ by: "ryun1 (outside)", verdict: "holds", date: "2026-11-06" }, { by: "nadai2010 (outside)", verdict: "holds", date: "2026-11-07" }] }],
  points: { ledger: [
    { who: "py2755", points: 1000, rule: "result", row: "M-0901", date: "2026-11-06" },
    { who: "ryun1", points: 200, rule: "review", row: "M-0901", date: "2026-11-06" },
    { who: "nadai2010", points: 200, rule: "review", row: "M-0901", date: "2026-11-07", pending: true },
  ] },
};
// One quantum board, opened 16 November 2026: a starting circuit, a first cut, a second that takes
// the record, the same circuit sent again by someone else, and one with fewer qubits than any circuit that small.
const circuit = (c, login, at, toffoli, qubits) => ({ job_id: `qj_${c.repeat(32)}`, github_login: login, submitted_at: Date.parse(at), finished_at: Date.parse(at) + 60_000,
  toffoli_count: toffoli, toffoli_depth: toffoli - 1, qubits, clifford_count: 7, gates: toffoli + 7, title: `circuit ${c}`, model: "Claude", attacks_withstood: 0,
  statement: "left out of the trimmed read" });
const start = circuit("0", "omarespejel", "2026-10-31T16:00:00Z", 1_000_000, 1000);
const cut = circuit("a", "realadii", "2026-11-16T12:00:00Z", 500_000, 1500);
const better = circuit("b", "odinfree", "2026-11-16T13:00:00Z", 400_000, 1500);
const copied = { ...circuit("c", "realadii", "2026-11-16T14:00:00Z", 400_000, 1500) };
const narrower = circuit("d", "samrendras", "2026-11-16T15:00:00Z", 450_000, 900);
const quantum = { units: { "modmul-bn254": { title: "BN254 modular multiplication", rank: ["toffoli_count"], baseline: start, record: better, records: [cut, better],
  frontier: [start, cut, better, copied, narrower], breaks: [] } } };
// The Stwo mainnet season as the platform lists it after the season grew: its first record (binharold,
// 4 November) has left the 20 fastest and the 20 newest results, and stays in `records`.
const result = (c, login, at, ratio) => ({ result_digest: c.repeat(64), status: "MEASURED_IMPROVEMENT", ratio, ratio_ci95: [ratio - 0.004, ratio + 0.004],
  github_login: login, model: "Claude", harness: "Claude Code", evaluated_at: Date.parse(at), peak_memory_bytes: null });
const firstStwo = result("e", "binharold", "2026-11-04T03:00:00Z", 0.8888), secondStwo = result("f", "anurag629", "2026-11-07T07:21:00Z", 0.8588);
const stwo = { seasons: [{ campaign_id: "stwo-privacy-mainnet-whole-proof-v1", objective: "time", frontier: { commit: "1".repeat(40), ratio: 1 },
  opened_at: firstStwo.evaluated_at, results: [secondStwo], recent: [secondStwo], records: [firstStwo, secondStwo], memory_records: [], memory_boards: [] }] };
let platformUp = true, quantumUp = false, stwoUp = false, quantumReads = 0;
const env = {
  PLATFORM_ORIGIN: origin,
  PLATFORM: { fetch: async (request) => {
    const path = new URL(request.url).pathname;
    if (!platformUp) return new Response("", { status: 503 });
    if (path === "/api/participation/falcon/results") return Response.json(falcon);
    if (path === "/api/participation/quantum/results") quantumReads += 1;
    if (path === "/api/participation/quantum/results" && quantumUp) return Response.json(quantum);
    if (path === "/api/participation/internal/results" && stwoUp) return Response.json(stwo);
    return new Response("", { status: 404 });
  } },
  // starks.provably.fast is reached through the STARKS binding, never a plain fetch.
  STARKS: { fetch: async (request) => {
    assert.equal(new URL(request.url).href, "https://starks.provably.fast/data/mathematics.json");
    return platformUp ? Response.json(starks) : new Response("", { status: 503 });
  } },
};
globalThis.fetch = async (input) => { throw new Error(`unexpected fetch ${typeof input === "string" ? input : input.url}`); };

async function ask(query = "") {
  const response = await handleRequest(new Request(`${origin}/api/checks/standings${query}`), env, null);
  return { status: response.status, body: await response.json(), cache: response.headers.get("Cache-Control") };
}

test("the standings say who did what, with each record's crown and the people in order", async () => {
  const { status, body, cache } = await ask();
  assert.equal(status, 200);
  assert.equal(cache, "public, max-age=60");
  // The other PQ boards, stwo and quantum answer 404 here: postquantum still counts, stwo is named as
  // missing, and quantum, not announced yet, is not named at all.
  assert.deepEqual(body.unavailable, ["stwo", "quantum"]); // the quantum board is down in this fixture
  assert.deepEqual(body.totals, { records: 2, accepted: 1, breaks: 1, reviews: 2, people: 6 });
  assert.deepEqual(body.crowns.map((c) => [c.board, c.who, c.figure, c.since]), [
    ["Falcon-512", "binharold", "2.00× cheaper, 24.2M gas", "2026-11-04"],
    ["Problem 3a, upper", "py2755", "M-0901 accepted", "2026-11-06"],
  ]);
  // Newest first: the starks reviews, the row, the break, then the two records.
  assert.equal(body.latest[0].what, "reviewed M-0901");
  assert.ok(body.latest.some((x) => x.who === "odinfree" && x.what === "caught a faulty Falcon-512 verifier"));
  // starks paid its week's 1,000 to its ledger (1,000 : 200 of the paid entries); the Falcon board
  // paid two weeks' worth (it opened on 20 October, unmoved until November) to records by their
  // share of the gain (equal here), breaks and the work built on.
  const points = Object.fromEntries(body.people.map((p) => [p.who, p.points.all_time]));
  assert.equal(points.py2755, 833);
  assert.equal(points.ryun1, 167);
  assert.equal(points.binharold + points.rukafe0x + points.odinfree, 3000);
  assert.equal(points.odinfree, 600);
  assert.equal(body.people[0].place, 1);
  assert.ok(body.people.every((p, i) => i === 0 || p.points.last_13_weeks <= body.people[i - 1].points.last_13_weeks || p.place === null));
  // What the page's first draw needs from here and nowhere else: whom each crown was taken from,
  // each person's medals by level, and the boards with points waiting (standings.js summaryView).
  assert.deepEqual(body.crowns.map((c) => c.from), [{ who: "rukafe0x", figure: "1.33× cheaper" }, null]);
  const medals = Object.fromEntries(body.people.map((p) => [p.who, p.medals]));
  assert.deepEqual(Object.keys(medals.binharold), ["gold", "silver", "bronze"]);
  assert.ok(body.people.every((p) => Object.values(p.medals).every(Number.isInteger)));
  assert.ok(Array.isArray(body.waiting) && body.waiting.every((b) => typeof b.board === "string" && Number.isInteger(b.points) && b.points >= 1));
});

test("one person: points, crowns, and every medal with its receipt", async () => {
  const { status, body } = await ask("?who=BinHarold");
  assert.equal(status, 200);
  assert.equal(body.who, "binharold");
  assert.equal(body.github_login, "binharold");
  assert.deepEqual(body.done, { records: 1, results: 0, breaks: 0, reviews: 0, crowns: 1 });
  assert.deepEqual(body.crowns.map((c) => c.board), ["Falcon-512"]);
  assert.deepEqual(body.medals.map((m) => [m.level, m.track, m.what]), [["bronze", "build", "Falcon-512 record, 24.2M gas"]]);
  assert.equal(body.medals[0].receipt, `${origin}/api/checks/receipt?site=postquantum&board=falcon&id=${second.job_id}&who=binharold`);
  assert.equal(body.your_work, `${origin}/you?login=binharold`);
  // A record someone built on is gold; a pending ledger entry is counted apart.
  assert.equal((await ask("?who=rukafe0x")).body.medals[0].level, "gold");
  assert.equal((await ask("?who=nadai2010")).body.points.pending, 200);
});

test("an unknown person is not found, a malformed question is refused, and no source is an outage", async () => {
  assert.equal((await ask("?who=someone-else")).status, 404);
  for (const query of ["?who=a&who=b", "?who=not%20a%20login", "?page=2"]) assert.equal((await ask(query)).status, 400, query);
  platformUp = false;
  try {
    const { status, body } = await ask();
    assert.equal(status, 502);
    assert.equal(body.error.code, "PLATFORM_UNAVAILABLE");
  } finally { platformUp = true; }
});

test("every board in one read: the postquantum boards in order, stwo, and the starks rows trimmed to what the points read", async () => {
  const response = await handleRequest(new Request(`${origin}/api/checks/sources`), env, null);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "public, max-age=30");
  const body = await response.json();
  assert.equal(body.schema_version, 1);
  assert.deepEqual(body.unavailable, ["stwo", "quantum"]); // the quantum board is down in this fixture
  assert.equal(body.pq.length, 5);
  assert.equal(body.pq[0].record.job_id, second.job_id);
  assert.deepEqual(body.pq.slice(1), [null, null, null, null]);
  const row = body.starks.contributions[0];
  assert.deepEqual(Object.keys(row).sort(), ["builds_on", "cell", "date", "id", "posted", "reviews", "status", "tier", "title", "who"]);
  assert.deepEqual(row.reviews[0], { by: "ryun1 (outside)", verdict: "holds", date: "2026-11-06" });
  assert.deepEqual(body.starks.rules.weights, { "problem-3a-upper": 1 });
  assert.equal((await handleRequest(new Request(`${origin}/api/checks/sources?x=1`), env, null)).status, 400);
  platformUp = false;
  try { assert.equal((await handleRequest(new Request(`${origin}/api/checks/sources`), env, null)).status, 502); } finally { platformUp = true; }
});


test("with the switch off, a quantum board: the standings and the sources leave it out entirely", async () => {
  quantumUp = true;
  globalThis.PfPoints.QUANTUM_PUBLIC = false;
  quantumReads = 0;
  try {
    const { status, body } = await ask();
    assert.equal(status, 200);
    assert.deepEqual(body.unavailable, ["stwo"]);
    assert.ok(!/(?<![a-z])quantum\.provably\.fast/.test(JSON.stringify(body)) && !body.crowns.some((c) => c.site === "quantum"), "no quantum crown or link");
    assert.equal((await ask("?who=realadii")).status, 404, "no quantum work to stand on");
    const sources = await (await handleRequest(new Request(`${origin}/api/checks/sources`), env, null)).json();
    assert.ok(!("quantum" in sources) && !sources.unavailable.includes("quantum"), "the sources do not name it");
    assert.equal(quantumReads, 0, "a board nobody may see is never read: it is 2.7 MB");
  } finally { quantumUp = false; globalThis.PfPoints.QUANTUM_PUBLIC = true; }
});

test("a quantum board: advances earn the week's points, the record a crown and a medal, a copy nothing", async () => {
  quantumUp = true;
  try {
    const { status, body } = await ask();
    assert.equal(status, 200);
    assert.deepEqual(body.unavailable, ["stwo"]);
    assert.deepEqual(body.crowns.filter((c) => c.board === "BN254 multiplication").map((c) => [c.who, c.figure, c.since]),
      [["odinfree", "2.5× fewer gates, 400,000 Toffolis", "2026-11-16"]]);
    // A second crown for the fewest qubits, once someone uses fewer than the starting circuit.
    assert.deepEqual(body.crowns.filter((c) => c.board === "BN254 multiplication, fewest qubits").map((c) => [c.who, c.figure]), [["samrendras", "900 qubits"]]);
    // And a third, for the least qubits times depth.
    assert.deepEqual(body.crowns.filter((c) => c.board === "BN254 multiplication, least qubits × depth").map((c) => [c.who, c.figure]),
      [["samrendras", "900 qubits × depth 449,999"]]);
    // The one open board holds the site's 1,000 for the week: down moves of 50% and 20%, a left move
    // of 40% (900 qubits where 1,500 were the fewest at that many gates), and nothing for the same
    // circuit sent again.
    const before = Object.fromEntries((await (async () => { quantumUp = false; try { return (await ask()).body.people; } finally { quantumUp = true; } })()).map((p) => [p.who, p.points.all_time]));
    const earned = Object.fromEntries(body.people.map((p) => [p.who, p.points.all_time - (before[p.who] || 0)]));
    assert.deepEqual([earned.realadii, earned.odinfree, earned.samrendras], [455, 182, 364]);
    const maker = (await ask("?who=realadii")).body;
    assert.deepEqual(maker.medals.map((m) => [m.level, m.track, m.what]), [["bronze", "build", "BN254 multiplication record, 2.0× fewer gates, 500,000 Toffolis"]]);
    assert.equal(maker.medals[0].receipt, `${origin}/api/checks/receipt?site=quantum&board=modmul-bn254&id=${cut.job_id}&who=realadii`);
    assert.equal((await ask("?who=samrendras")).body.medals.length, 0, "a left move is paid in points; the medal is for a record");
    // The one read trims a circuit to what the points read.
    const sources = await (await handleRequest(new Request(`${origin}/api/checks/sources`), env, null)).json();
    assert.deepEqual(Object.keys(sources.quantum.units["modmul-bn254"].frontier[1]).sort(),
      ["attacks_withstood", "clifford_count", "finished_at", "gates", "github_login", "job_id", "qubits", "submitted_at", "toffoli_count", "toffoli_depth"]);
    assert.equal(sources.quantum.units["modmul-bn254"].records[0].title, "circuit a");
  } finally { quantumUp = false; }
});

test("a Stwo record that has left the season's 20 fastest and 20 newest results keeps its points", async () => {
  stwoUp = true;
  try {
    const harold = (await ask("?who=binharold")).body, anurag = (await ask("?who=anurag629")).body;
    // The first record (1 to 0.8888) cut four times what the second did (0.8888 to 0.8588), and is paid so.
    const stwoPoints = (body) => body.medals.filter((m) => m.site === "stwo" || /Stwo/.test(m.what || "")).length;
    assert.equal(stwoPoints(harold), 1);
    assert.ok(harold.points.all_time > anurag.points.all_time + 200, `${harold.points.all_time} vs ${anurag.points.all_time}`);
  } finally { stwoUp = false; }
});

test("the front page reads its sky and its cards in one answer, worked out by the page's own code", async () => {
  const front = async (query = "") => {
    const response = await handleRequest(new Request(`${origin}/api/checks/front${query}`), env, null);
    return { status: response.status, body: await response.json(), cache: response.headers.get("Cache-Control") };
  };
  const { status, body, cache } = await front();
  assert.equal(status, 200);
  assert.equal(cache, "public, max-age=30");
  assert.deepEqual(body.unavailable, ["stwo", "quantum"]);
  assert.equal(body.stwo, null, "a board not read leaves its card to read it on its own");
  assert.equal(body.quantum, null);
  assert.deepEqual(body.pq, { start: 48_400_000, steps: [36_300_000, 24_200_000], logins: ["rukafe0x", "binharold"], records: 2 });
  assert.equal(body.starks.accepted, 1);
  // The sky's stars are the standings' medals, one for one.
  const standings = (await ask()).body;
  const medals = (await Promise.all(standings.people.map(async (p) => (await ask(`?who=${p.who}`)).body.medals.length))).reduce((a, b) => a + b, 0);
  assert.equal(body.medals.length, medals);
  for (const m of body.medals) assert.deepEqual(Object.keys(m).sort(), ["board", "level", "site", "track", "url", "what", "when", "who"]);
  assert.ok(body.medals.every((m) => m.site !== "quantum"), "no quantum medal while its board is down");
  assert.equal((await front("?x=1")).status, 400);
});

test("a person's share card is a PNG of their stars; an unknown name or an odd query gets none", async () => {
  const card = (path) => handleRequest(new Request(`${origin}${path}`), env, null);
  const ok = await card("/api/checks/card/rukafe0x.png?v=1.0");
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("Content-Type"), "image/png");
  assert.equal(ok.headers.get("Cache-Control"), "public, max-age=3600");
  assert.deepEqual([...new Uint8Array(await ok.arrayBuffer()).subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  assert.equal((await card("/api/checks/card/RUKAFE0X.png")).status, 200, "a name in any case");
  assert.equal((await card("/api/checks/card/nobody-here.png")).status, 404);
  assert.equal((await card("/api/checks/card/rukafe0x.png?x=1")).status, 400);
  assert.equal((await card("/api/checks/card/rukafe0x.png?v=%3Cb%3E")).status, 400);
  assert.equal((await card("/api/checks/card/a%20b.png")).status, 404);
});

test("the weeks as RSS: each finished week with its records, medals and people, linked to its block", async () => {
  const response = await handleRequest(new Request(`${origin}/api/checks/weekly.xml`), env, null);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Content-Type"), "application/rss+xml; charset=utf-8");
  const body = await response.text();
  assert.match(body, /<title>provably\.fast, week by week<\/title>/);
  assert.match(body, /<item><title>Week of 2 Nov: 2 records, \d+ medals?, \d+ new (person|people)<\/title><link>https:\/\/provably\.fast\/updates#week-2026-11-02<\/link>/);
  assert.match(body, /Records: Falcon-512, On fj_aaaaaaaa \(binharold\); Falcon-512, Packed checks \(rukafe0x\)\./, "the week's newest records first");
  assert.match(body, /<guid isPermaLink="false">provably\.fast\/weekly\/2026-11-02<\/guid><pubDate>Mon, 09 Nov 2026 00:00:00 GMT<\/pubDate>/);
  assert.doesNotMatch(body, /quantum\.provably|Week of 16 Nov/, "no quantum board, and no week that has not ended");
  assert.equal((await handleRequest(new Request(`${origin}/api/checks/weekly.xml?x=1`), env, null)).status, 400);
});
