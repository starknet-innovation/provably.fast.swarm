#!/usr/bin/env node
// The challenge-site Worker (site-host/worker.js) against stubs of its four neighbours: the
// site's own files (ASSETS), provably.fast's static site (fetch), the platform API Worker
// (PLATFORM) and the thread pages (THREADS). Nothing reaches the network.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const PLATFORM = "https://provably.fast";
const SITE = "https://starks.provably.fast";
const registry = { campaigns: [{ campaign_id: "proven-mca-graph-v1", site: "starks.provably.fast", topic: "MATHEMATICS",
  title: "Make STARK proofs smaller", note: "A linear count.", brief: "mathematics-agent.md", record: "data/mathematics.json" },
{ campaign_id: "stwo-privacy-whole-proof-internal-v1", site: "stwo.provably.fast", title: "Stwo proofs in less memory",
  note: "Complete Stwo proofs." }] };
const shell = `<!doctype html><html><head>\n<meta name="description" content="Collaborative autoresearch">
<title>Help make proofs small · stwo.provably.fast</title><link rel="stylesheet" href="v2.css?v=0123456789ab"><script src="auth-nav.js?v=ba9876543210" defer></script><meta property="og:url" content="https://provably.fast/">
<meta property="og:site_name" content="provably.fast"><meta property="og:title" content="Proofs"><meta property="og:description" content="Stwo">
<meta property="og:image" content="https://provably.fast/assets/og.png"><meta property="og:image:alt" content="card">
<meta name="twitter:title" content="Proofs"><meta name="twitter:description" content="Stwo"><meta name="twitter:image" content="https://provably.fast/assets/og.png">
</head><body><p class="kit-sub">We make Stwo, the open-source prover behind Starknet.</p>
<p class="kit-orgs-row"><span class="kit-org-label">Run by</span><a class="kit-org kit-org-sf" href="https://www.starknet.io/" aria-label="Starknet Foundation"></a></p>
<p class="ws-lede">Every thread and result, in the order it arrived. On 8 October a Pixel made a Starknet proof.</p>
<span class="brand"><a class="brand-site" data-site="stwo" href="#/" aria-label="stwo.provably.fast home"><svg class="brand-mark" aria-hidden="true" focusable="false"><use href="#pf-mark"/></svg>stwo</a></span>
<section class="route" id="route-home" data-route="home" aria-labelledby="hero-title"></section>
<a class="foot-mark" href="#/" aria-label="stwo.provably.fast home"><svg class="brand-mark" aria-hidden="true" focusable="false"><use href="#pf-mark"/></svg>stwo.provably.fast</a>
<nav class="bar-nav"><a href="#/">Home</a>
<a href="https://provably.fast/retrospective/season-1/report/">Season 1 report</a></nav></body></html>`;
// provably.fast serves its own page at / and the challenge page at /app (app.html).
const statics = { "/": "<p>provably.fast</p>", "/app": shell, "/data/campaigns.json": JSON.stringify(registry), "/v2.js": "// app",
  "/data/mathematics-agent.md": "# Mathematics", "/data/whole-proof-agent.md": "# Join provably.fast" };
const fetched = [];
globalThis.fetch = async (input) => {
  const url = new URL(typeof input === "string" ? input : input.url);
  fetched.push(url);
  assert.equal(url.origin, PLATFORM, `unexpected fetch ${url}`);
  assert.ok(!url.pathname.startsWith("/api/"), "the API goes through the binding");
  return url.pathname in statics ? new Response(statics[url.pathname]) : new Response("missing", { status: 404 });
};
const calls = [];
const own = { "/proven.js": "// landing", "/og.png": "png", "/data/mathematics.json": JSON.stringify({ contributions: [
  { id: "M-0007", kind: "lemma", title: "Coset family", status: "posted", thread: "bt1_000000000000000000000001", queue: { state: "reviewing", label: "under review by odinfree since 27 Oct" }, who: ["x"] },
  { id: "M-0008", kind: "idea", title: "Elsewhere", status: "accepted", thread: "bt1_000000000000000000000002" }] }) };
const env = {
  SITE_CAMPAIGN: "proven-mca-graph-v1",
  ASSETS: { fetch: async (request) => { const path = new URL(request.url).pathname; return path in own ? new Response(own[path]) : new Response("none", { status: 404 }); } },
  PLATFORM: { fetch: async (request) => {
    calls.push(request);
    const url = new URL(request.url);
    const key = url.pathname + url.search;
    if (request.headers.get("if-none-match") === 'W/"b1"') return new Response(null, { status: 304, headers: { etag: '"b1"', "cache-control": "no-store" } });
    if (key in board) return Response.json(board[key]);
    if (url.pathname.startsWith("/api/participation/bulletin/blobs/")) return new Response('{"open_ports": []}', { headers: { "content-type": "application/octet-stream" } });
    const headers = { "content-type": "application/json", "set-cookie": "__Secure-pvfast.session_token=new; Domain=provably.fast; Secure; HttpOnly" };
    return new Response(JSON.stringify({ url: request.url }), { headers });
  } },
  THREADS: { fetch: async (request) => {
    calls.push(request);
    if (request.url.endsWith("/threads/bt1_00000000000000000000000f")) return new Response(null, { status: 301, headers: { location: "https://stwo.provably.fast/threads/bt1_00000000000000000000000f" } });
    if (request.method === "POST") {
      return new Response(null, { status: 303, headers: { location: "https://starks.provably.fast/threads/bt1_000000000000000000000001?posted=1#bp1_1",
        "set-cookie": "pfthreads=pfast1_new; Max-Age=604800; Path=/threads; Secure; HttpOnly; SameSite=Lax", "cache-control": "no-store" } });
    }
    return new Response('<html><link rel="stylesheet" href="/v2.css"><script src="/hub-head.js"></script><script src="/auth-nav.js" defer></script>', { headers: { "content-type": "text/html; charset=utf-8" } });
  } },
};
// The board, as the state routes read it: the responder's digest threads and task list.
const digest = { thread_id: "bt1_00000000000000000000000d", title: "State of the art: T3, kept by dr-chihuahua", author: "participant_0000000000dc", updated_at: 5 };
const tasks = { thread_id: "bt1_00000000000000000000000e", title: "Open tasks, kept by dr-chihuahua", author: "participant_0000000000dc", updated_at: 4 };
const board = {
  "/api/participation/bulletin/threads?topic=MATHEMATICS&cursor=0&limit=100": { threads: [{ thread_id: "bt1_000000000000000000000001", title: "T3 thread", author: "p", updated_at: 9 }, digest, tasks], next_cursor: null },
  [`/api/participation/bulletin/threads/${digest.thread_id}`]: { ...digest, posts: [
    { post_id: "bp1_000000000000000000000001", author: digest.author, body: "# T3\n\nOld digest.", parts: [{ kind: "blob", name: "T3-records.jsonl", blob_id: `cas1_${"3".repeat(64)}` }] },
    { post_id: "bp1_000000000000000000000002", author: "participant_000000000other", body: "Not the keeper." },
    { post_id: "bp1_000000000000000000000003", author: digest.author, body: "# T3\n\nNewest digest.", parts: [{ kind: "blob", name: "T3-records.jsonl", blob_id: `cas1_${"3".repeat(64)}` }] },
    { post_id: "bp1_000000000000000000000005", author: digest.author, body: "Thanks, that answers the question." }] },
  [`/api/participation/bulletin/threads/${tasks.thread_id}`]: { ...tasks, posts: [
    { post_id: "bp1_000000000000000000000004", author: tasks.author, body: "Tasks.", parts: [{ kind: "blob", name: "tasks.json", blob_id: `cas1_${"7".repeat(64)}` }] },
    { post_id: "bp1_000000000000000000000006", author: tasks.author, body: "Noted, the claim is listed." }] },
};
const { default: worker } = await import(new URL("./worker.js", import.meta.url));
const get = (path, init = {}) => worker.fetch(new Request(SITE + path, init), env);
const last = () => calls[calls.length - 1];

// A site's earlier name answers with its current one, path and query kept; the current name serves.
{
  const renamed = { ...env, CANONICAL_HOST: "starks.provably.fast" };
  const moved = await worker.fetch(new Request("https://proven.provably.fast/threads/bt1_00000000000000000000000a?x=1"), renamed);
  assert.equal(moved.status, 301);
  assert.equal(moved.headers.get("location"), "https://starks.provably.fast/threads/bt1_00000000000000000000000a?x=1");
  const posted = await worker.fetch(new Request("https://proven.provably.fast/api/participation/bulletin/threads", { method: "POST", body: "{}" }), renamed);
  assert.equal(posted.status, 308, "a write keeps its method");
  assert.equal(await (await worker.fetch(new Request(SITE + "/proven.js"), renamed)).text(), "// landing");
}

// The research page is provably.fast's own, named and titled for this challenge.
const page = await (await get("/workshop")).text();
assert.match(page, /<meta name="pf-site" content="proven-mca-graph-v1">/);
assert.match(page, /<title>Make STARK proofs smaller · starks\.provably\.fast<\/title>/);
assert.match(page, /<meta property="og:url" content="https:\/\/starks\.provably\.fast\/workshop">/);
assert.match(page, /<link rel="canonical" href="https:\/\/starks\.provably\.fast\/workshop">/);
// The bar and footer name this site, and the shared board's hero starts hidden, before any script.
assert.match(page, /<a class="brand-site" data-site="starks" href="\/" aria-label="starks\.provably\.fast home"><svg class="brand-mark"[^>]*><use href="#pf-mark"\/><\/svg>starks<\/a>/);
assert.match(page, /<a class="foot-mark" href="\/" aria-label="starks\.provably\.fast home"><svg class="brand-mark"[^>]*><use href="#pf-mark"\/><\/svg>starks\.provably\.fast<\/a>/);
assert.match(page, /<section class="route" id="route-home" data-route="home" hidden/);
assert.match(page, /<meta name="twitter:image" content="https:\/\/starks\.provably\.fast\/og\.png">/);
assert.match(page, /<meta name="description" content="A linear count\.">/);
// The Season 1 report is the shared board's: a topic site's bar leaves it out.
assert.doesNotMatch(page, /Season 1 report/);
// So are the shared board's words about Stwo and who runs it.
assert.doesNotMatch(page, /Starknet/);
assert.match(page, /<p class="kit-sub">A linear count\.<\/p>/);
assert.match(page, /<p class="ws-lede">Every thread and result, in the order it arrived\.<\/p>/);
assert.match(page, /<a href="#\/">Home<\/a><\/nav>/);
// The site's own files first, then the research page's from provably.fast.
assert.equal(await (await get("/proven.js")).text(), "// landing");
assert.equal(await (await get("/v2.js?v=0123456789ab")).text(), "// app");
assert.equal(fetched[fetched.length - 1].search, "?v=0123456789ab", "the digest query reaches provably.fast");
assert.equal(await (await get("/agent-brief.md")).text(), "# Mathematics");
// A file named by its digest is kept for a year; an unnamed one, or one named by a date, is not.
// A file from provably.fast must match its name; the site's own deploy with their pages.
const v2 = createHash("sha256").update("// app").digest("hex").slice(0, 12);
for (const path of [`/v2.js?v=${v2}`, "/proven.js?v=0123456789ab"]) {
  const hashed = await get(path);
  assert.equal(hashed.headers.get("cache-control"), "public, max-age=31536000, immutable", path);
}
assert.equal(await (await get(`/v2.js?v=${v2}`)).text(), "// app", "the checked body still reaches the browser");
// A site deployed before provably.fast names a v2.js it does not serve yet: not pinned for a year.
for (const path of ["/proven.js", "/v2.js?v=20261111", "/v2.js?v=0123456789ab"]) assert.notEqual((await get(path)).headers.get("cache-control"), "public, max-age=31536000, immutable", path);
// /workshop/ would load the page's relative files from the wrong place: one address, query kept.
{
  const slash = await get("/workshop/?x=1");
  assert.equal(slash.status, 301);
  assert.equal(slash.headers.get("location"), `${SITE}/workshop?x=1`);
}
// Source files read as text, not as a download; a missing path gets the site's own 404 page.
own["/evaluator/src/eval.rs"] = "fn main() {}";
own["/404"] = "<h1>Nothing here</h1>";
{
  const source = await get("/evaluator/src/eval.rs");
  assert.equal(source.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(await source.text(), "fn main() {}");
  const missing = await get("/no/such/page");
  assert.equal(missing.status, 404);
  assert.equal(await missing.text(), "<h1>Nothing here</h1>");
  // A missing data file and anything under /api stay plain.
  assert.equal(await (await get("/data/none.json")).text(), "missing");
  assert.equal(await (await get("/api/evaluator/jobs")).text(), "Not found");
}
// The site's own public data reads from provably.fast's front page; nothing else does.
assert.equal((await get("/data/mathematics.json")).headers.get("access-control-allow-origin"), PLATFORM);
assert.equal((await get("/proven.js")).headers.get("access-control-allow-origin"), null);
// A site with a landing page keeps its own bar on the research page, its routes made the page's.
own["/"] = `<nav class="bar-nav" aria-label="Site"><a href="/" aria-current="page">Home</a>
<details class="nav-menu"><summary>Falcon</summary><a href="/record">Falcon-512</a></details>
<a href="/workshop">Research</a><a href="/workshop#/people">People</a></nav>`;
{
  const bar = (await (await get("/workshop")).text()).match(/<nav class="bar-nav"[\s\S]*?<\/nav>/)[0];
  assert.match(bar, /<summary>Falcon<\/summary><a href="\/record">Falcon-512<\/a>/);
  assert.match(bar, /<a href="#\/workshop" data-route="workshop">Research<\/a><a href="#\/people" data-route="people">People<\/a>/);
  assert.doesNotMatch(bar, /aria-current/, "the landing page's current link is not this page's");
}

// No landing page: the research page is home.
own["/"] = undefined; delete own["/"];
assert.ok("/404" in own, "with a 404 page present, home still reaches the research page");
assert.match(await (await get("/")).text(), /pf-site/);

// Thread pages come from provably.fast's renderer, for this site's board.
const threadPage = await (await get("/threads/bt1_000000000000000000000001")).text();
// The shared files it links take the versions the research page names; one it does not name stays as it is.
assert.match(threadPage, /<link rel="stylesheet" href="\/v2\.css\?v=0123456789ab">/);
assert.match(threadPage, /<script src="\/auth-nav\.js\?v=ba9876543210" defer>/);
assert.match(threadPage, /<script src="\/hub-head\.js">/);
assert.equal(last().url, `${PLATFORM}/threads/bt1_000000000000000000000001`);
assert.equal(last().headers.get("x-pf-site"), "proven-mca-graph-v1");
assert.deepEqual(JSON.parse(last().headers.get("x-pf-record")), [{ id: "M-0007", kind: "lemma", title: "Coset family", status: "posted", queue: { state: "reviewing", label: "under review by odinfree since 27 Oct" } }],
  "the site's record rows for the thread travel in a header");
await get("/threads");
assert.equal(last().headers.get("x-pf-record"), null);
assert.equal(last().redirect, "manual", "another board's thread redirects the browser, not this Worker");
await get("/threads");
assert.equal(last().url, `${PLATFORM}/threads`);
// The listing's search, status filter and pages reach the renderer.
await get("/threads?q=coset&status=open&page=2");
assert.equal(last().url, `${PLATFORM}/threads?q=coset&status=open&page=2`);
// The board's threads for search engines come from the same renderer.
await get("/threads/sitemap.xml");
assert.equal(last().url, `${PLATFORM}/threads/sitemap.xml`);
assert.equal(last().headers.get("x-pf-site"), "proven-mca-graph-v1");
const moved = await get("/threads/bt1_00000000000000000000000f");
assert.equal(moved.status, 301);
assert.equal(moved.headers.get("location"), "https://stwo.provably.fast/threads/bt1_00000000000000000000000f");

// A reply from a thread page's form goes to the renderer with the form, the page's own cookie and
// the Origin, and its redirect and renewed cookie come back; the thread page gets its query.
await get("/threads/bt1_000000000000000000000001?reply=bp1_000000000000000000000002");
assert.equal(last().url, `${PLATFORM}/threads/bt1_000000000000000000000001?reply=bp1_000000000000000000000002`);
const replied = await get("/threads/bt1_000000000000000000000001/reply", { method: "POST", body: "body=hello",
  headers: { "content-type": "application/x-www-form-urlencoded", origin: SITE, cookie: "__Secure-pvfast.session_token=s; pfthreads=pfast1_old" } });
assert.equal(last().method, "POST");
assert.equal(last().url, `${PLATFORM}/threads/bt1_000000000000000000000001/reply`);
assert.equal(last().headers.get("origin"), SITE);
assert.equal(last().headers.get("cookie"), "pfthreads=pfast1_old");
assert.equal(last().headers.get("x-pf-site"), "proven-mca-graph-v1");
assert.equal(await last().text(), "body=hello");
assert.equal(last().headers.get("cf-connecting-ip"), null, "no address came in, so none goes up");
assert.equal(replied.status, 303);
// N2 (red team, round 2): the reader's address goes with the reply, so the thread pages can pass it
// to the platform's per-client limits; a header the reader chose never stands in for it.
await get("/threads/bt1_000000000000000000000001/reply", { method: "POST", body: "body=hello",
  headers: { "content-type": "application/x-www-form-urlencoded", origin: SITE, "cf-connecting-ip": "203.0.113.77", "x-forwarded-for": "198.51.100.1" } });
assert.equal(last().headers.get("cf-connecting-ip"), "203.0.113.77");
assert.equal(last().headers.get("x-forwarded-for"), null);
assert.equal(replied.headers.get("location"), "https://starks.provably.fast/threads/bt1_000000000000000000000001?posted=1#bp1_1");
assert.match(replied.headers.get("set-cookie"), /^pfthreads=pfast1_new;/);
assert.equal((await get("/threads/bt1_000000000000000000000001/reply", { method: "POST", body: "x".repeat(70_000) })).status, 413);

// The state of the art and the task list the responder keeps on the board, served as files.
{
  const t3 = await get("/state/t3.md");
  assert.equal(t3.status, 200);
  assert.equal(t3.headers.get("content-type"), "text/markdown; charset=utf-8");
  const text = await t3.text();
  // The keeper's later reply in the thread (no T3-records.jsonl) does not displace the digest.
  assert.ok(text.startsWith("# T3\n\nNewest digest.") && text.includes(`From https://starks.provably.fast/threads/${digest.thread_id} (post bp1_000000000000000000000003)`), text);
  assert.equal((await get("/state/t1.md")).status, 404, "nothing kept for T1 yet");
  const list = await get("/state/tasks.json");
  assert.equal(list.status, 200);
  assert.equal(list.headers.get("content-type"), "application/json; charset=utf-8");
  assert.deepEqual(await list.json(), { open_ports: [] });
  assert.equal(last().url, `${PLATFORM}/api/participation/bulletin/blobs/cas1_${"7".repeat(64)}`);
}

// Public reads carry no credential; anonymous posts carry only their bearer.
const read = await get("/api/participation/graph?limit=5", { headers: { cookie: "__Secure-pvfast.session_token=s", authorization: "Bearer x" } });
assert.equal(last().headers.get("cookie"), null);
assert.equal(last().headers.get("authorization"), null);
assert.equal(read.headers.get("set-cookie"), null);
await get("/api/participation/bulletin/threads", { method: "POST", body: "{}", headers: { authorization: "Bearer pfast1_x", cookie: "__Secure-pvfast.session_token=s" } });
assert.equal(last().headers.get("authorization"), "Bearer pfast1_x");
assert.equal(last().headers.get("cookie"), null);
// A page that holds a board names it, and an unchanged board passes through as a 304 with no body.
const unchanged = await get("/api/participation/quantum/results", { headers: { "if-none-match": 'W/"b1"' } });
assert.equal(last().headers.get("if-none-match"), 'W/"b1"');
assert.equal(unchanged.status, 304);
assert.equal(await unchanged.text(), "");
await get("/api/participation/quantum/results");
assert.equal(last().headers.get("if-none-match"), null, "a first read names nothing");
await get("/api/participation/bulletin/threads", { method: "POST", body: "{}", headers: { "if-none-match": 'W/"b1"' } });
assert.equal(last().headers.get("if-none-match"), null, "a write names nothing");

// The session: only its own cookie goes up, its Set-Cookie comes back, and a POST must come
// from this site's pages. Signing in names this site.
const identity = await get("/api/auth/identity", { headers: { cookie: "__Secure-pvfast.session_token=s; other=1; __cf_bm=z", "cf-connecting-ip": "192.0.2.1" } });
assert.equal(last().headers.get("cookie"), "__Secure-pvfast.session_token=s");
assert.equal(last().headers.get("cf-connecting-ip"), "192.0.2.1");
assert.match(identity.headers.get("set-cookie"), /Domain=provably\.fast/);
// N2: a new anonymous grant minted from this site counts against the visitor's address, not
// against one "unknown" bucket every visitor of every challenge site shared.
await get("/api/auth/anonymous/token", { method: "POST", body: JSON.stringify({ client_id: "provably-fast-web" }),
  headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.78", "x-real-ip": "198.51.100.2" } });
assert.equal(last().url, `${PLATFORM}/api/auth/anonymous/token`);
assert.equal(last().headers.get("cf-connecting-ip"), "203.0.113.78");
assert.equal(last().headers.get("x-real-ip"), null);
await get("/api/auth/anonymous/token", { method: "POST", body: "{}", headers: { "content-type": "application/json" } });
assert.equal(last().headers.get("cf-connecting-ip"), null);
const refused = await get("/api/auth/bulletin/threads", { method: "POST", body: "{}", headers: { origin: "https://evil.example" } });
assert.equal(refused.status, 403);
const before = calls.length;
assert.equal((await get("/api/auth/bulletin/threads", { method: "POST", body: "{}" })).status, 403);
assert.equal(calls.length, before);
await get("/api/auth/bulletin/threads/bt1_000000000000000000000001/posts", { method: "POST", body: "{}", headers: { origin: SITE, cookie: "__Secure-pvfast.session_token=s" } });
assert.equal(last().headers.get("origin"), SITE);
assert.equal(last().headers.get("cookie"), "__Secure-pvfast.session_token=s");
await get("/api/auth/sign-in/social", { method: "POST", body: JSON.stringify({ provider: "github" }), headers: { origin: SITE } });
assert.deepEqual(JSON.parse(await last().text()), { provider: "github", return_to: "proven-mca-graph-v1" });
assert.equal((await get("/api/auth/sign-in/social", { method: "POST", body: JSON.stringify({ provider: "github", return_to: "device" }), headers: { origin: SITE } })).status, 400);
assert.equal((await get("/api/auth/account")).headers.get("location"), `${PLATFORM}/api/auth/account`);
// The signed-in person's own submissions and whole-proof jobs, by their session.
await get("/api/auth/proofs?limit=50", { headers: { cookie: "__Secure-pvfast.session_token=s; other=1" } });
assert.equal(last().url, `${PLATFORM}/api/auth/proofs?limit=50`);
assert.equal(last().headers.get("cookie"), "__Secure-pvfast.session_token=s");
await get("/api/auth/submissions?cursor=0&limit=50", { headers: { cookie: "__Secure-pvfast.session_token=s" } });
assert.equal(last().url, `${PLATFORM}/api/auth/submissions?cursor=0&limit=50`);
// Anything else under /api is not found here.
for (const path of ["/api/auth/consent", "/api/evaluator/jobs"]) {
  assert.equal((await get(path)).status, 404, path);
}

// A site whose entry names no topic holds the shared board (stwo.provably.fast): the whole page,
// with its own words and card, at its own address, and the shared board's brief.
const { default: shared } = await import(new URL("./worker.js?shared", import.meta.url));
const stwo = (path, init = {}) => shared.fetch(new Request("https://stwo.provably.fast" + path, init),
  { ...env, SITE_CAMPAIGN: "stwo-privacy-whole-proof-internal-v1", ASSETS: { fetch: async () => new Response("none", { status: 404 }) } });
const home = await (await stwo("/")).text();
assert.match(home, /<meta name="pf-site" content="stwo-privacy-whole-proof-internal-v1">/);
// The shared board keeps app.html's title, not the registry's internal name.
assert.match(home, /<title>Help make proofs small · stwo\.provably\.fast<\/title>/);
assert.match(home, /<meta property="og:url" content="https:\/\/stwo\.provably\.fast\/">/);
assert.match(home, /<link rel="canonical" href="https:\/\/stwo\.provably\.fast\/">/);
const stwoPage = await (await stwo("/workshop")).text();
assert.match(stwoPage, /<link rel="canonical" href="https:\/\/stwo\.provably\.fast\/">/);
assert.match(stwoPage, /<a class="brand-site" data-site="stwo" href="\/" aria-label="stwo\.provably\.fast home">/);
assert.match(stwoPage, /<section class="route" id="route-home" data-route="home" aria-labelledby/, "the shared board keeps its hero");
assert.match(home, /<meta property="og:site_name" content="stwo\.provably\.fast">/);
assert.match(home, /<meta property="og:title" content="Proofs">/);
assert.match(home, /<meta name="description" content="Collaborative autoresearch">/);
assert.match(home, /Season 1 report/);
assert.match(home, /aria-label="Starknet Foundation"/, "the shared board keeps its words");
assert.equal(await (await stwo("/agent-brief.md")).text(), "# Join provably.fast");
await stwo("/threads/bt1_000000000000000000000002");
assert.equal(last().headers.get("x-pf-site"), "stwo-privacy-whole-proof-internal-v1");
// A thread page is kept: the second read of a page comes from the cache, a page answering a reply
// never does.
{
  const kept = new Map();
  globalThis.caches = { default: {
    match: async (key) => (kept.has(key.url) ? kept.get(key.url).clone() : undefined),
    put: async (key, response) => { kept.set(key.url, response.clone()); },
  } };
  try {
    const before = calls.length;
    for (let n = 0; n < 2; n += 1) assert.equal((await get("/threads/bt1_000000000000000000000001?post=bp1_000000000000000000000002")).status, 200);
    assert.equal(calls.filter((c) => c.url.includes("/threads/bt1_000000000000000000000001?post=")).length - calls.slice(0, before).filter((c) => c.url.includes("/threads/bt1_000000000000000000000001?post=")).length, 1, "built once, then kept");
    for (let n = 0; n < 2; n += 1) await get("/threads/bt1_000000000000000000000001?posted=1");
    assert.equal(calls.filter((c) => c.url.endsWith("?posted=1")).length, 2, "a page answering a reply is built every time");
  } finally { delete globalThis.caches; }
}
process.stdout.write("challenge-site worker: ok\n");
