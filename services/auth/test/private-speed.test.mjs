// The private host's speed rules (site-host/worker.js): a member check reused for a minute, the
// bulletin's shared reads kept at the edge, and files the browser may keep. Each rule keeps the
// member check in front of every answer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const origin = "http://127.0.0.1:8999";
const worker = "../../../research/discovery/site-host/worker.js";
const { default: host } = await import(worker);

// One data center's edge cache, which every isolate there shares. An entry lasts its max-age.
function edgeCache() {
  const entries = new Map();
  return {
    entries,
    async match(request) {
      const hit = entries.get(request.url);
      if (!hit) return undefined;
      const age = Number(/max-age=(\d+)/.exec(hit.headers.get("cache-control") || "")?.[1] ?? Infinity);
      if (Date.now() - Number(hit.headers.get("x-test-put-at")) >= age * 1000) return undefined;
      return hit.clone();
    },
    async put(request, response) {
      const kept = new Response(response.clone().body, response);
      kept.headers.set("x-test-put-at", String(Date.now()));
      entries.set(request.url, kept);
    },
    async delete(request) { return entries.delete(request.url); },
  };
}

function lab() {
  const calls = [];
  let member = true;
  let version = 0;
  const held = { access: null, read: null };
  const hidden = new Set();
  // The next check or read after hold(kind) answers only when released, as a slow one would. Its
  // answer is the state when it reached the platform.
  const delay = async kind => { if (held[kind]) { const wait = held[kind]; held[kind] = null; await wait; } };
  const platform = { fetch: async request => {
    const url = new URL(request.url);
    calls.push(`${request.method} ${url.pathname}${url.search}`);
    if (url.pathname === "/api/participation/private/access") {
      const credential = request.headers.get("authorization") || request.headers.get("cookie");
      const answer = member && credential ? Response.json({ private_research: true }) : Response.json({ error: "AUTHENTICATION_REQUIRED" }, { status: 401 });
      await delay("access");
      return answer;
    }
    if (request.method === "POST") return Response.json({ post_id: "bp1_" + "1".repeat(24) }, { status: 201 });
    if (hidden.has(url.pathname)) return Response.json({ error: { code: "NOT_FOUND" } }, { status: 404 });
    if (url.pathname.endsWith("/bt1_" + "c".repeat(24))) {
      return Response.json({ posts: [] }, { headers: { "set-cookie": "pvfast-private.session_token=rotated" } });
    }
    const answer = Response.json({ version: ++version, path: url.pathname });
    await delay("read");
    return answer;
  } };
  const env = { PRIVATE_RESEARCH: "1", PRIVATE_ORIGIN: origin, PLATFORM: platform,
    THREADS: { fetch: async () => new Response("THREADS") },
    ASSETS: { fetch: async request => (request.method === "HEAD" ? new Response(null) : new Response("ASSET")) },
    PRIVATE_PUBLIC_FILES: JSON.stringify(["/join.sh"]) };
  const hold = (kind = "access") => { let release; held[kind] = new Promise(resolve => { release = resolve; }); return release; };
  return { env, calls, hold, hide: path => hidden.add(path), revoke: () => { member = false; } };
}

test("a member check is reused for a minute, then made again before anything is served", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  globalThis.caches = { default: edgeCache() };
  try {
    const { env, calls, revoke } = lab();
    const waits = [];
    const ctx = { waitUntil: promise => waits.push(promise) };
    const cookie = { Cookie: "pvfast-private.session_token=speed-fixture" };
    const get = (path, headers = cookie) => host.fetch(new Request(origin + path, { headers }), env, ctx);
    const probes = () => calls.filter(call => call.endsWith("/private/access")).length;
    assert.equal((await get("/")).status, 200);
    assert.equal((await get("/lab.js")).status, 200);
    assert.equal(probes(), 1);
    // No credential is never remembered: each request asks the platform.
    assert.equal((await get("/", {})).status, 401);
    assert.equal((await get("/", {})).status, 401);
    assert.equal(probes(), 3);
    // Past the minute the check is made before the answer, never behind it.
    now += 90_000;
    assert.equal((await get("/")).status, 200);
    assert.equal(probes(), 4);
    assert.equal(waits.length, 0);
    // A member removed since is refused at the first request past the minute.
    revoke();
    now += 90_000;
    assert.equal((await get("/")).status, 401);
    assert.equal((await get("/lab.js")).status, 401);
    assert.equal(probes(), 6);
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("a refusal one isolate sees ends access in another, and a slower check that started first cannot undo it", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  globalThis.caches = { default: edgeCache() };
  try {
    // Two isolates of one data center: the same code, separate module state, one edge cache.
    const { default: other } = await import(`${worker}?isolate=second`);
    const { env, calls, hold, revoke } = lab();
    const cookie = { Cookie: "pvfast-private.session_token=isolate-fixture" };
    const get = (isolate, path) => isolate.fetch(new Request(origin + path, { headers: cookie }), env);
    const probes = () => calls.filter(call => call.endsWith("/private/access")).length;
    // The first isolate's check finds a member and is slow to answer.
    const release = hold();
    const slow = get(host, "/");
    while (probes() < 1) await new Promise(resolve => setImmediate(resolve));
    // The member is removed; the second isolate's check, started later, is refused first.
    revoke();
    now += 1_000;
    assert.equal((await get(other, "/")).status, 401);
    // The slow check lands after the refusal: its own request was in flight and is answered...
    now += 1_000;
    release();
    assert.equal((await slow).status, 200);
    // ...but it cannot bring access back, in the isolate that made it or in the other.
    now += 1_000;
    assert.equal((await get(host, "/")).status, 401);
    assert.equal((await get(other, "/lab.js")).status, 401);
    assert.equal(probes(), 4);
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("the bulletin's shared reads are kept briefly for checked members, and a write makes them stale", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  globalThis.caches = { default: edgeCache() };
  try {
    const { env, calls } = lab();
    const waits = [];
    const ctx = { waitUntil: promise => waits.push(promise) };
    const auth = { Authorization: "Bearer pfast1_speed-fixture" };
    const get = (path, headers = auth) => host.fetch(new Request(origin + path, { headers }), env, ctx);
    const reads = path => calls.filter(call => call === `GET ${path}`).length;
    const thread = "/api/participation/bulletin/threads/bt1_" + "a".repeat(24);
    const first = await (await get(thread)).json();
    assert.equal((await (await get(thread)).json()).version, first.version);
    assert.equal(reads(thread), 1);
    // The answer reaches the browser as an API answer: not kept there.
    assert.equal((await get(thread)).headers.get("cache-control"), "no-store");
    // A stranger gets nothing kept.
    assert.equal((await get(thread, {})).status, 401);
    // After fifteen seconds the kept answer is served while it refreshes, and says when it was read.
    now += 20_000;
    const stale = await get(thread);
    assert.equal(Number(stale.headers.get("x-built-at")), now - 20_000);
    assert.equal((await stale.json()).version, first.version);
    await Promise.all(waits.splice(0));
    assert.equal(reads(thread), 2);
    // A page that got an old answer asks again with x-lab-fresh and waits for a fresh read.
    now += 20_000;
    const asked = await get(thread, { ...auth, "x-lab-fresh": "1" });
    assert.equal(reads(thread), 3);
    assert.ok((await asked.json()).version > first.version);
    assert.equal(waits.length, 0);
    // A write through this host: the next read goes to the platform.
    now += 1_000;
    const posted = await host.fetch(new Request(origin + "/api/participation/bulletin/threads/bt1_" + "a".repeat(24) + "/posts",
      { method: "POST", headers: auth, body: "{}" }), env, ctx);
    assert.equal(posted.status, 201);
    now += 1;
    await get(thread);
    assert.equal(reads(thread), 4);
    // Past an hour nothing kept is served.
    now += 3_700_000;
    await get(thread);
    assert.equal(reads(thread), 5);
    // An answer that sets a cookie is never kept; reads outside the shared set are never kept.
    const cookied = "/api/participation/bulletin/threads/bt1_" + "c".repeat(24);
    await get(cookied); await get(cookied);
    assert.equal(reads(cookied), 2);
    await get("/api/participation/capabilities"); await get("/api/participation/capabilities");
    assert.equal(reads("/api/participation/capabilities"), 2);
    for (const url of caches.default.entries.keys()) assert.doesNotMatch(url, /capabilities|bt1_c{24}/);
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("a read that started before a write and lands after it is not kept as newer than the write", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  globalThis.caches = { default: edgeCache() };
  try {
    const { default: isolate } = await import(`${worker}?isolate=write-race`);
    const { env, calls, hold } = lab();
    const auth = { Authorization: "Bearer pfast1_race-fixture" };
    const get = path => isolate.fetch(new Request(origin + path, { headers: auth }), env, { waitUntil() {} });
    const thread = "/api/participation/bulletin/threads/bt1_" + "f".repeat(24);
    const reads = () => calls.filter(call => call === `GET ${thread}`).length;
    // The read reaches the platform before the write and answers after it.
    const release = hold("read");
    const slow = get(thread);
    while (reads() < 1) await new Promise(resolve => setImmediate(resolve));
    now += 1_000;
    const posted = await isolate.fetch(new Request(origin + thread + "/posts", { method: "POST", headers: auth, body: "{}" }), env);
    assert.equal(posted.status, 201);
    now += 1_000;
    release();
    const before = await (await slow).json();
    // The next read goes to the platform: the slow answer was not kept.
    now += 1_000;
    const after = await (await get(thread)).json();
    assert.equal(reads(), 2);
    assert.ok(after.version > before.version);
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("a maintainer's write makes kept reads stale, and a hidden thread or blob stops being served", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  // Two data centers, each with its own edge cache; the maintainer's write goes through the first.
  const [first, second] = [edgeCache(), edgeCache()];
  globalThis.caches = { default: first };
  try {
    const { default: here } = await import(`${worker}?isolate=maintainer-here`);
    const { default: there } = await import(`${worker}?isolate=maintainer-there`);
    const { env, hide } = lab();
    const waits = [];
    const ctx = { waitUntil: promise => waits.push(promise) };
    const auth = { Authorization: "Bearer pfast1_moderation-fixture" };
    const get = (isolate, path) => isolate.fetch(new Request(origin + path, { headers: auth }), env, ctx);
    const thread = "/api/participation/bulletin/threads/bt1_" + "9".repeat(24);
    const blob = "/api/participation/bulletin/blobs/cas1_" + "8".repeat(64);
    for (const path of [thread, blob]) assert.equal((await get(here, path)).status, 200, path);
    caches.default = second;
    for (const path of [thread, blob]) assert.equal((await get(there, path)).status, 200, path);
    // The maintainer hides both through the first data center.
    caches.default = first;
    hide(thread); hide(blob);
    now += 1_000;
    const moderated = await here.fetch(new Request(origin + "/api/participation/admin/bulletin/moderate", { method: "POST",
      headers: { "x-maintainer-token": "maintainer-fixture", "content-type": "application/json" },
      body: JSON.stringify({ kind: "thread", id: "bt1_" + "9".repeat(24), hidden: true }) }), env);
    assert.ok(moderated.ok);
    now += 1;
    for (const path of [thread, blob]) assert.equal((await get(here, path)).status, 404, path);
    // Where the write was not seen, each is served once past its fifteen seconds, then never again.
    caches.default = second;
    now += 20_000;
    for (const path of [thread, blob]) assert.equal((await get(there, path)).status, 200, path);
    await Promise.all(waits.splice(0));
    for (const path of [thread, blob]) assert.equal((await get(there, path)).status, 404, path);
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("a read with x-lab-fresh always reaches the platform, for a thread read moments ago and for a blob", async () => {
  const realNow = Date.now;
  let now = 1_800_000_000_000;
  Date.now = () => now;
  globalThis.caches = { default: edgeCache() };
  try {
    // An isolate of its own: no write an earlier test made through this host is in its memory.
    const { default: isolate } = await import(`${worker}?isolate=refresh`);
    const { env, calls } = lab();
    const auth = { Authorization: "Bearer pfast1_refresh-fixture" };
    const get = (path, headers = auth) => isolate.fetch(new Request(origin + path, { headers }), env, { waitUntil() {} });
    const reads = path => calls.filter(call => call === `GET ${path}`).length;
    for (const path of ["/api/participation/bulletin/threads/bt1_" + "d".repeat(24),
      "/api/participation/bulletin/blobs/cas1_" + "e".repeat(64)]) {
      const first = await (await get(path)).json();
      now += 1_000;
      assert.equal((await (await get(path)).json()).version, first.version, `${path} is kept`);
      const asked = await get(path, { ...auth, "x-lab-fresh": "1" });
      assert.ok((await asked.json()).version > first.version, path);
      assert.equal(reads(path), 2, path);
    }
  } finally {
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("only a static file named by the digest of its bytes is kept by the browser; pages, data and the rest are no-store", async () => {
  const { env } = lab();
  const cookie = { Cookie: "pvfast-private.session_token=files-fixture" };
  const get = (path, headers = cookie, method = "GET") => host.fetch(new Request(origin + path, { headers, method }), env);
  const named = createHash("sha256").update("ASSET").digest("hex").slice(0, 12);
  assert.equal((await get(`/lab.js?v=${named}`)).headers.get("cache-control"), "private, max-age=31536000, immutable");
  assert.equal(await (await get(`/lab.js?v=${named}`)).text(), "ASSET");
  // A digest that is not the file's, or any other query, changes nothing.
  for (const path of ["/lab.js", "/lab.js?v=0123456789ab", "/lab.js?v=1", `/lab.js?w=${named}`]) {
    assert.equal((await get(path)).headers.get("cache-control"), "no-store", path);
  }
  // Pages, data and documents are never kept, whatever the query.
  for (const path of ["/", `/?v=${named}`, "/workshop", `/workshop?v=${named}`, `/data/board.json?v=${named}`,
    `/notes.md?v=${named}`, `/agent-brief.md?v=${named}`]) {
    assert.equal((await get(path)).headers.get("cache-control"), "no-store", path);
  }
  assert.equal((await get(`/lab.js?v=${named}`, cookie, "HEAD")).headers.get("cache-control"), "no-store");
  assert.equal((await get("/", {})).headers.get("cache-control"), "no-store");
  assert.equal((await get("/join.sh", {})).headers.get("cache-control"), "no-store");
  for (const response of [await get(`/lab.js?v=${named}`), await get("/")]) {
    assert.match(response.headers.get("content-security-policy"), /default-src 'self'/);
    assert.match(response.headers.get("x-robots-tag"), /noindex/);
  }
});
