import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { readdir, readFile } from "node:fs/promises";
import worker from "../src/worker.ts";
import { browserOrigins, createAuth, originFor } from "../src/auth.ts";
import { privateResearch } from "../src/private-research.ts";
import { siteById, siteForTopic } from "../src/sites.ts";
import { UNKNOWN_CLIENT, issueAnonymousGrant } from "../src/participation.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { createPost, createThread, postDetail, putBlob, threadContext } from "../src/bulletin.ts";
import { verifyAttestation } from "../src/attestations.ts";
import { generateKeyPairSync, sign as edSign } from "node:crypto";

const origin = "http://127.0.0.1:8999";
const DB = new LocalD1Database();
const env = { DB, AUTH_ENV: "development", AUTH_ORIGIN: origin,
  PRIVATE_RESEARCH: "1", PRIVATE_GITHUB_SUBJECTS: '["42"]',
  PRIVATE_SITE_JSON: JSON.stringify({ campaign_id: "private-fixture-v1", site: "private-fixture.provably.fast",
    topic: "MATHEMATICS", title: "Private research" }),
  BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
  ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
  GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
  ASSETS: { fetch: async () => new Response("generic sign-in") } };
let profileId = 42;
const oldFetch = globalThis.fetch;
before(async () => {
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter(n => n.endsWith(".sql")).sort()) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await DB.exec(sql.split("\n").filter(line => !line.trimStart().startsWith("--")).join(" "));
  }
  globalThis.fetch = async input => {
    const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
    if (url === "https://github.com/login/oauth/access_token") return Response.json({ access_token: "synthetic-token", token_type: "bearer" });
    if (url === "https://api.github.com/user") return Response.json({ id: profileId, login: `User${profileId}`, email: null });
    if (url === "https://api.github.com/user/emails") return Response.json([{ email: `${profileId}@example.test`, primary: true, verified: true }]);
    throw new Error("unexpected external request");
  };
});
after(() => { globalThis.fetch = oldFetch; DB.close(); });
const cookies = r => r.headers.getSetCookie().map(s => s.split(";")[0]).join("; ");
const call = (path, { method = "GET", cookie, token, body, headers = {} } = {}, cfg = env) => worker.fetch(new Request(origin + path, {
  method, headers: { ...(cookie ? { Cookie: cookie } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(body ? { "Content-Type": "application/json", Origin: origin } : {}), ...headers },
  ...(body ? { body: JSON.stringify(body) } : {}) }), cfg);
async function login() {
  await DB.prepare('DELETE FROM "rateLimit"').run();
  const start = await call("/api/auth/sign-in/social", { method: "POST", body: { provider: "github" } });
  assert.equal(start.status, 200);
  const state = new URL((await start.json()).url).searchParams.get("state");
  return call(`/api/auth/callback/github?state=${encodeURIComponent(state)}&code=fixture`, { cookie: cookies(start) });
}

test("private configuration is complete, exact, and isolated from public sites", () => {
  const prod = { ...env, AUTH_ENV: "production", AUTH_ORIGIN: "https://private-fixture.provably.fast" };
  assert.equal(originFor(prod), prod.AUTH_ORIGIN);
  assert.deepEqual([...browserOrigins(prod)], [prod.AUTH_ORIGIN]);
  assert.equal(siteById("proven-mca-graph-v1", prod), null);
  assert.equal(siteForTopic("MATHEMATICS", prod).origin, prod.AUTH_ORIGIN);
  const options = createAuth(prod).options.advanced;
  assert.equal(options.cookiePrefix, "pvfast-private");
  assert.equal(options.crossSubDomainCookies.enabled, false);
  for (const change of [{ PRIVATE_RESEARCH: "0" }, { PRIVATE_RESEARCH: undefined },
    { PRIVATE_GITHUB_SUBJECTS: '[]' }, { PRIVATE_GITHUB_SUBJECTS: '["not-an-id"]' },
    { PRIVATE_GITHUB_SUBJECTS: '["42","42"]' }, { PRIVATE_SITE_JSON: "{}" },
    { AUTH_ORIGIN: "https://provably.fast" }]) assert.throws(() => originFor({ ...prod, ...change }));
  assert.equal(privateResearch({}), null);
});

test("unsigned reads, HEAD, blobs and spoofed identity cannot reach research or cache", async () => {
  const oldCaches = globalThis.caches;
  globalThis.caches = { default: { match() { throw new Error("must not read cache"); }, put() { throw new Error("must not write cache"); } } };
  try {
    for (const path of ["capabilities", "graph", "feed", "profiles", "bulletin/threads", "bulletin/ledger/head",
      `bulletin/blobs/cas1_${"a".repeat(64)}`, "private/access"]) {
      for (const method of ["GET", ...(path.startsWith("bulletin/") ? ["HEAD"] : [])]) {
        const r = await call(`/api/participation/${path}`, { method, headers: { "x-github-subject": "42", "x-pf-subject": "42" } });
        assert.equal(r.status, 401, `${method} ${path}`);
        assert.equal(r.headers.get("cache-control"), "no-store");
        assert.match(r.headers.get("x-robots-tag"), /noindex/);
        if (method === "HEAD") assert.equal(await r.text(), "");
      }
    }
  } finally { globalThis.caches = oldCaches; }
  assert.equal((await call("/api/participation/capabilities", { cookie: "pvfast.session_token=public-cookie" })).status, 401);
  assert.equal((await call("/api/auth/status")).status, 200);
  assert.doesNotMatch(await (await call("/api/auth/status")).text(), /private|research|confidential-target/i);
  assert.equal((await call("/api/participation/private/access", {}, {
    ...env, BETTER_AUTH_SECRET: undefined, GITHUB_CLIENT_SECRET: undefined,
  })).status, 401);
  assert.equal((await call("/api/auth/account")).status, 200);
  assert.equal((await call("/api/auth/anonymous/token", { method: "POST", body: { client_id: "pvfast-cli" } })).status, 403);
  await assert.rejects(issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null }), error => error.code === "SIGN_IN_REQUIRED");
});

test("GitHub nonmembers never receive a session; member reads recheck membership and skip cache", async () => {
  profileId = 43;
  const denied = await login();
  // A nonmember lands on the instance's sign-in page, which says the account is not a member.
  assert.equal(denied.status, 302, await denied.clone().text());
  assert.equal(denied.headers.get("location"), "https://private-fixture.provably.fast/?access=denied");
  assert.equal(denied.headers.get("cache-control"), "no-store");
  assert.doesNotMatch(cookies(denied), /session_token=/);
  assert.equal(await DB.prepare('SELECT COUNT(*) n FROM session').first("n"), 0);
  profileId = 42;
  const accepted = await login();
  assert.equal(accepted.status, 302, await accepted.clone().text());
  const cookie = cookies(accepted);
  assert.match(cookie, /pvfast-private\.session_token=/);
  const oldCaches = globalThis.caches;
  globalThis.caches = { default: { match() { throw new Error("private cache read"); }, put() { throw new Error("private cache write"); } } };
  try {
    for (const path of ["private/access", "capabilities", "bulletin/threads", "profiles", "graph", "feed"]) {
      const r = await call(`/api/participation/${path}`, { cookie });
      assert.equal(r.status, 200, `${path}: ${await r.clone().text()}`);
      assert.equal(r.headers.get("cache-control"), "no-store");
    }
  } finally { globalThis.caches = oldCaches; }
  const removed = { ...env, PRIVATE_GITHUB_SUBJECTS: '["99"]' };
  assert.equal((await call("/api/participation/capabilities", { cookie }, removed)).status, 401);
  assert.equal((await call("/api/auth/identity", { cookie }, removed)).status, 401);
  assert.equal((await call("/api/participation/capabilities", { cookie, headers: { Origin: "https://starks.provably.fast" } })).status, 403);
});

test("device grants authenticate private reads, and removal blocks outstanding approvals and tokens", async () => {
  profileId = 42;
  const cookie = cookies(await login());
  async function approve() {
    await DB.prepare("UPDATE device_authorization SET created_at = 0").run();
    const start = await call("/api/auth/device/code", { method: "POST", body: { client_id: "pvfast-cli" } });
    assert.equal(start.status, 200, await start.clone().text());
    const device = await start.json();
    for (const [path, body] of [["preview", { user_code: device.user_code }], ["decision", { user_code: device.user_code, approve: true }]]) {
      const r = await call(`/api/auth/device/${path}`, { method: "POST", cookie, body });
      assert.equal(r.status, 200, await r.clone().text());
    }
    return device;
  }
  const device = await approve();
  const body = { client_id: "pvfast-cli", device_code: device.device_code };
  const removed = { ...env, PRIVATE_GITHUB_SUBJECTS: '["99"]' };
  assert.equal((await call("/api/auth/device/token", { method: "POST", body }, removed)).status, 403);
  const redeemed = await call("/api/auth/device/token", { method: "POST", body });
  assert.equal(redeemed.status, 200, await redeemed.clone().text());
  const token = (await redeemed.json()).access_token;
  assert.equal((await call("/api/participation/private/access", { token })).status, 200);
  assert.equal((await call("/api/participation/private/access", { cookie, token })).status, 401);
  assert.equal((await call("/api/participation/private/access", { token }, removed)).status, 403);
  await DB.prepare("UPDATE participation_grant SET state = 'REVOKED' WHERE subject = '42'").run();
  assert.equal((await call("/api/participation/private/access", { token })).status, 401);
});

test("private attachment and program fallbacks stay on the configured origin across every post projection", async () => {
  profileId = 42;
  const cookie = cookies(await login());
  const userId = await DB.prepare('SELECT "userId" FROM account WHERE "accountId" = ?').bind("42").first("userId");
  const principal = { userId, subject: "42" };
  const blob = await putBlob(env, principal, { media_type: "text/x-python", content: "# inert fixture; never executed\n" });
  const parts = [{ kind: "blob", name: "fixture.py", blob_id: blob.blob_id },
    { kind: "check", name: "check", blob_id: blob.blob_id },
    { kind: "operator", name: "operator", blob_id: blob.blob_id }];
  const created = await createThread(env, principal, { topic: "MATHEMATICS", title: "Private attachments",
    body: "Transport fixture only", parts, idempotency_key: "private-fallback-thread" });
  const threadId = created.thread_id;
  const firstPost = created.posts[0];
  const replyBody = { body: "Private attachment reply", parts, idempotency_key: "private-fallback-reply" };
  const reply = await createPost(env, principal, threadId, replyBody);
  const replay = await createPost(env, principal, threadId, replyBody);
  const detail = await postDetail(env, reply.post_id);
  const context = await threadContext(env, threadId, new URL(origin));
  const read = await call(`/api/participation/bulletin/threads/${threadId}`, {
    cookie, headers: { "X-Forwarded-Host": "public.example.test" },
  });
  assert.equal(read.status, 200);
  const page = await read.json();
  for (const post of [firstPost, reply, replay, detail, context.question, ...page.posts]) {
    assert.equal(post.part_fallbacks.length, 3);
    assert.equal(post.part_fallbacks[0], `attached file fixture.py: https://private-fixture.provably.fast/api/participation/bulletin/blobs/${blob.blob_id}`);
    for (const fallback of post.part_fallbacks.slice(1)) {
      assert.ok(fallback.includes(`source https://private-fixture.provably.fast/api/participation/bulletin/blobs/${blob.blob_id}`));
      assert.match(fallback, /runs https:\/\/private-fixture\.provably\.fast\/api\/participation\/bulletin\/programs\/bpg1_/);
    }
    assert.doesNotMatch(post.part_fallbacks.join("\n"), /https:\/\/provably\.fast|public\.example\.test/);
  }
  assert.equal((await call(`/api/participation/bulletin/blobs/${blob.blob_id}`)).status, 401);
});

test("a private instance's default thread listing holds its own board's threads", async () => {
  profileId = 42;
  const cookie = cookies(await login());
  const userId = await DB.prepare('SELECT "userId" FROM account WHERE "accountId" = ?').bind("42").first("userId");
  const principal = { userId, subject: "42" };
  const board = await createThread(env, principal, { topic: "MATHEMATICS", title: "Board thread",
    body: "Listing fixture", idempotency_key: "private-listing-board" });
  const platform = await createThread(env, principal, { topic: "PLATFORM", title: "Platform thread",
    body: "Listing fixture", idempotency_key: "private-listing-platform" });
  const ids = async (query, cfg = env) => {
    const r = await call(`/api/participation/bulletin/threads${query}`, { cookie }, cfg);
    assert.equal(r.status, 200, await r.clone().text());
    return (await r.json()).threads.map(t => t.thread_id);
  };
  for (const query of ["", "?status=OPEN"]) {
    const listed = await ids(query);
    assert.ok(listed.includes(board.thread_id) && listed.includes(platform.thread_id), query);
  }
  assert.deepEqual((await ids("?topic=PLATFORM")).includes(board.thread_id), false);
  // The same rows read by a public deployment keep the public default: no mathematics threads.
  const { PRIVATE_RESEARCH, PRIVATE_GITHUB_SUBJECTS, PRIVATE_SITE_JSON, ...publicEnv } = env;
  const publicListing = await ids("", publicEnv);
  assert.ok(publicListing.includes(platform.thread_id) && !publicListing.includes(board.thread_id));
});

test("private gateway and direct thread Worker enforce real platform authentication before local assets", async () => {
  const { default: host } = await import("../../../research/discovery/site-host/worker.js");
  const { default: threads } = await import("../../../research/discovery/thread-pages/worker.js");
  const assetReads = [];
  const platform = { fetch: request => worker.fetch(request, env) };
  const threadEnv = { PRIVATE_RESEARCH: "1", PRIVATE_ORIGIN: origin, PLATFORM: platform };
  const gateway = { ...threadEnv, THREADS: { fetch: request => threads.fetch(request, threadEnv) },
    ASSETS: { fetch: async request => { assetReads.push(request.url); return new Response("PRIVATE ASSET"); } } };
  const get = (path, headers = {}, cfg = gateway, method = "GET") => host.fetch(new Request(origin + path, { headers, method }), cfg);
  for (const path of ["/", "/workshop", "/workshop.js", "/agent-brief.md", "/data/campaigns.json", "/threads", "/v2.css", "/participant.zip", "/participant-manifest.json"]) {
    const denied = await get(path);
    assert.equal(denied.status, 401, path);
    assert.doesNotMatch(await denied.text(), /PRIVATE ASSET|research|workshop|confidential-target/i);
    assert.match(denied.headers.get("x-robots-tag"), /noindex/);
  }
  assert.equal(assetReads.length, 0);
  const missingFlags = { ...gateway, PRIVATE_RESEARCH: undefined, PRIVATE_ORIGIN: undefined };
  assert.equal((await get("/", {}, gateway, "HEAD")).status, 401);
  assert.equal((await threads.fetch(new Request(origin + "/threads"), threadEnv)).status, 401);
  assert.equal((await get("/api/auth/status")).status, 200);
  assert.equal((await get("/private-login.js")).status, 200);
  assert.doesNotMatch(await (await get("/private-login.js")).text(), /research|workshop|confidential-target/i);
  // The sign-in page says access is by invitation, and after a refused sign-in that the account is
  // not a member, still naming nothing about the instance.
  const signIn = await (await get("/")).text();
  assert.match(signIn, /invited members/);
  const refused = await get("/?access=denied");
  assert.equal(refused.status, 401);
  const refusedText = await refused.text();
  assert.match(refusedText, /not a member/);
  assert.match(refusedText, /Sign in with GitHub/);
  assert.doesNotMatch(refusedText, /research|workshop|confidential-target/i);
  const css = await get("/private-login.css");
  assert.equal(css.status, 200);
  assert.match(css.headers.get("content-type"), /text\/css/);
  assert.equal((await get("/", {}, { ...gateway, PRIVATE_RESEARCH: "0" })).status, 503);
  assert.equal((await get("/", {}, { ...gateway, PLATFORM: undefined })).status, 503);
  assert.equal((await get("/", { Origin: "https://provably.fast" })).status, 403);
  profileId = 42;
  const cookie = cookies(await login());
  assert.equal((await get("/workshop", { Cookie: cookie })).status, 200);
  assert.equal((await get("/", { Cookie: cookie })).status, 200);
  // The instance's own landing page is its home; the shared research page is app.html.
  assert.deepEqual(assetReads.map(url => new URL(url).pathname), ["/app.html", "/index.html"]);
  assert.equal((await get("/api/participation/capabilities", { Cookie: cookie })).status, 200);
  const created = await call("/api/auth/bulletin/threads", { method: "POST", cookie,
    body: { topic: "MATHEMATICS", title: "Private target qualification", body: "Baseline pending.", idempotency_key: "private-test-thread" } });
  assert.equal(created.status, 201, await created.clone().text());
  const threadId = (await created.json()).thread_id;
  const page = await get(`/threads/${threadId}`, { Cookie: cookie });
  assert.equal(page.status, 200, await page.clone().text());
  assert.match(await page.text(), /Private target qualification/);
  assert.equal(page.headers.get("location"), null);
  const removedThreadEnv = { ...threadEnv, PLATFORM: { fetch: request => worker.fetch(request, { ...env, PRIVATE_GITHUB_SUBJECTS: '["99"]' }) } };
  assert.equal((await threads.fetch(new Request(origin + `/threads/${threadId}`, { headers: { Cookie: cookie } }), removedThreadEnv)).status, 401);
});

test("a private instance serves only the files it names to an agent with no grant", async () => {
  const { default: host } = await import("../../../research/discovery/site-host/worker.js");
  const reads = [];
  const platform = { fetch: request => worker.fetch(request, env) };
  const base = { PRIVATE_RESEARCH: "1", PRIVATE_ORIGIN: origin, PLATFORM: platform,
    THREADS: { fetch: async () => new Response("THREADS") },
    ASSETS: { fetch: async request => { const path = new URL(request.url).pathname; reads.push(`${request.method} ${path}`); return new Response(`ASSET ${path}`); } } };
  const files = ["/join.sh", "/participant.zip", "/participant-manifest.json"];
  const named = { ...base, PRIVATE_PUBLIC_FILES: JSON.stringify(files) };
  const get = (path, cfg = named, method = "GET") => host.fetch(new Request(origin + path, { method }), cfg);
  for (const path of files) {
    const served = await get(path);
    assert.equal(served.status, 200, path);
    assert.equal(await served.text(), `ASSET ${path}`);
    assert.equal(served.headers.get("cache-control"), "no-store");
    assert.match(served.headers.get("x-robots-tag"), /noindex/);
    assert.equal((await get(path, named, "HEAD")).status, 200, path);
    assert.equal((await get(path, base)).status, 401, path);
    assert.equal((await get(path, named, "POST")).status, 401, path);
  }
  for (const path of ["/", "/workshop", "/agent-brief.md", "/harness.zip", "/harness-manifest.json", "/source/proving-1961420b.bundle",
    "/join.sh/", "/JOIN.SH", "/threads", "/data/campaigns.json"]) {
    const denied = await get(path);
    assert.equal(denied.status, 401, path);
    assert.doesNotMatch(await denied.text(), /ASSET/);
  }
  assert.deepEqual(reads, files.flatMap(path => [`GET ${path}`, `HEAD ${path}`]));
  // An agent with no grant is told how to join; a browser still gets the sign-in page.
  const agent = await host.fetch(new Request(origin + "/agent-brief.md", { headers: { Accept: "*/*" } }), named);
  assert.equal(agent.status, 401);
  assert.match(agent.headers.get("content-type"), /text\/plain/);
  const hint = await agent.text();
  assert.match(hint, /curl -fsSO http:\/\/127\.0\.0\.1:8999\/join\.sh && bash join\.sh AGENT_NAME/);
  assert.doesNotMatch(hint, /ASSET|research|workshop|confidential-target/i);
  const browser = await host.fetch(new Request(origin + "/agent-brief.md", { headers: { Accept: "text/html,*/*" } }), named);
  assert.match(await browser.text(), /Sign in with GitHub/);
  assert.match(await (await host.fetch(new Request(origin + "/agent-brief.md"), base)).text(), /Sign in with GitHub/);
  // API clients keep the platform's own JSON refusal.
  const api = await host.fetch(new Request(origin + "/api/participation/capabilities", { headers: { Accept: "*/*" } }), named);
  assert.equal(api.status, 401);
  assert.doesNotMatch(await api.text(), /join\.sh/);
  for (const bad of ["not json", "{}", '["/data/campaigns.json"]', '["/"]', '["join.sh"]', '[1]', '["/a..b"]', JSON.stringify(Array(9).fill("/join.sh"))]) {
    assert.equal((await get("/join.sh", { ...base, PRIVATE_PUBLIC_FILES: bad })).status, 503, bad);
  }
  assert.equal(reads.length, 6);
});

test("graph admission reaches only the admin routes and the graph read, with the maintainer secret", async () => {
  const { default: host } = await import("../../../research/discovery/site-host/worker.js");
  const secret = "maintainer-fixture-secret-0123456789abcdef";
  const withSecret = { ...env, PARTICIPATION_PUBLISH_SECRET: secret };
  const assetReads = [];
  const gateway = { PRIVATE_RESEARCH: "1", PRIVATE_ORIGIN: origin, PLATFORM: { fetch: request => worker.fetch(request, withSecret) },
    THREADS: { fetch: async () => new Response("PRIVATE THREAD") },
    ASSETS: { fetch: async request => { assetReads.push(request.url); return new Response("PRIVATE ASSET"); } } };
  const get = (path, headers = {}, cfg = gateway) => host.fetch(new Request(origin + path, { headers }), cfg);
  const maintainer = { "X-Maintainer-Token": secret };
  const graph = await get("/api/participation/graph", maintainer);
  assert.equal(graph.status, 200, await graph.clone().text());
  assert.equal(graph.headers.get("cache-control"), "no-store");
  assert.equal((await get("/api/participation/admin/export?kind=proposal", maintainer)).status, 200);
  // A wrong secret reads nothing, and neither does any secret while the instance has none.
  const unset = { ...gateway, PLATFORM: { fetch: request => worker.fetch(request, env) } };
  for (const [headers, cfg, status] of [[{ "X-Maintainer-Token": `wrong-${secret}` }, gateway, 401], [maintainer, unset, 404]]) {
    for (const path of ["/api/participation/graph", "/api/participation/admin/export?kind=proposal"]) {
      const r = await get(path, headers, cfg);
      assert.equal(r.status, status, path);
      assert.doesNotMatch(await r.text(), /records|proposal_body|snapshot_id/);
    }
  }
  // The secret opens no other route, asset or thread page, and never travels beside a member credential.
  for (const path of ["/", "/workshop", "/agent-brief.md", "/threads", "/api/participation/feed",
    "/api/participation/bulletin/threads", "/api/participation/private/access", "/api/auth/account"]) {
    assert.equal((await get(path, maintainer)).status, 404, path);
  }
  for (const extra of [{ Cookie: "pvfast-private.session_token=fixture" }, { Authorization: "Bearer fixture-grant" }]) {
    assert.equal((await get("/api/participation/graph", { ...maintainer, ...extra })).status, 404);
  }
  assert.equal(assetReads.length, 0);
  // At the platform itself the secret reads the graph only.
  assert.equal((await call("/api/participation/graph", { headers: maintainer }, withSecret)).status, 200);
  assert.equal((await call("/api/participation/feed", { headers: maintainer }, withSecret)).status, 401);
  assert.equal((await call("/api/participation/graph", { headers: { ...maintainer, Cookie: "pvfast-private.session_token=fixture" } }, withSecret)).status, 401);
});

test("a private instance serves no shared boot answer: its pages read each walk behind the member check", async () => {
  const cookie = cookies(await login());
  for (const options of [{}, { cookie }]) {
    const response = await call("/api/participation/boot", options);
    assert.ok([401, 404].includes(response.status), String(response.status));
    assert.doesNotMatch(await response.text(), /"events"|"threads"|"feed"/);
  }
});

test("a private instance's checks Worker runs as the member and holds the only key its platform trusts", async () => {
  const { default: host } = await import("../../../research/discovery/site-host/worker.js");
  const seen = [];
  const checks = { fetch: async request => {
    seen.push([request.method, new URL(request.url).pathname, request.headers.has("cookie") || request.headers.has("authorization")]);
    return Response.json({ schema_version: 1 });
  } };
  const gateway = { PRIVATE_RESEARCH: "1", PRIVATE_ORIGIN: origin, PLATFORM: { fetch: request => worker.fetch(request, env) },
    THREADS: { fetch: async () => new Response("PRIVATE THREAD") }, ASSETS: { fetch: async () => new Response("PRIVATE ASSET") }, CHECKS: checks };
  const post = (path, headers = {}, cfg = gateway) => host.fetch(new Request(origin + path, { method: "POST", headers }), cfg);
  assert.equal((await post("/api/checks/try")).status, 401);
  assert.deepEqual(seen, []);
  profileId = 42;
  const cookie = cookies(await login());
  assert.equal((await post("/api/checks/try", { Cookie: cookie })).status, 200);
  assert.deepEqual(seen, [["POST", "/api/checks/try", true]]);
  const { CHECKS: _unused, ...withoutChecks } = gateway;
  assert.equal((await post("/api/checks/try", { Cookie: cookie }, withoutChecks)).status, 404);
  // Only the instance's own key verifies; the public key, a dev key and an unconfigured instance verify nothing.
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const statement = id => JSON.stringify({ v: 1, key: id, kind: "ledger_head", sequence: 1, event_hash: "0".repeat(64), at: 1 });
  const signature = text => edSign(null, Buffer.from(text), privateKey).toString("base64url");
  const own = { ...env, PRIVATE_CHECKS_KEY_ID: "lab1", PRIVATE_CHECKS_PUBLIC_KEY: raw };
  assert.equal((await verifyAttestation(own, statement("lab1"), signature(statement("lab1")))).key, "lab1");
  for (const [cfg, id] of [[own, "ck1"], [env, "lab1"], [{ ...own, PRIVATE_CHECKS_KEY_ID: "ck1" }, "ck1"],
    [{ ...own, CHECKS_DEV_PUBLIC_KEY: raw }, "dev"]]) {
    await assert.rejects(verifyAttestation(cfg, statement(id), signature(statement(id))), error => error.code === "ATTESTATION_INVALID", id);
  }
});
