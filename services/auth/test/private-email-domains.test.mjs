import assert from "node:assert/strict";
import { after, before, mock, test } from "node:test";
import { readdir, readFile } from "node:fs/promises";
import worker from "../src/worker.ts";
import { GITHUB_READ_DEADLINE_MS, githubRead } from "../src/auth.ts";
import { privateResearch, privateSubjectAdmitted, verifiedMemberDomain } from "../src/private-research.ts";
import { LocalD1Database } from "./local-d1.mjs";

const origin = "http://127.0.0.1:8999";
const DB = new LocalD1Database();
const env = { DB, AUTH_ENV: "development", AUTH_ORIGIN: origin,
  PRIVATE_RESEARCH: "1", PRIVATE_GITHUB_SUBJECTS: '["42"]',
  PRIVATE_EMAIL_DOMAINS: '["example.org","example.net"]',
  PRIVATE_SITE_JSON: JSON.stringify({ campaign_id: "private-fixture-v1", site: "private-fixture.provably.fast",
    topic: "MATHEMATICS", title: "Private research" }),
  BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
  ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
  GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
  ASSETS: { fetch: async () => new Response("generic sign-in") } };
// What GitHub reports for the account that signs in next.
let profileId = 42;
let emails = [];
// A GitHub read that stalls, by URL: "request" never answers; "body" answers and never ends its body.
let stalled = {};
let reached = null;
let lastSignal = null;
const oldFetch = globalThis.fetch;
before(async () => {
  for (const name of (await readdir(new URL("../migrations/", import.meta.url))).filter(n => n.endsWith(".sql")).sort()) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await DB.exec(sql.split("\n").filter(line => !line.trimStart().startsWith("--")).join(" "));
  }
  const member = await readFile(new URL("../private/private_member.sql", import.meta.url), "utf8");
  await DB.exec(member.split("\n").filter(line => !line.trimStart().startsWith("--")).join(" "));
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
    if (stalled[url]) {
      lastSignal = init?.signal ?? null;
      reached?.();
      if (stalled[url] === "request") return new Promise(() => {});
      return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"id":')); } }),
        { headers: { "content-type": "application/json" } });
    }
    if (url === "https://github.com/login/oauth/access_token") return Response.json({ access_token: "synthetic-token", token_type: "bearer" });
    if (url === "https://api.github.com/user") return Response.json({ id: profileId, login: `User${profileId}`, email: null });
    if (url === "https://api.github.com/user/emails") return Response.json(emails);
    throw new Error("unexpected external request");
  };
});
after(() => { globalThis.fetch = oldFetch; DB.close(); });
const cookies = r => r.headers.getSetCookie().map(s => s.split(";")[0]).join("; ");
const call = (path, { method = "GET", cookie, token, body } = {}, cfg = env) => worker.fetch(new Request(origin + path, {
  method, headers: { ...(cookie ? { Cookie: cookie } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(body ? { "Content-Type": "application/json", Origin: origin } : {}) },
  ...(body ? { body: JSON.stringify(body) } : {}) }), cfg);
async function login(id, addresses, cfg = env) {
  profileId = id; emails = addresses;
  await DB.prepare('DELETE FROM "rateLimit"').run();
  const start = await call("/api/auth/sign-in/social", { method: "POST", body: { provider: "github" } }, cfg);
  assert.equal(start.status, 200);
  const state = new URL((await start.json()).url).searchParams.get("state");
  return call(`/api/auth/callback/github?state=${encodeURIComponent(state)}&code=fixture`, { cookie: cookies(start) }, cfg);
}
const denied = r => r.status === 302 && r.headers.get("location") === "https://private-fixture.provably.fast/?access=denied"
  && !/session_token=/.test(cookies(r));
const row = subject => DB.prepare("SELECT domain, state FROM private_member WHERE subject = ?").bind(subject).first();

test("the domain list is optional, exact and validated", () => {
  assert.deepEqual([...privateResearch(env).domains], ["example.org", "example.net"]);
  const { PRIVATE_EMAIL_DOMAINS, ...listOnly } = env;
  assert.equal(privateResearch(listOnly).domains.size, 0);
  for (const bad of ["[]", '["Example.org"]', '["example"]', '["a.co","a.co"]', '"example.org"', '["*.example.org"]',
    '["@example.org"]', "not json", JSON.stringify(Array.from({ length: 11 }, (_, i) => `d${i}.test`))]) {
    assert.throws(() => privateResearch({ ...env, PRIVATE_EMAIL_DOMAINS: bad }), /PRIVATE_RESEARCH_CONFIGURATION_INVALID/, bad);
  }
  // The domains alone do not make a private deployment.
  assert.throws(() => privateResearch({ PRIVATE_EMAIL_DOMAINS: '["example.org"]' }), /PRIVATE_RESEARCH_CONFIGURATION_INVALID/);
});

test("only a verified address at an exact configured domain counts", () => {
  const pick = list => verifiedMemberDomain(env, list);
  assert.equal(pick([{ email: "a@example.org", verified: true }]), "example.org");
  assert.equal(pick([{ email: "A@Example.NET", verified: true }]), "example.net");
  assert.equal(pick([{ email: "x@example.test", verified: true }, { email: "a@example.net", verified: true }]), "example.net");
  for (const list of [null, "a@example.org", [], [{ email: "a@example.org", verified: false }],
    [{ email: "a@example.org" }], [{ email: "a@example.org", verified: "true" }],
    [{ email: "a@evilexample.org", verified: true }], [{ email: "a@mail.example.org", verified: true }],
    [{ email: "a@example.org.evil.test", verified: true }], [{ email: "example.org", verified: true }],
    [{ email: "@example.org", verified: true }], [{ email: "a@example.org@evil.test", verified: true }]]) {
    assert.equal(pick(list), null, JSON.stringify(list));
  }
  const { PRIVATE_EMAIL_DOMAINS, ...listOnly } = env;
  assert.equal(verifiedMemberDomain(listOnly, [{ email: "a@example.org", verified: true }]), null);
});

test("a GitHub read past its deadline is aborted, whether the request or its body stalls", async () => {
  for (const mode of ["request", "body"]) {
    stalled = { "https://api.github.com/user": mode };
    await assert.rejects(githubRead("https://api.github.com/user", {}, 20), /GITHUB_READ_TIMEOUT/, mode);
    assert.equal(lastSignal?.aborted, true, mode);
  }
  stalled = {};
  assert.equal((await githubRead("https://api.github.com/user", {}, 1_000)).ok, true);
});

// Both reads ran with no deadline, the address list before the list check, so a stalled GitHub held
// every callback open, a listed account's included.
test("a stalled GitHub read ends the sign-in with a service error and no session, for a listed account too",
  { timeout: 10_000 }, async () => {
  const sessions = () => DB.prepare("SELECT COUNT(*) n FROM session").first("n");
  for (const [id, url, mode] of [[42, "https://api.github.com/user/emails", "request"],
    [79, "https://api.github.com/user", "body"]]) {
    const held = await sessions();
    stalled = { [url]: mode };
    const hit = new Promise(resolve => { reached = resolve; });
    mock.timers.enable({ apis: ["setTimeout"] });
    try {
      const pending = login(id, [{ email: `${id}@example.org`, primary: true, verified: true }]);
      await hit;
      await new Promise(resolve => setImmediate(resolve));
      mock.timers.tick(GITHUB_READ_DEADLINE_MS);
      const response = await pending;
      assert.equal(response.status, 503, mode);
      assert.equal((await response.json()).error.code, "AUTH_SERVICE_UNAVAILABLE", mode);
      assert.doesNotMatch(cookies(response), /session_token=/, mode);
    } finally {
      mock.timers.reset();
      stalled = {};
      reached = null;
    }
    assert.equal(await sessions(), held, mode);
    assert.equal(await row(String(id)), null, mode);
  }
});

test("a listed account signs in with any address, and nothing is recorded for it", async () => {
  const accepted = await login(42, [{ email: "42@example.test", primary: true, verified: true }]);
  assert.equal(accepted.status, 302, await accepted.clone().text());
  assert.match(cookies(accepted), /pvfast-private\.session_token=/);
  assert.equal(await row("42"), null);
});

test("an unlisted account is admitted by a verified address at a configured domain, and only then", async () => {
  for (const addresses of [[{ email: "77@example.test", primary: true, verified: true }],
    [{ email: "77@example.org", primary: true, verified: false }],
    [{ email: "77@evilexample.org", primary: true, verified: true }], []]) {
    assert.ok(denied(await login(77, addresses)), JSON.stringify(addresses));
    assert.equal(await row("77"), null);
  }
  assert.equal(await DB.prepare('SELECT COUNT(*) n FROM session').first("n"), 1); // the listed account's
  const accepted = await login(77, [{ email: "personal@example.test", primary: true, verified: true },
    { email: "Someone@Example.org", primary: false, verified: true }]);
  assert.equal(accepted.status, 302, await accepted.clone().text());
  const cookie = cookies(accepted);
  assert.match(cookie, /pvfast-private\.session_token=/);
  // Only the domain is kept, never the address.
  assert.deepEqual({ ...(await row("77")) }, { domain: "example.org", state: "ADMITTED" });
  for (const path of ["private/access", "capabilities", "bulletin/threads"]) {
    assert.equal((await call(`/api/participation/${path}`, { cookie })).status, 200, path);
  }
  assert.equal((await call("/api/auth/identity", { cookie })).status, 200);
  // The admission is rechecked on every read: dropping the domain, or the whole rule, ends it.
  const other = { ...env, PRIVATE_EMAIL_DOMAINS: '["example.net"]' };
  assert.equal((await call("/api/participation/capabilities", { cookie }, other)).status, 401);
  const { PRIVATE_EMAIL_DOMAINS, ...listOnly } = env;
  assert.equal((await call("/api/participation/capabilities", { cookie }, listOnly)).status, 401);
  assert.equal((await call("/api/participation/capabilities", { cookie })).status, 200);
});

test("an agent grant of a domain member works, and a REVOKED row ends the session, the grant and any new sign-in", async () => {
  const address = [{ email: "78@example.net", primary: true, verified: true }];
  const cookie = cookies(await login(78, address));
  await DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  const start = await call("/api/auth/device/code", { method: "POST", body: { client_id: "pvfast-cli" } });
  const device = await start.json();
  for (const [path, body] of [["preview", { user_code: device.user_code }], ["decision", { user_code: device.user_code, approve: true }]]) {
    assert.equal((await call(`/api/auth/device/${path}`, { method: "POST", cookie, body })).status, 200, path);
  }
  const redeemed = await call("/api/auth/device/token", { method: "POST", body: { client_id: "pvfast-cli", device_code: device.device_code } });
  assert.equal(redeemed.status, 200, await redeemed.clone().text());
  const token = (await redeemed.json()).access_token;
  assert.equal((await call("/api/participation/private/access", { token })).status, 200);

  await DB.prepare("INSERT INTO private_member (subject, domain, state, admitted_at) VALUES ('78', 'removed', 'REVOKED', 0) " +
    "ON CONFLICT(subject) DO UPDATE SET state = 'REVOKED'").run();
  assert.equal((await call("/api/participation/capabilities", { cookie })).status, 401);
  assert.equal((await call("/api/participation/private/access", { token })).status, 403);
  assert.ok(denied(await login(78, address)));
  assert.equal((await row("78")).state, "REVOKED");
  // Someone removed before they ever signed in stays out too.
  await DB.prepare("INSERT INTO private_member (subject, domain, state, admitted_at) VALUES ('79', 'removed', 'REVOKED', 0)").run();
  assert.ok(denied(await login(79, [{ email: "79@example.org", primary: true, verified: true }])));
  // The other member is untouched.
  assert.equal(await privateSubjectAdmitted(env, "77"), true);
});

test("without the table, or with a failing database, nobody is admitted by domain", async () => {
  const broken = { ...env, DB: { prepare() { throw new Error("no such table: private_member"); } } };
  assert.equal(await privateSubjectAdmitted(broken, "77"), false);
  assert.equal(await privateSubjectAdmitted(broken, "42"), true); // the list needs no table
});

// The rule worker.ts states after each membership check (the callback and every session read).
test("a REVOKED row ends only an admission by domain, and a domain taken off the list ends its admissions", async () => {
  await DB.prepare("INSERT INTO private_member (subject, domain, state, admitted_at) VALUES ('42', 'removed', 'REVOKED', 0)").run();
  assert.equal(await privateSubjectAdmitted(env, "42"), true, "a listed subject stays a member");
  await DB.prepare("INSERT INTO private_member (subject, domain, state, admitted_at) VALUES ('80', 'example.net', 'ADMITTED', 1)").run();
  assert.equal(await privateSubjectAdmitted(env, "80"), true);
  assert.equal(await privateSubjectAdmitted({ ...env, PRIVATE_EMAIL_DOMAINS: '["example.org"]' }, "80"), false);
  const { PRIVATE_RESEARCH, PRIVATE_GITHUB_SUBJECTS, PRIVATE_EMAIL_DOMAINS, PRIVATE_SITE_JSON, ...publicEnv } = env;
  assert.equal(await privateSubjectAdmitted(publicEnv, "80"), true, "a public deployment admits every subject");
});
