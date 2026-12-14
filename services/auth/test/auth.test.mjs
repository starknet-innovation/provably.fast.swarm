import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import { readFile } from "node:fs/promises";
import worker from "../src/worker.ts";
import { browserOrigins, createAuth, githubIdentity, originFor } from "../src/auth.ts";
import { LocalD1Database } from "./local-d1.mjs";

const origin = "http://127.0.0.1:8996";
const database = new LocalD1Database();
let env;
const originalFetch = globalThis.fetch;
const providerCalls = [];
let profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: "https://avatars.githubusercontent.com/u/42" };
let emailOverride;
let providerFailure = false;
before(async () => {
  env = {
    DB: database, AUTH_ENV: "development", AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    ASSETS: { fetch: async (request) => new Response(await readFile(new URL(`../public${new URL(request.url).pathname}`, import.meta.url), "utf8")) },
  };
  for (const name of ["0001_better_auth.sql", "0002_identity.sql"]) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    // D1 exec treats newlines as statement boundaries; retain each complete
    // checked migration as one input (including complete trigger bodies).
    await env.DB.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
    if (url === "https://github.com/login/oauth/access_token") {
      providerCalls.push(url);
      if (providerFailure) throw new Error("synthetic provider detail must stay private");
      return Response.json({ access_token: "synthetic-provider-access-token", token_type: "bearer", scope: "read:user,user:email" });
    }
    if (url === "https://api.github.com/user") { providerCalls.push(url); return Response.json(profile); }
    if (url === "https://api.github.com/user/emails") {
      providerCalls.push(url);
      return Response.json([{ email: emailOverride || `${profile.id}@example.test`, primary: true, verified: true }]);
    }
    throw new Error("Unexpected external network request in auth test");
  };
});
after(() => { globalThis.fetch = originalFetch; database.close(); });
beforeEach(async () => {
  providerFailure = false;
  await env.DB.prepare('DELETE FROM "rateLimit"').run();
});

function request(path, { method = "GET", body, cookie, originHeader = origin, headers = {} } = {}) {
  return new Request(`${origin}/api/auth/${path}`, {
    method, headers: { ...(originHeader === null ? {} : { Origin: originHeader }),
      ...(cookie ? { Cookie: cookie } : {}), ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      "cf-connecting-ip": "192.0.2.12", ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}
const run = (path, options, config = env) => worker.fetch(request(path, options), config);
const cookies = (response) => response.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");
async function tableCounts() {
  return Object.fromEntries(await Promise.all(
    ["user", "account", "session", "github_session_identity", "github_observation", "consent_event", "participant_consent"]
      .map(async (table) => [table, (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first()).n]),
  ));
}
async function login(config = env) {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } }, config);
  assert.equal(start.status, 200, await start.clone().text());
  const url = new URL((await start.json()).url);
  assert.equal(url.origin, "https://github.com");
  assert.deepEqual(url.searchParams.get("scope").split(" ").sort(), ["read:user", "user:email"]);
  assert.equal(url.searchParams.get("redirect_uri"), `${origin}/api/auth/callback/github`);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  const callbackPath = `callback/github?state=${encodeURIComponent(url.searchParams.get("state"))}&code=synthetic-code`;
  const callback = await run(callbackPath, { cookie: cookies(start), originHeader: null }, config);
  assert.equal(callback.status, 302, await callback.clone().text());
  assert.equal(callback.headers.get("location"), `${origin}/api/auth/account`);
  const cookie = cookies(callback);
  assert.match(cookie, /pvfast.session_token=/);
  assert.doesNotMatch(cookie, /synthetic-provider-access-token/);
  return { cookie, callbackPath, stateCookie: cookies(start), callback };
}

test("browser-consumed library responses use the service schema and retain cookies", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  assert.equal(start.status, 200);
  const startBody = await start.clone().json();
  assert.equal(startBody.schema_version, 1);
  assert.equal(typeof startBody.url, "string");
  assert.match(cookies(start), /pvfast\.state=/);

  const { cookie } = await login();
  const signedOut = await run("sign-out", { method: "POST", cookie, body: {} });
  assert.equal(signedOut.status, 200);
  assert.deepEqual(await signedOut.json(), { schema_version: 1, signed_out: true });
  assert.match(signedOut.headers.get("set-cookie") || "", /Max-Age=0|Expires=/i);
});

test("unknown environment and non-loopback development fail closed", () => {
  assert.throws(() => originFor({ AUTH_ENV: "development", AUTH_ORIGIN: "http://0.0.0.0:8996" }));
  assert.equal(originFor({ AUTH_ENV: "development", AUTH_ORIGIN: "http://127.0.0.1:8999" }), "http://127.0.0.1:8999");
  assert.throws(() => originFor({ AUTH_ENV: "development", AUTH_ORIGIN: "http://127.0.0.1:9000" }));
  assert.throws(() => originFor({ AUTH_ENV: "production", AUTH_ORIGIN: origin }));
  assert.equal(originFor({ AUTH_ENV: "production", AUTH_ORIGIN: "https://provably.fast" }), "https://provably.fast");
});
test("numeric provider identity is canonical and bounded", () => {
  assert.deepEqual(githubIdentity({ id: 42, login: "Alice" }), { subject: "42", login: "alice" });
  for (const id of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, "042", "4e2", true]) {
    assert.throws(() => githubIdentity({ id, login: "alice" }));
  }
});
test("service without credentials reports unavailable without pretending login", async () => {
  const cfg = { ...env, GITHUB_CLIENT_SECRET: undefined };
  const status = await run("status", {}, cfg);
  assert.equal((await status.json()).github_sign_in, "NOT_CONFIGURED");
  assert.equal((await run("sign-in/social", { method: "POST", body: { provider: "github" } }, cfg)).status, 503);
});
test("status says signed_in: false only when the browser holds no session cookie", async () => {
  const signedOut = { schema_version: 1, github_sign_in: "AVAILABLE", signed_in: false };
  assert.deepEqual(await (await run("status")).json(), signedOut);
  assert.deepEqual(await (await run("status", { cookie: "other=1; __cf_bm=z" })).json(), signedOut);
  for (const cookie of ["pvfast.session_token=s", "__Secure-pvfast.session_token=s", "other=1; pvfast.session_token=s"]) {
    assert.deepEqual(await (await run("status", { cookie })).json(), { schema_version: 1, github_sign_in: "AVAILABLE" }, cookie);
  }
});
test("account page serves its complete browser module graph", async () => {
  for (const path of ["account", "account.js", "account-api.js", "account.css"]) {
    const response = await run(path);
    assert.equal(response.status, 200, path);
    assert.ok((await response.text()).length > 0, path);
  }
  const accountScript = await (await run("account.js")).text();
  assert.match(accountScript, /from "\.\/account-api\.js"/);
});
test("device page serves its complete browser module graph", async () => {
  for (const path of ["device", "device.js", "device-api.js"]) {
    const response = await run(path);
    assert.equal(response.status, 200, path);
    assert.ok((await response.text()).length > 0, path);
  }
  const deviceScript = await (await run("device.js")).text();
  assert.match(deviceScript, /from "\.\/device-api\.js"/);
});
test("cross-origin, missing Origin and broad options are rejected before provider calls", async () => {
  const before = providerCalls.length;
  for (const originHeader of ["https://evil.example", null, "null"]) {
    assert.equal((await run("sign-in/social", { method: "POST", body: { provider: "github" }, originHeader })).status, 403);
  }
  for (const body of [{ provider: "github", scopes: ["repo"] }, { provider: "google" },
    { provider: "github", callbackURL: "https://evil.example" }, { provider: "github", userId: "victim" }]) {
    assert.equal((await run("sign-in/social", { method: "POST", body })).status, 400);
  }
  assert.equal(providerCalls.length, before);
});
test("the device page signs in and returns to itself, and to no other page", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github", return_to: "device" } });
  assert.equal(start.status, 200, await start.clone().text());
  const state = new URL((await start.json()).url).searchParams.get("state");
  const callback = await run(`callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
    { cookie: cookies(start), originHeader: null });
  assert.equal(callback.status, 302, await callback.clone().text());
  assert.equal(callback.headers.get("location"), `${origin}/api/auth/device`);
  assert.match(cookies(callback), /pvfast.session_token=/);
  const before = providerCalls.length;
  for (const returnTo of ["account", "Device", "/api/auth/device", "https://evil.example", "", null, true]) {
    const body = { provider: "github", return_to: returnTo };
    assert.equal((await run("sign-in/social", { method: "POST", body })).status, 400, String(returnTo));
  }
  assert.equal((await run("sign-in/social", { method: "POST",
    body: { provider: "github", return_to: "device", callbackURL: "https://evil.example" } })).status, 400);
  assert.equal(providerCalls.length, before);
});
test("the hub's Your work page signs in and returns to itself, and to no other page", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github", return_to: "you" } });
  assert.equal(start.status, 200, await start.clone().text());
  const state = new URL((await start.json()).url).searchParams.get("state");
  const callback = await run(`callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
    { cookie: cookies(start), originHeader: null });
  assert.equal(callback.status, 302, await callback.clone().text());
  assert.equal(callback.headers.get("location"), `${origin}/you`);
  assert.match(cookies(callback), /pvfast.session_token=/);
  const before = providerCalls.length;
  for (const returnTo of ["You", "/you", "you/", `${origin}/you`, "you?login=x"]) {
    const body = { provider: "github", return_to: returnTo };
    assert.equal((await run("sign-in/social", { method: "POST", body })).status, 400, String(returnTo));
  }
  assert.equal(providerCalls.length, before);
});
test("raw sessions, provider tokens and linking APIs are not exposed", async () => {
  for (const path of ["get-session", "get-access-token", "list-accounts", "link-social", "sign-up/email"]) {
    assert.equal((await run(path)).status, 404);
  }
  assert.equal((await run("identity", { headers: { Authorization: "Bearer untrusted" } })).status, 401);
});
test("invalid OAuth state cannot reach the provider or create an account", async () => {
  const before = providerCalls.length;
  const usersBefore = (await env.DB.prepare('SELECT COUNT(*) AS n FROM "user"').first()).n;
  const result = await run("callback/github?state=forged&code=forged", { originHeader: null });
  assert.notEqual(result.status, 200);
  assert.equal(providerCalls.length, before);
  assert.equal((await env.DB.prepare('SELECT COUNT(*) AS n FROM "user"').first()).n, usersBefore);
});
test("HEAD cannot consume OAuth state or create a session", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const url = new URL((await start.clone().json()).url);
  const callbackPath = `callback/github?state=${encodeURIComponent(url.searchParams.get("state"))}&code=synthetic-code`;
  const before = providerCalls.length;
  const probe = await run(callbackPath, {
    method: "HEAD", cookie: cookies(start), originHeader: null,
  });
  assert.equal(probe.status, 405);
  assert.equal(providerCalls.length, before);
  assert.doesNotMatch(cookies(probe), /pvfast.session_token=/);
  const callback = await run(callbackPath, { cookie: cookies(start), originHeader: null });
  assert.equal(callback.status, 302);
  assert.match(cookies(callback), /pvfast.session_token=/);
});
test("provider failure creates no identity, session, observation or consent", async () => {
  const before = await tableCounts();
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const url = new URL((await start.json()).url);
  providerFailure = true;
  const callback = await run(
    `callback/github?state=${encodeURIComponent(url.searchParams.get("state"))}&code=synthetic-code`,
    { cookie: cookies(start), originHeader: null },
  );
  const body = await callback.text();
  assert.notEqual(callback.status, 200);
  assert.doesNotMatch(body + (callback.headers.get("location") || ""), /synthetic provider detail|access-token/);
  assert.doesNotMatch(cookies(callback), /pvfast.session_token=/);
  assert.deepEqual(await tableCounts(), before);
});
test("a post-profile session failure retains no GitHub observation", async () => {
  profile = { ...profile, id: 42, login: "Alice" };
  const prior = await login();
  assert.equal((await run("identity", { cookie: prior.cookie })).status, 200);
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const url = new URL((await start.json()).url);
  const observations = (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n;
  const preparedSql = [];
  const failingDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        preparedSql.push(sql);
        if (!/^insert into "?session"?/i.test(sql)) return target.prepare(sql);
        const failure = async () => { throw new Error("synthetic session failure must stay private"); };
        return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
      };
    },
  });
  const messages = [];
  const originalError = console.error;
  let callback;
  console.error = (message) => messages.push(message);
  try {
    profile = { ...profile, login: "Failed-Rename" };
    callback = await run(
      `callback/github?state=${encodeURIComponent(url.searchParams.get("state"))}&code=synthetic-code`,
      { cookie: cookies(start), originHeader: null }, { ...env, DB: failingDb },
    );
  } finally { console.error = originalError; }
  assert.notEqual(callback.status, 200);
  assert.doesNotMatch(cookies(callback), /pvfast.session_token=/, preparedSql.join("\n"));
  assert.deepEqual(messages.map(JSON.parse), [
    { schema_version: 1, event: "AUTH_FAILURE", category: "OAUTH_CALLBACK" },
  ]);
  assert.doesNotMatch(messages.join(""), /synthetic session failure|fixture-secret|session_token/);
  assert.equal(
    (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n,
    observations,
  );
  const account = await env.DB.prepare(
    'SELECT "userId" FROM account WHERE "accountId" = ?',
  ).bind("42").first();
  const user = await env.DB.prepare("SELECT name FROM user WHERE id = ?").bind(account.userId).first();
  assert.equal(user.name, "failed-rename");
  const retained = await run("identity", { cookie: prior.cookie });
  assert.equal(retained.status, 200);
  assert.equal((await retained.json()).account.github_login, "alice");
  assert.equal(
    (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation WHERE login = ?")
      .bind("failed-rename").first()).n,
    0,
  );
  profile = { ...profile, login: "Alice" };
});
test("a session without an immutable provider binding is never issued", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const state = new URL((await start.json()).url).searchParams.get("state");
  const sessions = (await env.DB.prepare("SELECT COUNT(*) AS n FROM session").first()).n;
  const failingDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        if (!/^insert into github_session_identity/i.test(sql)) return target.prepare(sql);
        const failure = async () => { throw new Error("synthetic identity-binding failure"); };
        return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
      };
    },
  });
  const messages = [];
  const originalError = console.error;
  let callback;
  console.error = (message) => messages.push(message);
  try {
    callback = await run(
      `callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
      { cookie: cookies(start), originHeader: null }, { ...env, DB: failingDb },
    );
  } finally { console.error = originalError; }
  assert.equal(callback.status, 503);
  assert.doesNotMatch(cookies(callback), /pvfast.session_token=/);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM session").first()).n, sessions);
  assert.deepEqual(messages.map(JSON.parse), [
    { schema_version: 1, event: "AUTH_FAILURE", category: "OAUTH_CALLBACK" },
  ]);
  assert.doesNotMatch(messages.join(""), /synthetic identity-binding failure|session_token/);
});
test("a provider subject substitution cannot issue or bind a session", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const state = new URL((await start.json()).url).searchParams.get("state");
  const sessions = (await env.DB.prepare("SELECT COUNT(*) AS n FROM session").first()).n;
  const bindings = (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_session_identity").first()).n;
  const mismatchedDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        if (!/^SELECT "accountId" FROM account WHERE/i.test(sql.trim())) return target.prepare(sql);
        return { bind() { return this; }, async all() { return { results: [{ accountId: "999" }] }; } };
      };
    },
  });
  const messages = [];
  const originalError = console.error;
  let callback;
  console.error = (message) => messages.push(message);
  try {
    callback = await run(
      `callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
      { cookie: cookies(start), originHeader: null }, { ...env, DB: mismatchedDb },
    );
  } finally { console.error = originalError; }
  assert.equal(callback.status, 503);
  assert.doesNotMatch(cookies(callback), /pvfast.session_token=/);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM session").first()).n, sessions);
  assert.equal(
    (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_session_identity").first()).n,
    bindings,
  );
  assert.deepEqual(messages.map(JSON.parse), [
    { schema_version: 1, event: "AUTH_FAILURE", category: "OAUTH_CALLBACK" },
  ]);
});
test("callback cleanup failure is typed, redacted and still withholds the session", async () => {
  const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const state = new URL((await start.json()).url).searchParams.get("state");
  const before = new Set((await env.DB.prepare("SELECT id FROM session").all()).results.map(({ id }) => id));
  const failingDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        if (!/^insert into github_session_identity|^delete from session/i.test(sql)) {
          return target.prepare(sql);
        }
        const failure = async () => { throw new Error("synthetic cleanup detail"); };
        return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
      };
    },
  });
  const messages = [];
  const originalError = console.error;
  let callback;
  console.error = (message) => messages.push(message);
  try {
    callback = await run(
      `callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
      { cookie: cookies(start), originHeader: null }, { ...env, DB: failingDb },
    );
  } finally { console.error = originalError; }
  assert.equal(callback.status, 503);
  assert.doesNotMatch(cookies(callback), /pvfast.session_token=/);
  assert.deepEqual(messages.map(JSON.parse), [
    { schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "CALLBACK_SESSION_CLEANUP" },
    { schema_version: 1, event: "AUTH_FAILURE", category: "OAUTH_CALLBACK" },
  ]);
  assert.doesNotMatch(messages.join(""), /synthetic cleanup detail|session_token/);
  const after = (await env.DB.prepare("SELECT id FROM session").all()).results.map(({ id }) => id);
  const orphaned = after.filter((id) => !before.has(id));
  assert.equal(orphaned.length, 1);
  await env.DB.prepare("DELETE FROM session WHERE id = ?").bind(orphaned[0]).run();
});
test("interleaved callbacks bind each session to its own provider profile", async () => {
  const startA = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const startB = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
  const stateA = new URL((await startA.json()).url).searchParams.get("state");
  const stateB = new URL((await startB.json()).url).searchParams.get("state");
  let reachedInsert;
  let releaseInsert;
  const reached = new Promise((resolve) => { reachedInsert = resolve; });
  const release = new Promise((resolve) => { releaseInsert = resolve; });
  let blocked = false;
  const blockingDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        const prepared = target.prepare(sql);
        if (!/^insert into "?session"?/i.test(sql)) return prepared;
        return {
          bind(...values) {
            const statement = prepared.bind(...values);
            const afterRelease = async (method, args) => {
              if (!blocked) {
                blocked = true;
                reachedInsert();
                await release;
              }
              return statement[method](...args);
            };
            return {
              all: (...args) => afterRelease("all", args),
              first: (...args) => afterRelease("first", args),
              raw: (...args) => afterRelease("raw", args),
              run: (...args) => afterRelease("run", args),
            };
          },
        };
      };
    },
  });
  profile = { ...profile, id: 73004, login: "Callback-A" };
  try {
    const callbackA = run(
      `callback/github?state=${encodeURIComponent(stateA)}&code=synthetic-code-a`,
      { cookie: cookies(startA), originHeader: null }, { ...env, DB: blockingDb },
    );
    await reached;
    profile = { ...profile, login: "Callback-B" };
    const callbackB = await run(
      `callback/github?state=${encodeURIComponent(stateB)}&code=synthetic-code-b`,
      { cookie: cookies(startB), originHeader: null },
    );
    releaseInsert();
    const completedA = await callbackA;
    assert.equal(completedA.status, 302);
    assert.equal(callbackB.status, 302);
    const identityA = await (await run("identity", { cookie: cookies(completedA) })).json();
    const identityB = await (await run("identity", { cookie: cookies(callbackB) })).json();
    assert.deepEqual(identityA.account, { github_user_id: "73004", github_login: "callback-a" });
    assert.deepEqual(identityB.account, { github_user_id: "73004", github_login: "callback-b" });
  } finally {
    releaseInsert?.();
    profile = { ...profile, id: 42, login: "Alice" };
  }
});
test("default consent failure keeps the account hidden without partial writes and retries", async () => {
  profile = { ...profile, id: 4502, login: "Default-Failure" };
  try {
    const failingDb = new Proxy(env.DB, {
      get(target, property) {
        if (property !== "prepare") {
          const value = Reflect.get(target, property);
          return typeof value === "function" ? value.bind(target) : value;
        }
        return (sql) => {
          if (!/^insert into consent_event/i.test(sql)) return target.prepare(sql);
          const failure = async () => { throw new Error("synthetic consent failure must stay private"); };
          return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
        };
      },
    });
    const messages = [];
    const originalError = console.error;
    let callback;
    let cookie;
    console.error = (message) => messages.push(message);
    try {
      ({ cookie, callback } = await login({ ...env, DB: failingDb }));
    } finally { console.error = originalError; }
    assert.equal(callback.status, 302);
    assert.deepEqual(messages.map(JSON.parse), [
      { schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "DEFAULT_CONSENT" },
    ]);
    assert.doesNotMatch(messages.join(""), /synthetic consent failure|fixture-secret|session_token/);
    const hidden = await run("identity", { cookie });
    assert.equal(hidden.status, 200);
    assert.deepEqual((await hidden.json()).consent, { public_profile: false, git_credit: false });
    // The batch is atomic: neither the event nor the projection row persisted.
    assert.equal((await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM consent_event WHERE subject = ?").bind("4502").first()).n, 0);
    assert.equal((await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM participant_consent c JOIN account a ON a.\"userId\" = c.user_id " +
      "WHERE a.\"accountId\" = ?").bind("4502").first()).n, 0);
    const retried = await login();
    assert.deepEqual((await (await run("identity", { cookie: retried.cookie })).json()).consent,
      { public_profile: true, git_credit: false });
  } finally { profile = { ...profile, id: 42, login: "Alice" }; }
});
test("observation failure cannot block callback, identity or consent", async () => {
  profile = { ...profile, id: 73003, login: "Observation-Failure" };
  const observations = (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n;
  try {
    const failingDb = new Proxy(env.DB, {
      get(target, property) {
        if (property !== "prepare") {
          const value = Reflect.get(target, property);
          return typeof value === "function" ? value.bind(target) : value;
        }
        return (sql) => {
          if (!/^insert into github_observation/i.test(sql)) return target.prepare(sql);
          const failure = async () => { throw new Error("synthetic observation failure must stay private"); };
          return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
        };
      },
    });
    const messages = [];
    const originalError = console.error;
    let identity;
    let consent;
    let callback;
    let cookie;
    console.error = (message) => messages.push(message);
    try {
      ({ cookie, callback } = await login({ ...env, DB: failingDb }));
      identity = await run("identity", { cookie }, { ...env, DB: failingDb });
      consent = await run("consent", {
        method: "POST", cookie, body: { public_profile: false, git_credit: false },
      }, { ...env, DB: failingDb });
    } finally { console.error = originalError; }
    assert.equal(callback.status, 302);
    assert.equal(identity.status, 200);
    assert.deepEqual((await identity.json()).account, {
      github_user_id: "73003", github_login: "observation-failure",
    });
    assert.equal(consent.status, 200);
    assert.deepEqual((await consent.json()).consent, {
      public_profile: false, git_credit: false,
    });
    assert.deepEqual(messages.map(JSON.parse), [
      { schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "GITHUB_OBSERVATION" },
      { schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "GITHUB_OBSERVATION" },
      { schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "GITHUB_OBSERVATION" },
    ]);
    assert.doesNotMatch(messages.join(""), /synthetic observation failure|fixture-secret|session_token/);
    assert.equal(
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n,
      observations,
    );
    const retry = await run("identity", { cookie });
    assert.equal(retry.status, 200);
    assert.equal(
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n,
      observations + 1,
    );
  } finally {
    profile = { ...profile, id: 42, login: "Alice" };
  }
});
test("concurrent account requests retain one observation per callback binding", async () => {
  profile = { ...profile, id: 73001, login: "Concurrent-Observation" };
  try {
    const { cookie, callback } = await login();
    assert.equal(callback.status, 302);
    const responses = await Promise.all(
      Array.from({ length: 12 }, () => run("identity", { cookie })),
    );
    assert.deepEqual(responses.map(({ status }) => status), Array(12).fill(200));
    const rows = await env.DB.prepare(
      "SELECT login FROM github_observation WHERE subject = ? ORDER BY sequence",
    ).bind("73001").all();
    assert.deepEqual(rows.results.map(({ login }) => login), ["concurrent-observation"]);
  } finally {
    profile = { ...profile, id: 42, login: "Alice" };
  }
});
test("same-millisecond authentication events preserve binding order", async () => {
  profile = { ...profile, id: 73002, login: "First-Login" };
  const originalNow = Date.now;
  try {
    Date.now = () => 1_800_000_000_000;
    const first = await login();
    assert.equal((await run("identity", { cookie: first.cookie })).status, 200);
    profile = { ...profile, login: "Second-Login" };
    const second = await login();
    assert.equal((await run("identity", { cookie: second.cookie })).status, 200);
    profile = { ...profile, login: "First-Login" };
    const third = await login();
    assert.equal((await run("identity", { cookie: third.cookie })).status, 200);
    assert.equal((await run("identity", { cookie: third.cookie })).status, 200);
    const rows = await env.DB.prepare(
      "SELECT binding_sequence, login, observed_at FROM github_observation WHERE subject = ? ORDER BY binding_sequence",
    ).bind("73002").all();
    assert.deepEqual(rows.results.map(({ login }) => login), [
      "first-login", "second-login", "first-login",
    ]);
    assert.deepEqual(rows.results.map(({ observed_at }) => observed_at), Array(3).fill(1_800_000_000_000));
    assert.ok(rows.results[0].binding_sequence < rows.results[1].binding_sequence);
    assert.ok(rows.results[1].binding_sequence < rows.results[2].binding_sequence);
  } finally {
    Date.now = originalNow;
    profile = { ...profile, id: 42, login: "Alice" };
  }
});
test("alternating old and renamed sessions cannot manufacture observation history", async () => {
  profile = { ...profile, id: 73005, login: "Before-Rename" };
  try {
    const before = await login();
    profile = { ...profile, login: "After-Rename" };
    const afterRename = await login();
    for (let attempt = 0; attempt < 8; attempt += 1) {
      assert.equal((await run("identity", { cookie: before.cookie })).status, 200);
      assert.equal((await run("identity", { cookie: afterRename.cookie })).status, 200);
    }
    const rows = await env.DB.prepare(
      "SELECT login FROM github_observation WHERE subject = ? ORDER BY binding_sequence",
    ).bind("73005").all();
    assert.deepEqual(rows.results.map(({ login }) => login), ["before-rename", "after-rename"]);
  } finally {
    profile = { ...profile, id: 42, login: "Alice" };
  }
});
test("real Better Auth callback, private email, retained observation and encrypted tokens", async () => {
  const observations = (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n;
  profile = { ...profile, login: "Alice-Observed" };
  try {
    const { cookie, callbackPath, stateCookie, callback } = await login();
    assert.match(callback.headers.get("set-cookie"), /HttpOnly/);
    const identity = await run("identity", { cookie });
    const text = await identity.text();
    assert.equal(identity.status, 200);
    assert.equal(identity.headers.get("cache-control"), "no-store");
    assert.deepEqual(JSON.parse(text).account, { github_user_id: "42", github_login: "alice-observed" });
    assert.deepEqual(JSON.parse(text).consent, { public_profile: true, git_credit: false });
    assert.doesNotMatch(text, /example.test|synthetic-provider|session_token|accessToken|fixture-secret/);
    const account = await env.DB.prepare('SELECT "accessToken" FROM account').first();
    assert.ok(account.accessToken);
    assert.notEqual(account.accessToken, "synthetic-provider-access-token");
    assert.equal(
      (await env.DB.prepare("SELECT COUNT(*) AS n FROM github_observation").first()).n,
      observations + 1,
    );
    const before = providerCalls.length;
    const replay = await run(callbackPath, { cookie: stateCookie, originHeader: null });
    assert.doesNotMatch(cookies(replay), /pvfast.session_token=/);
    assert.equal(providerCalls.length, before);
  } finally { profile = { ...profile, login: "Alice" }; }
});
test("two accounts cannot select each other's identity or consent", async () => {
  const alice = await login();
  profile = { ...profile, id: 43, login: "Bob" };
  const bob = await login();
  const forged = await run("consent", { method: "POST", cookie: bob.cookie, body: { public_profile: true, git_credit: true, user_id: "42" } });
  assert.equal(forged.status, 400);
  const saved = await run("consent", { method: "POST", cookie: bob.cookie, body: { public_profile: true, git_credit: false } });
  assert.equal(saved.status, 200);
  assert.deepEqual((await saved.json()).consent, { public_profile: true, git_credit: false });
  assert.deepEqual((await (await run("identity", { cookie: alice.cookie })).json()).consent, { public_profile: true, git_credit: false });
  // Bob's first sign-in recorded the shown default; his save is the second event.
  const events = await env.DB.prepare(
    "SELECT public_profile, git_credit FROM consent_event WHERE subject = ? ORDER BY rowid",
  ).bind("43").all();
  assert.deepEqual(events.results.map((row) => [row.public_profile, row.git_credit]), [[1, 0], [1, 0]]);
  await assert.rejects(env.DB.prepare("DELETE FROM consent_event").run());
  await assert.rejects(env.DB.prepare("UPDATE github_observation SET login='mallory'").run());
  await assert.rejects(env.DB.prepare("UPDATE github_session_identity SET login='mallory'").run());
  profile = { ...profile, id: 42, login: "Alice" };
});
test("profiles are shown by default and a saved hide survives the next sign-in", async () => {
  profile = { ...profile, id: 4501, login: "Carol" };
  try {
    const first = await login();
    assert.deepEqual((await (await run("identity", { cookie: first.cookie })).json()).consent,
      { public_profile: true, git_credit: false });
    const hidden = await run("consent", { method: "POST", cookie: first.cookie,
      body: { public_profile: false, git_credit: false } });
    assert.deepEqual((await hidden.json()).consent, { public_profile: false, git_credit: false });
    const again = await login();
    assert.deepEqual((await (await run("identity", { cookie: again.cookie })).json()).consent,
      { public_profile: false, git_credit: false });
    const latest = await env.DB.prepare(
      "SELECT public_profile FROM consent_event WHERE subject = ? ORDER BY rowid DESC LIMIT 1",
    ).bind("4501").first("public_profile");
    assert.equal(latest, 0);
  } finally { profile = { ...profile, id: 42, login: "Alice" }; }
});
test("sign-out revokes the retained browser session", async () => {
  const { cookie } = await login();
  assert.equal((await run("sign-out", { method: "POST", cookie, body: {} })).status, 200);
  assert.equal((await run("identity", { cookie })).status, 401);
});
test("expired sessions and unsigned cookies cannot authenticate", async () => {
  const { cookie } = await login();
  await env.DB.prepare('UPDATE session SET "expiresAt" = ?').bind(0).run();
  assert.equal((await run("identity", { cookie })).status, 401);
  assert.equal((await run("identity", { cookie: "pvfast.session_token=forged" })).status, 401);
});
test("request size, malformed body and infrastructure failures are distinct", async () => {
  assert.equal((await run("sign-in/social", { method: "POST", body: { provider: "x".repeat(4096) } })).status, 413);
  const malformed = new Request(`${origin}/api/auth/sign-in/social`, {
    method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: "{bad",
  });
  assert.equal((await worker.fetch(malformed, env)).status, 400);
  const broken = { ...env, DB: { prepare: () => { throw new Error("sensitive database failure"); } } };
  const messages = [];
  const originalError = console.error;
  console.error = (message) => messages.push(message);
  try {
    const result = await run("sign-in/social", { method: "POST", body: { provider: "github" } }, broken);
    assert.notEqual(result.status, 200);
    assert.doesNotMatch(await result.text(), /sensitive database failure/);
  } finally { console.error = originalError; }
  assert.deepEqual(messages.map(JSON.parse), [
    { schema_version: 1, event: "AUTH_FAILURE", category: "SIGN_IN" },
  ]);
  assert.doesNotMatch(messages.join(""), /sensitive database failure|fixture-secret|provider/);
});
test("production options bind cookies, state, tokens and provider identity", async () => {
  const auth = createAuth({ ...env, AUTH_ENV: "production", AUTH_ORIGIN: "https://provably.fast" });
  await auth.$context;
  assert.equal(auth.options.advanced.useSecureCookies, true);
  assert.equal(auth.options.account.accountLinking.enabled, false);
  assert.equal(auth.options.account.encryptOAuthTokens, true);
  assert.equal(auth.options.account.storeAccountCookie, false);
  assert.equal(auth.options.session.cookieCache.enabled, false);
  assert.equal(auth.options.telemetry.enabled, false);
  assert.equal(auth.options.onAPIError.throw, true);
  assert.equal(auth.options.databaseHooks, undefined);
  // Challenge sites sign in here and present the session from their subdomain.
  assert.deepEqual(auth.options.advanced.crossSubDomainCookies, { enabled: true, domain: "provably.fast" });
  assert.deepEqual(auth.options.trustedOrigins, ["https://provably.fast", "https://postquantum.provably.fast",
    "https://starks.provably.fast", "https://quantum.provably.fast", "https://stwo.provably.fast"]);
  const local = createAuth(env);
  assert.deepEqual(local.options.advanced.crossSubDomainCookies, { enabled: false });
  assert.deepEqual(local.options.trustedOrigins, [origin]);
});

test("in production a challenge site signs in through provably.fast and returns signed in", async () => {
  const production = { ...env, AUTH_ENV: "production", AUTH_ORIGIN: "https://provably.fast" };
  const site = "https://starks.provably.fast";
  const prodRun = (path, { method = "GET", body, cookie, originHeader = site } = {}) => worker.fetch(
    new Request(`https://provably.fast/api/auth/${path}`, {
      method, headers: { ...(originHeader === null ? {} : { Origin: originHeader }), ...(cookie ? { Cookie: cookie } : {}),
        ...(body === undefined ? {} : { "Content-Type": "application/json" }), "cf-connecting-ip": "192.0.2.14" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }), production);
  // The Stwo challenge's two registry entries share one site, so one origin.
  assert.deepEqual([...browserOrigins(production)],
    ["https://provably.fast", "https://postquantum.provably.fast", site, "https://quantum.provably.fast", "https://stwo.provably.fast"]);
  assert.deepEqual([...browserOrigins(env)], [origin]);
  const start = await prodRun("sign-in/social", { method: "POST", body: { provider: "github", return_to: "proven-mca-graph-v1" } });
  assert.equal(start.status, 200, await start.clone().text());
  const state = new URL((await start.json()).url).searchParams.get("state");
  const callback = await prodRun(`callback/github?state=${encodeURIComponent(state)}&code=synthetic-code`,
    { cookie: cookies(start), originHeader: null });
  assert.equal(callback.status, 302, await callback.clone().text());
  assert.equal(callback.headers.get("location"), `${site}/workshop`);
  const session = callback.headers.getSetCookie().find((cookie) => cookie.startsWith("__Secure-pvfast.session_token="));
  assert.ok(session);
  for (const attribute of [/; Domain=provably\.fast(;|$)/i, /; Secure(;|$)/i, /; HttpOnly(;|$)/i, /; SameSite=Lax(;|$)/i]) {
    assert.match(session, attribute);
  }
  // The site's Worker presents that cookie: identity reads, and a site-origin sign-out works.
  const identity = await prodRun("identity", { cookie: cookies(callback), originHeader: null });
  assert.equal(identity.status, 200, await identity.clone().text());
  assert.equal((await prodRun("sign-out", { method: "POST", cookie: cookies(callback), body: {} })).status, 200);
  // Any other origin, a site name not in the registry, and a site in development are refused.
  assert.equal((await prodRun("sign-in/social", { method: "POST", body: { provider: "github" }, originHeader: "https://evil.example" })).status, 403);
  assert.equal((await prodRun("sign-in/social", { method: "POST", body: { provider: "github", return_to: "elsewhere" } })).status, 400);
  assert.equal((await run("sign-in/social", { method: "POST", body: { provider: "github" }, originHeader: site })).status, 403);
  assert.equal((await run("sign-in/social", { method: "POST", body: { provider: "github", return_to: "proven-mca-graph-v1" } })).status, 400);
});

test("same email cannot link an attacker GitHub account to the victim", async () => {
  profile = { ...profile, id: 44, login: "Mallory", email: null };
  emailOverride = "42@example.test";
  try {
    const start = await run("sign-in/social", { method: "POST", body: { provider: "github" } });
    const state = new URL((await start.json()).url).searchParams.get("state");
    const result = await run(`callback/github?state=${state}&code=synthetic-code`, { cookie: cookies(start), originHeader: null });
    assert.doesNotMatch(cookies(result), /pvfast.session_token=/);
    assert.equal((await env.DB.prepare('SELECT COUNT(*) AS n FROM account WHERE "accountId" = ?').bind("44").first()).n, 0);
  } finally {
    profile = { ...profile, id: 42, login: "Alice", email: null };
    emailOverride = undefined;
  }
});

test("a GitHub rename preserves numeric identity and consent", async () => {
  const oldAccount = await login();
  const original = await (await run("identity", { cookie: oldAccount.cookie })).json();
  profile = { ...profile, login: "Alice-Renamed", email: null };
  try {
    const renamed = await login();
    const next = await (await run("identity", { cookie: renamed.cookie })).json();
    assert.equal(next.account.github_user_id, original.account.github_user_id);
    assert.equal(next.account.github_login, "alice-renamed");
    assert.deepEqual(next.consent, original.consent);
  } finally { profile = { ...profile, login: "Alice", email: null }; }
});

test("concurrent consent writes are bounded per account without minting extra events", async () => {
  const { cookie } = await login();
  await env.DB.prepare("DELETE FROM consent_rate_limit").run();
  const before = (await env.DB.prepare("SELECT COUNT(*) AS n FROM consent_event").first()).n;
  const responses = await Promise.all(Array.from({ length: 12 }, () => run("consent", {
    method: "POST", cookie, body: { public_profile: false, git_credit: false },
  })));
  assert.equal(responses.filter((r) => r.status === 200).length, 10);
  assert.equal(responses.filter((r) => r.status === 429).length, 2);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM consent_event").first()).n - before, 10);
});

test("a browser cannot smuggle extra options through sign-in query parameters", async () => {
  assert.equal((await run("sign-in/social?callbackURL=https://evil.example", { method: "POST", body: { provider: "github" } })).status, 400);
});
