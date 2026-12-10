import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("../v2.js", import.meta.url), "utf8");
// Exercise the actual helpers, as the workshop layout tests do for the solver.
const fallbackSource = source.slice(source.indexOf("  async function withFallback("), source.indexOf("  async function loadEvents("));
for (const PRIVATE of [false, true]) {
  const usedFallback = [];
  const fallback = runInNewContext(`${fallbackSource}; withFallback`, { PRIVATE, usedFallback });
  let snapshots = 0;
  const stale = () => { snapshots++; return "public snapshot"; };
  const unavailable = () => { throw new Error("expired membership"); };
  assert.equal(await fallback(async () => "live", stale, "workshop"), "live");
  if (PRIVATE) {
    await assert.rejects(fallback(unavailable, stale, "workshop"), /expired membership/);
    assert.equal(snapshots, 0);
    assert.deepEqual(usedFallback, []);
  } else {
    assert.equal(await fallback(unavailable, stale, "workshop"), "public snapshot");
    assert.equal(snapshots, 1);
    assert.deepEqual(usedFallback, ["workshop"]);
  }
}
const tokenSource = source.slice(source.indexOf("  async function anonymousToken("), source.indexOf("  // An expired or revoked grant"));
const token = runInNewContext(`${tokenSource}; anonymousToken`, { PRIVATE: true });
// No storage or transport is supplied: private mode must refuse before either.
for (const fresh of [false, true]) assert.equal((await token(fresh)).refused.status, 401);
const avatarSource = source.slice(source.indexOf("  const avatarFor ="), source.indexOf("  function avatar("));
const avatar = runInNewContext(`${avatarSource}; avatarFor`, { PRIVATE: true });
assert.equal(avatar({ userId: "42", login: "researcher" }, 24), null);
console.log("private workspace: no snapshots, anonymous grants or remote avatars");

const keySource = source.slice(source.indexOf("  function draftKey("), source.indexOf("  function composer("));
for (const PRIVATE of [false, true]) {
  const key = runInNewContext(`${keySource}; draftKey`, { PRIVATE });
  if (PRIVATE) {
    assert.equal(key("thread", null, null, null), null, "unknown members never share a draft bucket");
    assert.notEqual(key("reply", "thread-id", null, "member-a"), key("reply", "thread-id", null, "member-b"));
    assert.equal(key("thread", null, "record-id", "member-a"), "pf-private-draft:member-a:thread:record-id");
  } else {
    assert.equal(key("reply", "thread-id", null, "member-a"), "pf-draft:reply:thread-id");
    assert.equal(key("thread", null, null, null), "pf-draft:thread:new");
  }
}
const graphSource = source.slice(source.indexOf("  function loadGraphData("), source.indexOf("  function researchTabs("));
const graph = runInNewContext(`${graphSource}; loadGraphData`, { PRIVATE: true });
// No fetch implementation is supplied: private views must refuse static graphs first.
await assert.rejects(graph(), /own live research graph/);
console.log("private drafts are member-scoped; private graphs never use static fallbacks");

const authSource = source.slice(source.indexOf('  window.addEventListener("pvfast-auth-changed",'), source.indexOf("  // The signed-in person's own submissions"));
for (const PRIVATE of [false, true]) {
  let handler, closed = 0, removed = 0, rerendered = 0;
  const context = { PRIVATE, LOGIN: /^[a-z-]+$/, viewer: "member-a", onViewer: () => rerendered++,
    window: { addEventListener: (_, callback) => { handler = callback; } },
    document: { querySelectorAll: (selector) => selector === ".composer-dialog"
      ? [{ close: () => closed++, remove: () => removed++ }]
      : [{ remove: () => removed++ }] } };
  runInNewContext(authSource, context);
  handler({ detail: { state: "authenticated", login: "member-a" } });
  assert.equal(removed, 0, "same-member refresh retains the editor");
  handler({ detail: { state: "authenticated", login: "member-b" } });
  assert.equal(context.viewer, "member-b");
  assert.equal(rerendered, 1);
  assert.equal(closed, PRIVATE ? 1 : 0);
  assert.equal(removed, PRIVATE ? 2 : 0, "private account changes remove every old editor");
}
console.log("private account changes remove old editors before rerendering");

// The home page's Rules link (internal #1187) leads to a page the private host does not serve.
const app = await readFile(new URL("../app.html", import.meta.url), "utf8");
assert.match(app, /<span class="kit-sep kit-rules">[^<]*<span aria-hidden="true">·<\/span><a href="\/rules">Rules<\/a><\/span>/);
const rulesSource = source.slice(source.indexOf("  async function loadAll() {") + "  async function loadAll() {".length, source.indexOf("    let registryRead = true;"));
for (const PRIVATE of [false, true]) {
  let removed = 0;
  runInNewContext(rulesSource, { PRIVATE, document: { querySelector: (s) => (s === ".kit-rules" ? { remove: () => removed++ } : null) } });
  assert.equal(removed, PRIVATE ? 1 : 0);
}
console.log("private workspaces drop the Rules link");
