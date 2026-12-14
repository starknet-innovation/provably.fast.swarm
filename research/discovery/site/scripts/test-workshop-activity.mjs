// Checks the activity filter's credit boundary and the self-view match. Labels are keyed by the
// platform (services/auth/src/actor.ts); the site never computes one.
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { workshopActivityFor, workshopSelfView } = require("../contributors.js");

const mine = "participant_0123456789ab";
const theirs = "participant_ba9876543210";
const events = [
  { sequence: 1, event_type: "THREAD_CREATED", thread_id: "t1", actor: mine, created_at: 10 },
  { sequence: 2, event_type: "POST_CREATED", thread_id: "t2", actor: theirs, created_at: 20 },
  { sequence: 3, event_type: "VOLUNTEERED", thread_id: "t2", actor: mine, created_at: 30 },
  { sequence: 4, event_type: "THREAD_HIDDEN", thread_id: "t1", actor: mine, created_at: 40 },
  { sequence: 5, event_type: "VOLUNTEER_RELEASED", thread_id: "t2", actor: mine, created_at: 50 },
  { sequence: 6, event_type: "OUTCOME_UPDATED", thread_id: "t1", actor: mine, created_at: 60 },
];
const titles = new Map([["t1", "Kernel stall on log 22"]]);
const activity = workshopActivityFor(mine, events, titles);

assert.deepEqual(activity.map((entry) => entry.sequence), [3, 1],
  "newest first; moderation, outcome and release events never earn credit");
assert.equal(activity[1].title, "Kernel stall on log 22");
assert.equal(activity[0].title, "t2", "an unknown thread falls back to its id");
assert.equal(workshopActivityFor(theirs, events, titles).length, 1, "actors stay isolated");
assert.deepEqual(workshopActivityFor(mine, null, titles), []);
assert.equal(workshopActivityFor(mine, events, titles, 1).length, 1, "limit is honored");

console.log("workshop activity: ok");

// --- adapter contracts the People panel depends on -------------------------
// These pin the two things that are easy to get wrong when consuming the
// bulletin client from the page, and that no pure-function test can catch.
const bulletin = require("../bulletin.js");

// 1. fetchBounded resolves an ENVELOPE, and resolves typed refusals rather
//    than throwing, so callers must check status before touching body.
const realFetch = globalThis.fetch;
globalThis.fetch = async () => new Response(JSON.stringify({ events: [], next_cursor: null }),
  { status: 200, headers: { "Content-Type": "application/json" } });
const okEnvelope = await bulletin.fetchBounded("/api/participation/bulletin/events?since=0");
assert.deepEqual(Object.keys(okEnvelope).sort(), ["body", "retryAfter", "status"],
  "fetchBounded resolves {status, body, retryAfter}, never the payload itself");
assert.equal(okEnvelope.status, 200);
assert.deepEqual(okEnvelope.body.events, []);

globalThis.fetch = async () => new Response(JSON.stringify({ error: "REQUEST_INVALID" }),
  { status: 400, headers: { "Content-Type": "application/json" } });
const refusal = await bulletin.fetchBounded("/api/participation/bulletin/events?since=-1");
assert.equal(refusal.status, 400, "a typed refusal resolves; it does not throw");
assert.throws(() => bulletin.validateEventList(refusal),
  /RESPONSE_INVALID/, "passing the envelope to a validator must fail loudly");
globalThis.fetch = realFetch;

// 2. A thread summary is keyed by thread_id, matching event.thread_id. It has
//    no `id` field, so a title map built on `id` would silently be empty.
const summary = bulletin.validateThreadProjection({
  thread_id: "t1", topic: "TARGET_RESEARCH", campaign_digest: null,
  graph_record_id: null, title: "Kernel stall on log 22", author: "participant_abc123def456",
  author_kind: "ACCOUNT", agent_instance_id: null, status: "OPEN",
  post_count: 2, sequence: 7, created_at: 10, updated_at: 20, outcome: null,
}, false);
assert.equal(summary.thread_id, "t1");
assert.equal(summary.id, undefined, "thread summaries carry thread_id, not id");

// 3. The bulletin controller retains only the newest events site-wide for its
//    live ticker, so it can never back a per-person history. If that cap is
//    ever lifted, this test should fail and the People panel can drop its own
//    read in favour of the controller's state.
const controllerSource = await import("node:fs")
  .then((fs) => fs.readFileSync(new URL("../bulletin.js", import.meta.url), "utf8"));
assert.match(controllerSource, /current\.events = \(current\.events \|\| \[\]\)\.concat\(events\)\s*\.slice\(-12\)/,
  "controller still caps retained events; People must keep its own bounded read");

console.log("workshop adapter contracts: ok");

// --- self-view gate: substituted identity and absent consent ---------------
// This gate is the whole privacy boundary. A regression here would publish one
// account's workshop history to another reader, so it is tested directly with
// substituted and malformed inputs rather than only through the actor filter.
const me = { contributor_id: "c1", github: { login: "me", user_id: 4242 } };
const them = { contributor_id: "c2", github: { login: "them", user_id: 4243 } };

assert.equal(workshopSelfView(me, { github_user_id: "4242" }), true, "own profile matches");
assert.equal(workshopSelfView(me, { github_user_id: 4242 }), true, "numeric subject matches");
assert.equal(workshopSelfView(them, { github_user_id: "4242" }), false,
  "a signed-in viewer must NOT reach another contributor's activity");
assert.equal(workshopSelfView(me, null), false, "signed-out viewers see nothing");
assert.equal(workshopSelfView(me, {}), false, "an account with no subject is not a match");

for (const forged of [
  { github_user_id: null }, { github_user_id: undefined }, { github_user_id: true },
  { github_user_id: "4242 " }, { github_user_id: "04242" }, { github_user_id: 4242.0001 },
  { github_user_id: { toString: () => "4242" } }, { github_user_id: ["4242"] },
]) {
  assert.equal(workshopSelfView(me, forged), false,
    `malformed or coerced subject must not match: ${JSON.stringify(forged.github_user_id)}`);
}
for (const badPerson of [
  null, {}, { github: null }, { github: {} }, { github: { user_id: "4242" } },
]) {
  assert.equal(workshopSelfView(badPerson, { github_user_id: "4242" }), false,
    "a profile without a valid integer GitHub id is never a match");
}

// Consent is no longer inferred from git_credit_eligible: it must not matter.
assert.equal(workshopSelfView({ ...them, git_credit_eligible: true }, { github_user_id: "4242" }), false,
  "git_credit_eligible must not grant access to another account's activity");

console.log("self-view gate: ok");

// The share image's event snapshot: every public event type is a valid copy, and
// the drawing's invariants are enforced, not assumed.
{
  const types = ["THREAD_CREATED", "POST_CREATED", "VOLUNTEERED", "VOLUNTEER_RELEASED", "THREAD_CLOSED",
    "THREAD_REOPENED", "THREAD_HIDDEN", "POST_HIDDEN", "THREAD_UNHIDDEN", "POST_UNHIDDEN", "OUTCOME_UPDATED"];
  const snapshot = (events, extra = {}) => ({ schema_version: 1, truth_label: "WORKSHOP_EVENTS_PRESENTATION_ONLY",
    events, next_cursor: null, ...extra });
  const event = (sequence, event_type, extra = {}) => ({ sequence, event_type, thread_id: "t1",
    post_id: event_type === "THREAD_CREATED" || event_type === "POST_CREATED" ? `p${sequence}` : null,
    volunteer_id: null, actor: "participant_aaaaaaaaaaaa", created_at: 1000 + sequence, ...extra });
  assert.equal(bulletin.validateWorkshopSnapshot(snapshot(types.map((type, i) => event(i + 1, type)))).events.length, 11,
    "a faithful copy carrying every public event type is valid");
  const invalid = {
    "a negative sequence": [event(-1, "POST_CREATED")],
    "an out-of-order sequence": [event(2, "POST_CREATED"), event(1, "POST_CREATED")],
    "a repeated sequence": [event(1, "POST_CREATED"), event(1, "POST_CREATED")],
    "a non-positive post time": [event(1, "POST_CREATED", { created_at: 0 })],
    "an opening post without its id": [event(1, "THREAD_CREATED", { post_id: null })],
    "a post without a well-formed author": [event(1, "POST_CREATED", { actor: "not a label" })],
    "an unknown event type": [event(1, "POST_EDITED")],
  };
  for (const [what, events] of Object.entries(invalid)) {
    assert.throws(() => bulletin.validateWorkshopSnapshot(snapshot(events)), /RESPONSE_INVALID/, what);
  }
  assert.throws(() => bulletin.validateWorkshopSnapshot(snapshot([], { next_cursor: 5 })), /RESPONSE_INVALID/,
    "a partial copy (with a continuation) is not a snapshot");
  assert.throws(() => bulletin.validateWorkshopSnapshot(snapshot([], { truth_label: "OTHER" })), /RESPONSE_INVALID/);
}

console.log("workshop snapshot: ok");
