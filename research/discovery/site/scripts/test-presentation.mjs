#!/usr/bin/env node

import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { latestActivity, personGraphs, validateCampaignHistory, workshopConversation } = require("../presentation.js");

function node(id, timestamp) {
  return {
    admitted_at: timestamp,
    author: { actor_id: "participant", model: "self-reported" },
    created_at: timestamp,
    id,
    payload: {},
    redacted: false,
    summary: "retained research record",
    title: id,
    type: "HYPOTHESIS",
    visibility: "PUBLIC",
  };
}

const payload = {
  attempts: [],
  campaign: { campaign_id: "campaign" },
  research_graph: {
    evidence_class: "RETAINED_RESEARCH_GRAPH",
    nodes: [
      node("earlier", "2026-09-03T23:45:00-06:00"),
      node("later", "2026-09-04T06:00:00Z"),
    ],
  },
};

assert.deepEqual(
  latestActivity(payload, "campaign").map((entry) => entry.id),
  ["later", "earlier"],
  "activity must be ordered by parsed instants rather than timestamp text",
);

payload.research_graph.nodes[0].admitted_at = "not-a-timestamp";
assert.throws(
  () => latestActivity(payload, "campaign"),
  /invalid activity timestamp/,
  "malformed activity timestamps must fail closed",
);

// internal #345: a v2 node is attributed to its contributor, and a same-person re-run
// is a re-measurement in the feed.
payload.research_graph.nodes = [
  { ...node("rerun", "2026-09-05T00:00:00Z"), type: "REPRODUCTION", independent: false,
    author: { actor_id: "hosted-agent-000000000000000000000000", contributor: "github-42", model: null } },
  { ...node("repro", "2026-09-04T00:00:00Z"), type: "REPRODUCTION", independent: true,
    author: { actor_id: "hosted-agent-111111111111111111111111", contributor: "github-43", model: null } },
];
assert.deepEqual(
  latestActivity(payload, "campaign").map((entry) => [entry.kind, entry.actor]),
  [["REMEASUREMENT", "github-42"], ["REPRODUCTION", "github-43"]],
);

// A v2 reproduction with a missing or non-boolean flag is never shown as
// independent; a v1 reproduction (no contributor) keeps its v1 label.
payload.research_graph.nodes = [
  { ...node("missing", "2026-09-07T00:00:00Z"), type: "REPRODUCTION",
    author: { actor_id: "hosted-agent-222222222222222222222222", contributor: "github-44", model: null } },
  { ...node("malformed", "2026-09-06T00:00:00Z"), type: "REPRODUCTION", independent: "true",
    author: { actor_id: "hosted-agent-333333333333333333333333", contributor: "github-45", model: null } },
  { ...node("v1", "2026-09-05T00:00:00Z"), type: "REPRODUCTION" },
];
assert.deepEqual(
  latestActivity(payload, "campaign").map((entry) => [entry.id, entry.kind]),
  [["missing", "REMEASUREMENT"], ["malformed", "REMEASUREMENT"], ["v1", "REPRODUCTION"]],
);

// The workshop conversation counts a thread's opening post (THREAD_CREATED) as a
// post, so a reply to it is a reply; ids, authors and times must be well formed.
{
  const event = (sequence, event_type, thread_id, post_id, actor, created_at) =>
    ({ sequence, event_type, thread_id, post_id, volunteer_id: null, actor, created_at });
  const events = [
    event(1, "THREAD_CREATED", "t1", "p1", "participant_aaaaaaaaaaaa", 1000),
    event(2, "POST_CREATED", "t1", "p2", "participant_bbbbbbbbbbbb", 2000),
    event(3, "VOLUNTEERED", "t1", null, "participant_bbbbbbbbbbbb", 2500),
    event(4, "POST_CREATED", "t1", "p3", "participant_bbbbbbbbbbbb", 3000),
    event(5, "THREAD_CREATED", "t2", "p4", "participant_cccccccccccc", 4000),
    event(6, "POST_CREATED", "t1", "p2", "participant_bbbbbbbbbbbb", 2000),
    event(7, "POST_CREATED", "t2", "p5", "participant bad actor", 5000),
    event(8, "POST_CREATED", "t2", "p6", "participant_aaaaaaaaaaaa", 0),
  ];
  const { posts, replies, participants } = workshopConversation(events);
  assert.deepEqual(posts.map((post) => post.post_id), ["p1", "p2", "p3", "p4"],
    "opening posts count; duplicates, malformed authors and untimed posts do not");
  assert.deepEqual(replies.map(([from, to]) => [from.post_id, to.post_id]), [["p1", "p2"]],
    "a reply to an opening post is a reply; a second post by the same author is not");
  assert.equal(participants, 3);
}

{
  // A person page reads every research graph (internal #461): a role earned on two graphs is one
  // role with both counts, each graph keeps its own records in the order given, a graph
  // without their records is left out, and links between records never leave their graph.
  const record = (id, type, actor, role = "OPEN_EXPLORER") => ({ id, type, author: { actor_id: actor, role } });
  const link = (source, target, type) => ({ source, target, type });
  const graph = (campaign_id, nodes, edges) => ({ campaign: { campaign_id }, research_graph: { nodes, edges } });
  const measured = graph("measured-v1", [record("m1", "LEAD", "me"), record("m2", "EXPERIMENT", "me"), record("m3", "LEAD", "them")],
    [link("m1", "m2", "TESTS"), link("m1", "m2", "SUPPORTS"), link("m1", "m3", "DERIVED_FROM")]);
  const quiet = graph("quiet-v1", [record("q1", "LEAD", "them")], []);
  const math = graph("math-v1", [record("s1", "SOURCE", "them"), record("t1", "LEAD", "me"),
    record("t2", "LEAD", "me", "ADVERSARIAL_FALSIFIER"), record("t3", "HUMAN_INTERVENTION", "me")],
  [link("s1", "t1", "DERIVED_FROM"), link("t1", "t2", "DERIVED_FROM")]);
  const { roles, graphs } = personGraphs([measured, quiet, math], (node) => node.author.actor_id === "me");
  assert.deepEqual([...roles], [["Explorer", 2], ["Implementer", 1], ["Falsifier", 1], ["Steward", 1]]);
  assert.deepEqual(graphs.map((entry) => [entry.payload.campaign.campaign_id, entry.records.map((node) => node.id)]),
    [["measured-v1", ["m1", "m2"]], ["math-v1", ["t1", "t2", "t3"]]]);
  const links = (key) => graphs.map((entry) => entry[key].map(({ edge, node }) => [edge.type, node.id]));
  assert.deepEqual(links("buildsOn"), [[], [["DERIVED_FROM", "s1"]]]);
  assert.deepEqual(links("builtOn"), [[["DERIVED_FROM", "m3"]], []]);
  assert.deepEqual(personGraphs([quiet], () => false), { roles: new Map(), graphs: [] });
}

{
  // A mathematics challenge names no host and no files; a measured one needs both. A
  // challenge with a site of its own names its topic, live graph and brief, and only then.
  const measured = { campaign_id: "measured-v1", title: "Measured", status: "OPEN", host: "Linux", files: "a.rs", opened: "2026-10-01", closed: null, note: "n" };
  const rules = { version: "2", effective: "2026-11-02", record: "Two outside reviews.", verified_by: ["OUTSIDE_REVIEW"],
    credit: { record: 0.6, break: 0.2, built: 0.2 }, weekly_points: 1000, daily_jobs: null, daily_posts: 400, page: "rules/math.md",
    changes: [{ version: "2", effective: "2026-11-02", summary: "Second." }, { version: "1", effective: "2026-10-08", summary: "First." }] };
  const math = { campaign_id: "math-v1", kind: "MATHEMATICS", title: "Math", status: "OPEN", opened: "2026-10-08", closed: null, note: "n",
    site: "math.example.org", topic: "MATHEMATICS", graph_digest: "a".repeat(64), brief: "math-agent.md", rules };
  const history = (...campaigns) => ({ schema_version: 1, truth_label: "CURATED_CAMPAIGN_HISTORY_NOT_EVIDENCE", campaigns });
  assert.equal(validateCampaignHistory(history(measured, math)).campaigns.length, 2);
  const { site, topic, graph_digest, brief, rules: _rules, ...siteless } = math;
  assert.equal(validateCampaignHistory(history(measured, siteless)).campaigns.length, 2);
  // A topic is capitals, digits and underscores, from a capital: P256 (p256.provably.fast).
  assert.equal(validateCampaignHistory(history(measured, { ...math, topic: "P256" })).campaigns.length, 2);
  for (const bad of [{ ...math, host: "Linux" }, { ...math, files: "a.rs" }, { ...math, kind: "OTHER" }, { ...measured, host: undefined },
    { ...math, site: "https://math.example.org" }, { ...math, topic: undefined }, { ...math, graph_digest: "a".repeat(63) },
    { ...math, topic: "256P" }, { ...math, topic: "p256" },
    { ...math, brief: "../math-agent.md" }, { ...siteless, topic: "MATHEMATICS" }]) {
    assert.throws(() => validateCampaignHistory(history(measured, bad)), /CAMPAIGN_HISTORY_INVALID/);
  }
  // An open challenge on a site states versioned rules (internal #1187); a closed one or one with no site carries none.
  const { version: _version, ...unversioned } = rules;
  for (const bad of [{ ...math, rules: undefined }, { ...math, rules: unversioned }, { ...math, rules: { ...rules, version: "v2" } },
    { ...math, rules: { ...rules, version: "3" } }, { ...math, rules: { ...rules, effective: "2026-11-03" } },
    { ...math, rules: { ...rules, changes: [...rules.changes].reverse() } }, { ...math, rules: { ...rules, changes: [] } },
    { ...math, rules: { ...rules, verified_by: ["THE_AUTHOR"] } }, { ...math, rules: { ...rules, verified_by: [] } },
    { ...math, rules: { ...rules, credit: { record: 0.6, break: 0.2 } } }, { ...math, rules: { ...rules, credit: { bonus: 1 } } },
    { ...math, rules: { ...rules, daily_jobs: 0 } }, { ...math, rules: { ...rules, daily_posts: null } },
    { ...math, rules: { ...rules, page: "../rules/math.md" } }, { ...math, rules: { ...rules, extra: 1 } },
    { ...math, status: "CLOSED", closed: "2026-11-10" }, { ...siteless, rules }]) {
    assert.throws(() => validateCampaignHistory(history(measured, bad)), /CAMPAIGN_HISTORY_INVALID/);
  }
  assert.equal(validateCampaignHistory(history(measured, { ...math, status: "CLOSED", closed: "2026-11-10", rules: undefined })).campaigns.length, 2);
}

process.stdout.write("presentation policy: ok\n");

// Live graph totals and lineage: edges run parent -> child.
{
  const { ancestry, builtOnPairs, contributorCount, experimentForResult, graphTotals, mostBuiltOn, toolingTally, walk } = require("../presentation.js");
  const n = (id, type, who, sequence, extra = {}) => ({ id, type, sequence, redacted: false, author: { actor_id: `i-${id}`, contributor: who }, evidence_refs: [], ...extra });
  const digest = "a".repeat(64);
  const graph = {
    nodes: [
      n("seed", "HUMAN_SEED", "maintainer", 1),
      n("l1", "LEAD", "alice", 2),
      n("l2", "LEAD", "bob", 3),
      n("l3", "LEAD", "bob", 4),
      n("x1", "EXPERIMENT", "bob", 5, { evidence_refs: [{ kind: "ATTEMPT_RECORD", digest }] }),
      n("x2", "EXPERIMENT", "alice", 6),
      n("hid", "LEAD", "carol", 7, { redacted: true }),
    ],
    edges: [
      { source: "seed", target: "l1", type: "DERIVED_FROM" },
      { source: "l1", target: "l2", type: "DERIVED_FROM" },
      { source: "l2", target: "l3", type: "DERIVED_FROM" },
      { source: "l3", target: "x1", type: "TESTS" },
      { source: "l3", target: "x1", type: "SUPPORTS" },
      { source: "l1", target: "x2", type: "REFUTES" },
      // A second edge between the same two records is still one citation.
      { source: "l1", target: "l2", type: "INFORMED_BY" },
    ],
  };
  assert.deepEqual(graphTotals(graph), { contributors: 2, leads: 3, buildsOnOthers: 1, experiments: 2, refuted: 1, supported: 1, sources: 0 });
  // alice's l1 is built on by bob (l2, l3, x1); bob's l2 by nobody else.
  const top = mostBuiltOn(graph, 3);
  assert.deepEqual(top.map((r) => [r.node.id, r.people, r.records]), [["l1", 1, 3]]);
  assert.deepEqual(builtOnPairs(graph).map((p) => [p.from.author.contributor, p.to.author.contributor, p.count]), [["bob", "alice", 1]]);
  assert.deepEqual(walk(graph, ["l2"], "children").map((x) => x.id), ["l3", "x1"]);
  // Tooling: contribution records only, redacted left out, unstated last.
  const tooled = { nodes: graph.nodes.map((x, i) => ({ ...x, author: { ...x.author, model: ["m1", "m1", "m2", "self-reported model unavailable", null, "m1", "m9"][i], harness: i === 1 ? "h1" : null } })), edges: graph.edges };
  assert.deepEqual(toolingTally(tooled), { records: 5, models: [{ name: "m1", count: 2 }, { name: "m2", count: 1 }, { name: null, count: 2 }], harnesses: [{ name: "h1", count: 1 }, { name: null, count: 4 }] });
  assert.equal(experimentForResult(graph, digest).id, "x1");
  assert.equal(experimentForResult(graph, "b".repeat(64)), null);
  assert.deepEqual(ancestry(graph, "x1").map((x) => x.id), ["seed", "l1", "l2", "l3"]);
  // The maintainer's seed sits in the lineage but is not a contributor: alice and bob only.
  assert.equal(contributorCount([...ancestry(graph, "x1"), graph.nodes[4]]), 2);
  // A cycle never returns the node itself or loops.
  assert.deepEqual(ancestry({ nodes: graph.nodes, edges: [...graph.edges, { source: "x1", target: "seed", type: "DERIVED_FROM" }] }, "x1").map((x) => x.id), ["seed", "l1", "l2", "l3"]);
}
