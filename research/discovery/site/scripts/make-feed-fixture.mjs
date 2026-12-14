#!/usr/bin/env node

// Dev-only fixture for the v2 prototype (internal #352): a CONTRIBUTION_FEED_V1 page
// built from the real published records (data/index.json, data/world.json)
// plus a few clearly marked "[fixture]" v2 records, so the feed, lineage and
// contributor views can be exercised before the feed is deployed. Never
// evidence, never served unless serve-v2.mjs is started with --feed-fixture,
// and under scripts/, which the deploy boundary never publishes.
//
// usage: make-feed-fixture.mjs   (writes scripts/fixtures/feed-fixture.json)

import { readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const index = JSON.parse(await readFile(resolve(ROOT, "data/index.json"), "utf8"));
const world = JSON.parse(await readFile(resolve(ROOT, "data/world.json"), "utf8"));
const TYPE = { HUMAN_SEED: "SEED", HUMAN_INTERVENTION: "CURATION", LEAD: "LEAD", EXPERIMENT: "EXPERIMENT", REPRODUCTION: "REPRODUCTION", FINALIST_HANDOFF: "CURATION", MEMORY_CAPSULE: "CURATION", SOURCE: "SOURCE" };
const id = (label) => `rgr1_${createHash("sha256").update(`fixture:${label}`).digest("hex")}`;
const tags = new Map(world.markers.map((m) => [m.id, m.tags.map((t) => t.biome_id)]));
const nodes = [...index.research_graph.nodes].sort((a, b) => a.sequence - b.sequence);
// Projection edges run parent -> child: a record's parents are the sources of
// the edges that end at it, and it is cited by the targets of edges from it.
const edgesFrom = (nodeId) => index.research_graph.edges.filter((e) => e.target === nodeId).map((e) => ({ edge_type: e.type, record_id: e.source, note: null }));
const citedBy = (nodeId) => new Set(index.research_graph.edges.filter((e) => e.source === nodeId).map((e) => e.target)).size;
const syntheticActors = new Map();
const syntheticActor = (raw) => {
  if (!syntheticActors.has(raw)) syntheticActors.set(raw, `github-${101 + syntheticActors.size}`);
  return syntheticActors.get(raw);
};
const items = nodes.map((n, i) => ({
  record_id: n.id, sequence: i + 1, admitted_at: n.admitted_at, record_type: n.type, type: TYPE[n.type] ?? null, title: n.title,
  redacted: false, contributor: { actor_id: syntheticActor(n.author.actor_id), login: null }, biomes: tags.get(n.id) ?? [],
  parents: edgesFrom(n.id), combines: null, cited_by_count: citedBy(n.id), verdict: null, independent: null,
}));
// v2 records the published graph does not have yet, one of each kind.
const lead = nodes[0]; const second = nodes[1];
const biome = world.biomes[0].biome_id;
const later = (minutes) => new Date(Date.parse(nodes[nodes.length - 1].admitted_at) + minutes * 60000).toISOString();
const add = (label, record_type, title, actor, parents, extra = {}) => items.push({
  record_id: id(label), sequence: items.length + 1, admitted_at: later(items.length * 7), record_type, type: TYPE[record_type], title: `[fixture] ${title}`,
  redacted: false, contributor: { actor_id: actor, login: null }, biomes: [biome], parents, combines: null, cited_by_count: 0, verdict: null, independent: null, ...extra,
});
add("source", "SOURCE", "Radix-16 FFT schedules (outside paper)", "github-102", []);
add("combo", "LEAD", "Stack the fused pass with the tiled transpose", "github-101",
  [{ edge_type: "INFORMED_BY", record_id: id("source"), note: "radix-16 grouping from the paper's table 2" }],
  { combines: { count: 2, record_ids: [lead.id, second.id], truncated: false } });
add("experiment", "EXPERIMENT", "Fused pass plus tiled transpose, measured", "github-103",
  [{ edge_type: "TESTS", record_id: id("combo"), note: "the combination lead, as submitted" }, { edge_type: "SUPPORTS", record_id: id("combo"), note: null }], { verdict: "SUPPORTS" });
add("rerun", "REPRODUCTION", "Re-run of the stacked experiment on a second host", "github-102",
  [{ edge_type: "REPRODUCES", record_id: id("experiment"), note: "same patch, fresh build" }], { verdict: "REPRODUCED", independent: true });
add("seed", "HUMAN_SEED", "Look at allocation churn in the commit phase", "github-101", []);
const payload = {
  schema_version: 1, contract: "CONTRIBUTION_FEED_V1", truth_label: "CONSENTED_PUBLIC_ACTIVITY_NOT_MERIT", ordering: "ADMISSION_ORDER_NEWEST_FIRST",
  campaign_digest: index.campaign.digest, boundary_sequence: items.length, items: items.reverse(), next_cursor: null,
};
await writeFile(resolve(ROOT, "scripts/fixtures/feed-fixture.json"), `${JSON.stringify(payload, null, 1)}\n`);
process.stdout.write(`feed fixture: ${payload.items.length} items (${payload.items.filter((i) => i.title.startsWith("[fixture]")).length} marked [fixture])\n`);
