#!/usr/bin/env node
// Validator tests: the pinned world digest, world/projection pairing, and the
// negative paths the browser must refuse before any render replaces the last
// valid view.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const SITE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEMO_ROOT = resolve(SITE_ROOT, "..", "artifacts", "demo");

const projection = JSON.parse(await readFile(resolve(DEMO_ROOT, "site-index.json"), "utf8"));
const worldBytes = await readFile(resolve(DEMO_ROOT, "site-world.json"));
const world = JSON.parse(worldBytes.toString("utf8"));
const graph = projection.research_graph;

if (!globalThis.PvfastWorld) await import("../world-validator.js");
const validator = globalThis.PvfastWorld;
const { validateWorld } = validator;

const validated = validateWorld(world, graph);
assert.equal(validated, world, "validateWorld returns the same object on success");

function reject(label, worldMutate, graphMutate) {
  const clone = JSON.parse(JSON.stringify(world));
  const graphClone = graphMutate ? JSON.parse(JSON.stringify(graph)) : graph;
  worldMutate(clone);
  if (graphMutate) graphMutate(graphClone);
  assert.throws(() => validateWorld(clone, graphClone), new RegExp(label), `expected rejection: ${label}`);
}

await reject("another projection", () => {}, (g) => { g.digest = "f".repeat(64); });
await reject("malformed", (w) => { w.world_digest = "zz"; });
await reject("unsupported world contract", (w) => { w.world.contract_version = "pvfast-world-v0"; });
await reject("unsupported world engine", (w) => { w.engine.name = "other"; });
await reject("invalid or duplicate biome", (w) => { w.biomes = w.biomes.concat([w.biomes[0]]); });
await reject("invalid status", (w) => { w.biomes[0].status = "PROMOTED"; });
await reject("escaped the world radius", (w) => { w.biomes[0].anchor = { x: 99999, y: 0 }; });
await reject("invalid hue", (w) => { w.biomes[0].hue = 12; });
await reject("wrong resolution", (w) => { w.biomes[0].terrain = w.biomes[0].terrain.slice(1); });
await reject("not bounded quantized", (w) => { w.biomes[0].terrain[0] = 999; });
await reject("duplicate marker", (w) => { w.markers.push(w.markers[0]); });
await reject("unknown or duplicate marker", (w) => {
  w.markers.push({ ...w.markers[0], id: "rgr1_" + "0".repeat(64) });
});
await reject("unknown biome", (w) => { w.markers.find((m) => m.source === "PLACED").biome_id = "bim1_" + "0".repeat(64); });
await reject("non-finite coordinates", (w) => { w.markers[0].x = "0"; });
await reject("altitude is not bounded quantized", (w) => { w.markers[0].z = 0.25; });
await reject("unknown status", (w) => { w.markers[0].status = "PROMOTED"; });
// Attribution: a placed marker names who placed it, a buoy names nobody, and
// every territory names who declared it.
await reject("invalid placer", (w) => { w.markers.find((m) => m.source === "PLACED").placed_by = null; });
await reject("invalid placer", (w) => { w.markers.find((m) => m.source === "PLACED").placed_by = "<script>"; });
await reject("invalid placer", (w) => { w.markers.find((m) => m.source === "BUOY").placed_by = "map-curator"; });
await reject("invalid declarer", (w) => { delete w.biomes[0].declared_by; });
await reject("invalid edge", (w) => { w.edges.push({ source: w.markers[0].id, target: w.markers[0].id, type: "NOT_AN_EDGE" }); });
await reject("dangling edge", (w) => { w.edges.push({ ...w.edges[0], target: "rgr1_" + "0".repeat(64) }); });
await reject("invalid id", (w) => { w.campfires.push({ id: "", biome_id: null, x: 0, y: 0 }); });

// Biome tags (internal #350): each names a known biome once, a placed marker stands
// in one of its own tags, and only a placed marker carries placement times.
const placed = (w) => w.markers.find((m) => m.source === "PLACED");
await reject("malformed tag list", (w) => { placed(w).tags = null; });
await reject("invalid tag", (w) => { placed(w).tags.push({ ...placed(w).tags[0] }); });
await reject("invalid tag", (w) => { placed(w).tags[0].biome_id = "bim1_" + "0".repeat(64); });
await reject("invalid tag", (w) => { placed(w).tags[0].created_at = "today"; });
await reject("placed outside its tags", (w) => { placed(w).tags = []; });
await reject("invalid placement timestamp", (w) => { w.markers.find((m) => m.source === "BUOY").created_at = placed(w).created_at; });
// A TAGGED marker (engine 1.3.0) stands in a territory: it is bound like a
// placed one, and a source outside the three is refused.
const asTagged = (w) => Object.assign(placed(w), { source: "TAGGED" });
{ const clone = JSON.parse(JSON.stringify(world)); asTagged(clone); validateWorld(clone, graph); }
await reject("invalid source", (w) => { placed(w).source = "FLOATING"; });
await reject("unknown biome", (w) => { asTagged(w).biome_id = null; });
await reject("invalid placer", (w) => { asTagged(w).placed_by = null; });
await reject("placed outside its tags", (w) => { asTagged(w).tags = []; });
await reject("invalid placement timestamp", (w) => { asTagged(w).created_at = null; });
await reject("invalid timestamp", (w) => { delete w.biomes[0].admitted_at; });

// Marker multiset must track the projection exactly.
reject("contradict the projection", () => {}, (g) => {
  g.nodes.push({ id: "rgr1_" + "1".repeat(64), type: "LEAD", sequence: 99 });
});

process.stdout.write("world validator tests: ok\n");
