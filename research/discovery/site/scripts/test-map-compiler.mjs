#!/usr/bin/env node
// Compile-phase tests for the research map compiler: byte-identical rebuild on
// the checked demo corpus, digest binding, and fail-closed rejection of every
// malformed ledger export the compiler must refuse.

import assert from "node:assert/strict";
import { readFile, writeFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { canonicalBytes, createWorld } from "./map-compiler.mjs";

// The layout's own SHA-256 (world-compiler.js runs in the page too) must match
// Node's across block boundaries and multi-byte UTF-8.
const { sha256 } = createRequire(import.meta.url)("../world-compiler.js");
for (const text of ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(64), "a".repeat(119), "x".repeat(1000), "terrain\u0000bim1_é😀\u00003"]) {
  assert.equal(sha256(text), createHash("sha256").update(text, "utf8").digest("hex"), `sha256 of ${text.length} chars`);
}

const SITE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEMO_ROOT = resolve(SITE_ROOT, "..", "artifacts", "demo");

const projection = JSON.parse(await readFile(resolve(DEMO_ROOT, "site-index.json"), "utf8"));
const mapExport = JSON.parse(await readFile(resolve(DEMO_ROOT, "site-map.json"), "utf8"));

const first = canonicalBytes(await createWorld(projection, mapExport));
const second = canonicalBytes(await createWorld(projection, mapExport));
assert.equal(first, second, "repeated compile must be byte-identical");

const world = JSON.parse(first);
assert.equal(world.schema_version, 1);
assert.equal(world.truth_label, "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY");
assert.equal(world.graph_digest, projection.research_graph.digest);
assert.equal(world.map_digest, mapExport.map_digest);
// Attribution survives compilation: every placed marker names the ledger row's
// placer, buoys name nobody, and every territory names its declarer.
const placerBySubject = new Map(mapExport.placements
  .filter((row) => row.subject.kind === "RECORD")
  .map((row) => [row.subject.id, row.placed_by_actor]));
for (const marker of world.markers) {
  assert.equal(marker.placed_by, marker.source === "BUOY" ? null : placerBySubject.get(marker.id));
}
const declarerByBiome = new Map(mapExport.biomes.map((row) => [row.biome_id, row.declared_by_actor]));
for (const biome of world.biomes) assert.equal(biome.declared_by, declarerByBiome.get(biome.biome_id));
await assert.rejects(createWorld(projection, {
  ...mapExport, placements: mapExport.placements.map((row, index) =>
    index === 0 ? { ...row, placed_by_actor: "" } : row),
}), /invalid placer/);
assert.equal(world.world.contract_version, "pvfast-world-v1");
assert.ok(world.biomes.length >= 1, "demo world has territories");
assert.equal(
  world.markers.length,
  projection.research_graph.nodes.length,
  "every projection node has a marker",
);
for (const marker of world.markers) {
  assert.ok(["PLACED", "TAGGED", "BUOY"].includes(marker.source), "marker source is bounded");
  assert.ok(Math.hypot(marker.x, marker.y) <= world.world.radius, "marker stays inside the world");
  assert.equal(Math.round(marker.z * 2), marker.z * 2, "marker altitude is quantized");
  assert.ok(marker.z >= 0, "no marker stands below the sea");
}
for (const biome of world.biomes) {
  assert.equal(biome.terrain.length, 33 * 33, "terrain matches the 32-cell heightfield");
  assert.ok(Math.hypot(biome.anchor.x, biome.anchor.y) <= world.world.radius - world.world.biome_radius);
}

// Retirement dims a territory; it does not drop the placements admitted into
// it before the retirement, which the ledger keeps and the export still emits.
{
  const retired = JSON.parse(JSON.stringify(mapExport));
  retired.biomes[0].status = "RETIRED";
  const compiled = await createWorld(projection, retired);
  assert.equal(
    compiled.markers.filter((marker) => marker.source === "PLACED").length,
    world.markers.filter((marker) => marker.source === "PLACED").length,
    "a retired territory keeps its placed markers",
  );
}

async function reject(label, mutate) {
  const clone = JSON.parse(JSON.stringify(mapExport));
  mutate(clone);
  await assert.rejects(() => createWorld(projection, clone), new RegExp(label), `expected rejection: ${label}`);
}

await reject("another projection", (clone) => { clone.graph_digest = "f".repeat(64); });
await reject("malformed", (clone) => { clone.map_digest = "zz"; });
await reject("invalid or duplicate biome", (clone) => { clone.biomes[0].biome_id = "bim1_zz"; });
await reject("duplicate biome", (clone) => { clone.biomes.push(clone.biomes[0]); });
await reject("forbidden vocabulary", (clone) => { clone.biomes[0].name = "The Verified Peak"; });
await reject("invalid biome status", (clone) => { clone.biomes[0].status = "PROMOTED"; });
await reject("unknown biome", (clone) => { clone.placements[0].biome_id = "bim1_" + "0".repeat(64); });
await reject("coordinates", (clone) => { clone.placements[0].x = 256; });
await reject("duplicate active placements", (clone) => {
  clone.placements.push({ ...clone.placements[0] });
});
await reject("unknown graph record", (clone) => {
  clone.placements[0].subject = { kind: "RECORD", id: "rgr1_" + "0".repeat(64) };
});

// Projection-side rejection: a stale projection paired with a fresh export.
{
  const staleProjection = JSON.parse(JSON.stringify(projection));
  staleProjection.research_graph.digest = "f".repeat(64);
  await assert.rejects(
    () => createWorld(staleProjection, mapExport),
    /another projection/,
  );
}

// The first admitted territory follows the sunflower formula from sequence
// one; anchoring it at zero put it on the neutral plaza at the world origin.
{
  const first_biome = world.biomes.find((biome) => biome.sequence === 1);
  assert.ok(Math.hypot(first_biome.anchor.x, first_biome.anchor.y) > 100, "no territory sits on the plaza");
}

// The evaluator-owned outcome reaches the marker: attempts are an array in
// the projection, and an id-keyed lookup silently returned undefined.
{
  const stated = new Map(projection.research_graph.nodes
    .filter((node) => node.payload && node.payload.attempt_id)
    .map((node) => [node.id, projection.attempts.find((attempt) => attempt.attempt_id === node.payload.attempt_id)]));
  assert.ok(stated.size > 0, "demo projection carries attempt-bearing records");
  for (const [id, attempt] of stated) {
    const marker = world.markers.find((entry) => entry.id === id);
    assert.equal(marker.status, attempt.status, `marker ${id} carries its retained status`);
  }
}

// Two records in one cell keep their semantic coordinate but render apart.
{
  const collided = JSON.parse(JSON.stringify(mapExport));
  const [first_placement] = collided.placements;
  const free = projection.research_graph.nodes
    .map((node) => node.id)
    .find((id) => !collided.placements.some((placement) => placement.subject.id === id));
  collided.placements.push({
    ...first_placement,
    sequence: first_placement.sequence + 1000,
    subject: { kind: "RECORD", id: free },
  });
  const compiled = await createWorld(projection, collided);
  const a = compiled.markers.find((marker) => marker.id === first_placement.subject.id);
  const b = compiled.markers.find((marker) => marker.id === free);
  const apart = Math.hypot(a.x - b.x, a.y - b.y);
  assert.ok(apart > 0, "collocated markers do not share a position");
  assert.ok(apart <= 2, "a collision offset stays within two cells");
  const repeat = await createWorld(projection, collided);
  assert.equal(canonicalBytes(compiled), canonicalBytes(repeat), "the offset is deterministic");
}

// Retirement retains a claim, so the 64 cap counts ACTIVE ones only.
{
  const retired = JSON.parse(JSON.stringify(mapExport));
  retired.biomes[1].status = "RETIRED";
  retired.placements = retired.placements.filter((placement) => placement.biome_id !== retired.biomes[1].biome_id);
  await createWorld(projection, retired);
  const overfull = JSON.parse(JSON.stringify(mapExport));
  const template = overfull.biomes[0];
  for (let i = 0; i < 64; i += 1) {
    overfull.biomes.push({
      ...template,
      biome_id: `bim1_${String(i).padStart(64, "0")}`,
      name: `Fixture Ridge ${i}`,
      sequence: template.sequence + 100 + i,
    });
  }
  await assert.rejects(() => createWorld(projection, overfull), /active biome cap/);

  // The retained bound is what the anchor packing fits: the 95th anchor lands
  // inside the world, the 96th would not, so it is refused by name.
  const retainedWorld = (count) => {
    const clone = JSON.parse(JSON.stringify(mapExport));
    clone.placements = [];
    clone.biomes = [];
    for (let i = 0; i < count; i += 1) {
      clone.biomes.push({
        ...template,
        biome_id: `bim1_${String(i).padStart(64, "0")}`,
        name: `Fixture Ridge ${i}`,
        sequence: i + 1,
        status: i < 64 ? "ACTIVE" : "RETIRED",
      });
    }
    return clone;
  };
  const packed = await createWorld(projection, retainedWorld(95));
  assert.equal(packed.biomes.length, 95, "95 retained claims still compile");
  await assert.rejects(() => createWorld(projection, retainedWorld(96)), /retained biome cap/);
}

// Biome tags (internal #350): one placement per (subject, biome). A record lists every
// tag, stands at its latest positioned placement, and a record with only
// unpositioned tags stands TAGGED inside its earliest tag's territory.
{
  const base = mapExport.placements.find((row) => row.subject.kind === "RECORD");
  const other = mapExport.biomes.find((biome) => biome.biome_id !== base.biome_id);
  const tagged = JSON.parse(JSON.stringify(mapExport));
  tagged.placements.push({ ...base, biome_id: other.biome_id, x: null, y: null, sequence: 900 });
  const marker = (await createWorld(projection, tagged)).markers.find((entry) => entry.id === base.subject.id);
  assert.deepEqual(marker.tags.map((tag) => tag.biome_id), [base.biome_id, other.biome_id].sort());
  assert.equal(marker.biome_id, base.biome_id, "an unpositioned tag does not move the marker");
  assert.deepEqual([marker.created_at, marker.admitted_at], [base.created_at, base.admitted_at]);
  const tagOnly = JSON.parse(JSON.stringify(mapExport));
  for (const row of tagOnly.placements) {
    if (row.subject.kind === "RECORD" && row.subject.id === base.subject.id) Object.assign(row, { x: null, y: null });
  }
  const tagOnlyWorld = await createWorld(projection, tagOnly);
  const standing = tagOnlyWorld.markers.find((entry) => entry.id === base.subject.id);
  assert.equal(standing.source, "TAGGED");
  assert.equal(standing.biome_id, base.biome_id);
  assert.equal(standing.placed_by, base.placed_by_actor);
  assert.deepEqual([standing.created_at, standing.admitted_at], [base.created_at, base.admitted_at]);
  assert.deepEqual(standing.tags.map((tag) => tag.biome_id), [base.biome_id]);
  const anchor = tagOnlyWorld.biomes.find((entry) => entry.biome_id === base.biome_id).anchor;
  assert.ok(Math.hypot(standing.x - anchor.x, standing.y - anchor.y) <= tagOnlyWorld.world.biome_radius,
    "a tagged record stands inside its territory");
  assert.deepEqual(await createWorld(projection, tagOnly), tagOnlyWorld, "a tagged spot is deterministic");
  // With no tag at all it is still a buoy.
  const untagged = JSON.parse(JSON.stringify(mapExport));
  untagged.placements = untagged.placements.filter((row) => row.subject.id !== base.subject.id);
  const buoy = (await createWorld(projection, untagged)).markers.find((entry) => entry.id === base.subject.id);
  assert.equal(buoy.source, "BUOY");
  assert.equal(buoy.biome_id, null);
  assert.equal(buoy.created_at, null);
  // Engine 1.4.0: with nothing charted every buoy stands on the Plaza, clear
  // of the first territory, rather than in a ring through it.
  const uncharted = await createWorld(projection, { ...mapExport, placements: [] });
  const first = uncharted.biomes[0].anchor;
  for (const entry of uncharted.markers) {
    assert.equal(entry.source, "BUOY");
    assert.ok(Math.hypot(entry.x, entry.y) <= 88.5, "an uncharted buoy stands on the Plaza");
    assert.ok(Math.hypot(entry.x - first.x, entry.y - first.y) > uncharted.world.biome_radius, "an uncharted buoy is outside every territory");
  }
  for (const entry of world.biomes) assert.match(entry.created_at, /Z$/, "biomes keep their ledger times");
}
await reject("integers or both null", (clone) => { clone.placements[0].x = null; });
await reject("invalid biome timestamp", (clone) => { delete clone.biomes[0].created_at; });
await reject("invalid placement sequence or timestamp", (clone) => { clone.placements[0].admitted_at = "yesterday"; });

const scratch = await mkdtemp(resolve(tmpdir(), "pvfast-map-"));
try {
  // The checked-in compiled artifact is exactly what this source rebuilds.
  const checked = await readFile(resolve(DEMO_ROOT, "site-world.json"), "utf8");
  assert.equal(first, checked, "demo world.json is byte-identical to a rebuild");
} finally {
  await rm(scratch, { recursive: true, force: true });
}

process.stdout.write("map compiler tests: ok\n");
