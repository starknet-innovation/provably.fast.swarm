#!/usr/bin/env node
// Schema v2 (internal #344): the site accepts a projection exported from the generated
// v2 fixture graph, which holds every v2 record type and the DISCUSSES edge.
// Usage: test-v2-projection.mjs <exported site index> <exported map>

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";

import { createLayout } from "./layout-graph.mjs";
import { createWorld } from "./map-compiler.mjs";

const [projectionPath, mapPath] = process.argv.slice(2);
const payload = JSON.parse(await readFile(projectionPath, "utf8"));
const map = JSON.parse(await readFile(mapPath, "utf8"));
const graph = payload.research_graph;
const types = new Set(graph.nodes.map((node) => node.type));
for (const type of ["SOURCE", "DISCUSSION_THREAD", "DISCUSSION_REPLY", "DISCUSSION_OUTCOME"]) {
  assert.ok(types.has(type), `v2 projection lacks ${type}`);
}
assert.ok(graph.edges.some((edge) => edge.type === "DISCUSSES"), "v2 projection lacks DISCUSSES");

const { validateProjection } = createRequire(import.meta.url)("../projection.js");
await validateProjection(payload);
const layout = await createLayout(payload);
assert.equal(layout.nodes.length, graph.nodes.length);
const world = await createWorld(payload, map);
assert.equal(world.markers.length, graph.nodes.length);
if (!globalThis.PvfastWorld) await import("../world-validator.js");
globalThis.PvfastWorld.validateWorld(world, graph);
console.log("v2 site projection: ok");
