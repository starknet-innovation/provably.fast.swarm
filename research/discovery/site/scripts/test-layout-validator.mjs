#!/usr/bin/env node

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", { value: webcrypto });
await import("../layout.js");
const validator = globalThis.PvfastLayout;
const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const layoutPath = resolve(scriptDirectory, "../data/layout.json");
const projectionPath = resolve(scriptDirectory, "../data/index.json");
const layoutBytes = await readFile(layoutPath);
const projection = JSON.parse(await readFile(projectionPath, "utf8"));
const clone = (value) => structuredClone(value);

const productionLayout = await validator.verifyLayoutBytes(layoutBytes);
assert.deepEqual(validator.validateLayout(productionLayout, projection.research_graph), productionLayout);

const wrongBytes = Buffer.from(layoutBytes);
wrongBytes[0] ^= 1;
await assert.rejects(validator.verifyLayoutBytes(wrongBytes), /layout identity mismatch/);

const demoProjection = JSON.parse(await readFile(resolve(scriptDirectory, "../../artifacts/demo/site-index.json"), "utf8"));
const graph = demoProjection.research_graph;
const layout = JSON.parse(await readFile(resolve(scriptDirectory, "../../artifacts/demo/site-layout.json"), "utf8"));
assert.deepEqual(validator.validateLayout(layout, graph), layout);

const staleGraph = clone(graph);
staleGraph.digest = "0".repeat(64);
assert.throws(() => validator.validateLayout(layout, staleGraph), /another projection/);

const staleEngine = clone(layout);
staleEngine.engine.version = "0.11.0";
assert.throws(() => validator.validateLayout(staleEngine, graph), /layout engine/);

const staleContract = clone(layout);
staleContract.layout_contract_version = "pvfast-elk-layered-v0";
assert.throws(() => validator.validateLayout(staleContract, graph), /layout contract/);

const missingNode = clone(layout);
missingNode.nodes.pop();
assert.throws(() => validator.validateLayout(missingNode, graph), /omits a research node/);

const duplicateNode = clone(layout);
duplicateNode.nodes[1].id = duplicateNode.nodes[0].id;
assert.throws(() => validator.validateLayout(duplicateNode, graph), /unknown or duplicate node/);

const nonFiniteNode = clone(layout);
nonFiniteNode.nodes[0].x = Number.NaN;
assert.throws(() => validator.validateLayout(nonFiniteNode, graph), /non-finite node box/);

const danglingEdge = clone(layout);
danglingEdge.edges[0].target = `rgr1_${"0".repeat(64)}`;
assert.throws(() => validator.validateLayout(danglingEdge, graph), /unknown or dangling edge/);

const contradictoryEdge = clone(layout);
contradictoryEdge.edges[0].type = "SUPPORTS";
assert.throws(() => validator.validateLayout(contradictoryEdge, graph), /edge set contradicts/);

const badPoint = clone(layout);
badPoint.edges[0].sections[0][0].x = layout.canvas.width + 100;
assert.throws(() => validator.validateLayout(badPoint, graph), /outside its canvas/);

process.stdout.write("graph layout validation: ok\n");
