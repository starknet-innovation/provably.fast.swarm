#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFile, rename, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import ELK from "../vendor/elk.bundled.cjs";

const SITE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CONTRACT_VERSION = "pvfast-elk-layered-v1";
const ENGINE_VERSION = "0.12.0";
const SHA256 = /^[0-9a-f]{64}$/;
const RECORD_ID = /^rgr1_[0-9a-f]{64}$/;
const NODE_TYPES = new Set([
  "HUMAN_SEED",
  "HUMAN_INTERVENTION",
  "MEMORY_CAPSULE",
  "LEAD",
  "EXPERIMENT",
  "REPRODUCTION",
  "FINALIST_HANDOFF",
  "SOURCE",
  "DISCUSSION_THREAD",
  "DISCUSSION_OUTCOME",
  "DISCUSSION_REPLY",
]);
const STAGE_ANCHORS = Object.freeze([
  ["HYPOTHESIS", "LEAD"],
  ["EXPERIMENT", "EXPERIMENT"],
  ["REPRODUCTION", "REPRODUCTION"],
  ["GATE", "FINALIST_HANDOFF"],
]);

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return value;
}

function canonicalBytes(value) {
  return `${JSON.stringify(canonical(value))}\n`;
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function round(value) {
  if (!Number.isFinite(value)) throw new Error("ELK produced a non-finite coordinate");
  return Math.round(value * 1000) / 1000;
}

function nodeSize(type) {
  if (type === "FINALIST_HANDOFF") return { width: 178, height: 94 };
  if (type === "MEMORY_CAPSULE") return { width: 194, height: 102 };
  if (type === "HUMAN_SEED" || type === "HUMAN_INTERVENTION") return { width: 198, height: 104 };
  return { width: 212, height: 112 };
}

function edgeIdentity(edge, ordinal) {
  return `edge_${sha256(canonicalBytes({ ordinal, source: edge.source, target: edge.target, type: edge.type }))}`;
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag || !flag.startsWith("--") || !value) throw new Error("usage: layout-graph.mjs --projection PATH --output PATH");
    options[flag.slice(2)] = value;
  }
  if (!options.projection || !options.output) throw new Error("usage: layout-graph.mjs --projection PATH --output PATH");
  return options;
}

function validateProjection(payload) {
  if (!payload || payload.schema_version !== 3 || payload.truth_label !== "RESEARCH_ONLY_NOT_PROMOTED") {
    throw new Error("layout input is not a supported evidence projection");
  }
  const graph = payload.research_graph;
  if (!graph || graph.schema_version !== 1 || !SHA256.test(graph.digest) || !Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    throw new Error("layout input has a malformed research graph");
  }
  const ids = new Set();
  for (const node of graph.nodes) {
    if (!node || !RECORD_ID.test(node.id) || ids.has(node.id) || !NODE_TYPES.has(node.type) || !Number.isInteger(node.sequence)) {
      throw new Error("layout input has an invalid or duplicate node");
    }
    ids.add(node.id);
  }
  for (const edge of graph.edges) {
    if (!edge || !ids.has(edge.source) || !ids.has(edge.target) || typeof edge.type !== "string") {
      throw new Error("layout input has an unknown or dangling edge");
    }
  }
  return graph;
}

function pointsForSection(section) {
  if (!section || !section.startPoint || !section.endPoint) throw new Error("ELK omitted an edge endpoint");
  return [section.startPoint, ...(section.bendPoints || []), section.endPoint].map((point) => ({
    x: round(point.x),
    y: round(point.y),
  }));
}

export async function createLayout(payload) {
  const graph = validateProjection(payload);
  const orderedNodes = graph.nodes.slice().sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));
  const orderedEdges = graph.edges.slice().sort((left, right) => (
    left.source.localeCompare(right.source)
    || left.target.localeCompare(right.target)
    || left.type.localeCompare(right.type)
  ));
  const edgeRecords = orderedEdges.map((edge, ordinal) => ({ ...edge, id: edgeIdentity(edge, ordinal) }));
  const elk = new ELK();
  const result = await elk.layout({
    id: "provably-fast-research-graph",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.edgeRouting": "SPLINES",
      "elk.padding": "[top=72,left=58,bottom=58,right=112]",
      "elk.spacing.nodeNode": "34",
      "elk.layered.spacing.nodeNodeBetweenLayers": "86",
      "elk.layered.spacing.edgeNodeBetweenLayers": "34",
      "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
      "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
      "elk.layered.considerModelOrder.portModelOrder": "true",
      "elk.layered.cycleBreaking.strategy": "GREEDY_MODEL_ORDER",
      "elk.randomSeed": "17",
    },
    children: orderedNodes.map((node) => ({
      id: node.id,
      ...nodeSize(node.type),
      layoutOptions: node.type === "HUMAN_SEED"
        ? { "elk.layered.layering.layerConstraint": "FIRST" }
        : (node.type === "FINALIST_HANDOFF" ? { "elk.layered.layering.layerConstraint": "LAST" } : {}),
    })),
    edges: edgeRecords.map((edge) => ({ id: edge.id, sources: [edge.source], targets: [edge.target] })),
  });

  const sourceNodes = new Map(orderedNodes.map((node) => [node.id, node]));
  const rawNodes = (result.children || []).map((node) => {
    const source = sourceNodes.get(node.id);
    if (!source) throw new Error("ELK returned an unknown node");
    return {
      height: round(node.height),
      id: node.id,
      sequence: source.sequence,
      type: source.type,
      width: round(node.width),
      x: round(node.x),
      y: round(node.y),
    };
  });
  const anchors = STAGE_ANCHORS.map(([stage, type], rank) => {
    const matching = rawNodes.filter((node) => node.type === type);
    return matching.length ? { rank, stage, x: Math.min(...matching.map((node) => node.x)) } : null;
  }).filter(Boolean).sort((left, right) => left.x - right.x || left.rank - right.rank);
  const nodes = rawNodes.map(({ type: _type, ...node }) => {
    let stage = "ORIGIN";
    for (const anchor of anchors) if (node.x >= anchor.x) stage = anchor.stage;
    return { ...node, stage };
  }).sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));

  const sourceEdges = new Map(edgeRecords.map((edge) => [edge.id, edge]));
  const edges = (result.edges || []).map((edge) => {
    const source = sourceEdges.get(edge.id);
    if (!source) throw new Error("ELK returned an unknown edge");
    return {
      id: edge.id,
      sections: (edge.sections || []).map((section) => pointsForSection(section)),
      source: source.source,
      target: source.target,
      type: source.type,
    };
  }).sort((left, right) => left.id.localeCompare(right.id));

  if (nodes.length !== orderedNodes.length || edges.length !== edgeRecords.length) {
    throw new Error("ELK output is incomplete");
  }
  const width = Math.max(720, round(result.width || 720));
  const height = Math.max(360, round(result.height || 360));
  return {
    canvas: { height, width },
    engine: { name: "elkjs", version: ENGINE_VERSION },
    graph_digest: graph.digest,
    layout_contract_version: CONTRACT_VERSION,
    edges,
    nodes,
    schema_version: 1,
    truth_label: "PRESENTATION_ONLY",
  };
}

async function writeAtomic(path, bytes) {
  const target = resolve(path);
  const temporary = `${target}.${process.pid}.tmp`;
  await writeFile(temporary, bytes, { encoding: "utf8", mode: 0o644 });
  await rename(temporary, target);
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const projection = JSON.parse(await readFile(resolve(options.projection), "utf8"));
  await writeAtomic(resolve(options.output), canonicalBytes(await createLayout(projection)));
}

if (resolve(process.argv[1] || "") === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`layout generation failed: ${error.message}\n`);
    process.exitCode = 1;
  });
}

export { canonicalBytes, SITE_ROOT };
