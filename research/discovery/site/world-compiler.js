"use strict";

/* Deterministic research-map layout: graph projection + world ledger export
 * -> world. Same inputs always produce byte-identical output. Shared by the
 * map-compiler CLI (data/world.json) and the page, which builds a live
 * challenge's world (internal #461) from the platform's routes. Presentation geometry
 * only: it never computes a verdict, never widens evidence, and never binds
 * marker state to anything the projection does not already carry.
 */

(function exposeWorldCompiler(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastWorldCompiler = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
const CONTRACT_VERSION = "pvfast-world-v1";
// 1.2.0 (internal #350): a record may carry several biome tags, each one ledger
// placement keyed by (subject, biome); markers list them, and biomes, markers
// and tags keep the ledger's created_at and admitted_at for the time-lapse.
// 1.3.0: a record with tags but no position stands TAGGED in its first tag's
// territory, at a spot derived from its id; only an untagged record is a buoy.
// 1.4.0: a buoy beside a charted parent rings it; every other buoy stands on
// the Plaza, clear of the first territory; no marker stands below the sea.
const ENGINE = { name: "pvfast-map-compiler", version: "1.4.0" };
// Who declared a territory or placed a record: rendered beside it, so a
// curator's placement never reads as the record author's self-report.
const ACTOR_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const BIOME_ID = /^bim1_[0-9a-f]{64}$/;
const RECORD_ID = /^rgr1_[0-9a-f]{64}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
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
const TRUTH_LABEL = "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY";
const WORLD_RADIUS = 2048;
const BIOME_RADIUS = 96;
const BIOME_CELLS = 32;
// Buoys with no charted parent stand inside the Plaza disc (radius ~100 in
// the renderer), clear of the first anchor's territory, which starts at 104.
const PLAZA_RADIUS = 88;
const MAX_ACTIVE_BIOMES = 64;
// Retained claims the sunflower packing fits: 200 * sqrt(95) is the last
// anchor radius inside WORLD_RADIUS - BIOME_RADIUS.
// ponytail: fixed ceiling, widen the world or reuse retired anchors past 95.
const MAX_WORLD_BIOMES = 95;
const FORBIDDEN_NAME_TERMS = new Set([
  "promoted", "promotion", "verified", "official", "evaluator", "security",
  "calibrated", "approved", "released", "speedup", "infrastructure_failed",
  "research_only",
]);
// Marker altitude offsets are fixed per record type so the vertical axis stays
// an evidence function, never an agent opinion.
const MARKER_OFFSETS = {
  HUMAN_SEED: 24,
  HUMAN_INTERVENTION: 10,
  LEAD: 8,
  EXPERIMENT: 12,
  REPRODUCTION: 20,
  MEMORY_CAPSULE: 40,
  FINALIST_HANDOFF: 28,
  SOURCE: 32,
  DISCUSSION_THREAD: 4,
  DISCUSSION_OUTCOME: 6,
  DISCUSSION_REPLY: 2,
};
const EVIDENCE_WEIGHTS = { supports: 4, reproduces: 6, refutes: -6 };
const HEIGHT_CLAMP = [-32, 224];


// Synchronous SHA-256 over a string's UTF-8 bytes, so the same layout runs in
// Node and in the browser, where crypto.subtle is async only.
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
function sha256Bytes(text) {
  const data = new TextEncoder().encode(text);
  const blocks = Math.ceil((data.length + 9) / 64);
  const bytes = new Uint8Array(blocks * 64);
  bytes.set(data);
  bytes[data.length] = 0x80;
  const view = new DataView(bytes.buffer);
  view.setUint32(bytes.length - 8, Math.floor(data.length / 0x20000000));
  view.setUint32(bytes.length - 4, (data.length * 8) >>> 0);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < blocks; block += 1) {
    for (let t = 0; t < 16; t += 1) w[t] = view.getUint32(block * 64 + t * 4);
    for (let t = 16; t < 64; t += 1) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let t = 0; t < 64; t += 1) {
      const t1 = k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t];
      const t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) outView.setUint32(i * 4, h[i]);
  return out;
}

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
  return Array.from(sha256Bytes(value), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function round(value) {
  if (!Number.isFinite(value)) throw new Error("map compiler produced a non-finite value");
  return Math.round(value * 1000) / 1000;
}

function quantize(value) {
  return Math.round(value * 2) / 2;
}


function validateProjection(payload) {
  if (!payload || payload.schema_version !== 3 || payload.truth_label !== "RESEARCH_ONLY_NOT_PROMOTED") {
    throw new Error("map input is not a supported evidence projection");
  }
  const graph = payload.research_graph;
  if (!graph || graph.schema_version !== 1 || !SHA256.test(graph.digest) || !Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    throw new Error("map input has a malformed research graph");
  }
  const ids = new Set();
  for (const node of graph.nodes) {
    if (!node || !RECORD_ID.test(node.id) || ids.has(node.id) || !NODE_TYPES.has(node.type) || !Number.isInteger(node.sequence)) {
      throw new Error("map input has an invalid or duplicate node");
    }
    ids.add(node.id);
  }
  for (const edge of graph.edges) {
    if (!edge || !ids.has(edge.source) || !ids.has(edge.target) || typeof edge.type !== "string") {
      throw new Error("map input has an unknown or dangling edge");
    }
  }
  return graph;
}

function validateMapExport(mapExport, graph) {
  if (!mapExport || mapExport.schema_version !== 1 || mapExport.truth_label !== TRUTH_LABEL) {
    throw new Error("map export is not a supported world ledger export");
  }
  if (mapExport.graph_digest !== graph.digest) {
    throw new Error("map export belongs to another projection");
  }
  if (!SHA256.test(mapExport.map_digest || "")) {
    throw new Error("map export digest is malformed");
  }
  if (!Array.isArray(mapExport.biomes)) throw new Error("map export has a malformed biome list");
  if (mapExport.biomes.length > MAX_WORLD_BIOMES) {
    throw new Error("map export exceeds the retained biome cap");
  }
  const biomes = new Map();
  for (const biome of mapExport.biomes) {
    if (!biome || !BIOME_ID.test(biome.biome_id) || biomes.has(biome.biome_id)) {
      throw new Error("map export has an invalid or duplicate biome");
    }
    if (typeof biome.name !== "string" || biome.name.length === 0 || biome.name.length > 48) {
      throw new Error("map export has an invalid biome name");
    }
    const normalized = biome.name.normalize("NFKC").toLowerCase();
    for (const term of FORBIDDEN_NAME_TERMS) {
      if (normalized.includes(term)) throw new Error(`biome name carries forbidden vocabulary: ${term}`);
    }
    if (biome.status !== "ACTIVE" && biome.status !== "RETIRED") {
      throw new Error("map export has an invalid biome status");
    }
    if (typeof biome.declared_by_actor !== "string" || !ACTOR_ID.test(biome.declared_by_actor)) {
      throw new Error("map export has an invalid biome declarer");
    }
    if (!TIMESTAMP.test(biome.created_at || "") || !TIMESTAMP.test(biome.admitted_at || "")) {
      throw new Error("map export has an invalid biome timestamp");
    }
    biomes.set(biome.biome_id, biome);
  }
  const active = [...biomes.values()].filter((biome) => biome.status === "ACTIVE");
  if (active.length > MAX_ACTIVE_BIOMES) throw new Error("map export exceeds the active biome cap");
  const seenNames = new Set();
  for (const biome of biomes.values()) {
    const normalized = biome.name.normalize("NFKC").toLowerCase().split(/\s+/).join(" ");
    if (seenNames.has(normalized)) throw new Error("map export has a duplicate biome name");
    seenNames.add(normalized);
  }
  if (!Array.isArray(mapExport.placements) || mapExport.placements.length > 10_000) {
    throw new Error("map export has a malformed placement list");
  }
  const graphIds = new Set(graph.nodes.map((node) => node.id));
  const placements = [];
  const keys = new Set();
  for (const placement of mapExport.placements) {
    if (!placement || !placement.subject || typeof placement.subject.kind !== "string") {
      throw new Error("map export has a malformed placement");
    }
    const kind = placement.subject.kind;
    if (kind !== "RECORD" && kind !== "THREAD") throw new Error("map export has an invalid placement subject");
    const subjectId = placement.subject.id;
    if (kind === "RECORD" ? !RECORD_ID.test(subjectId) : typeof subjectId !== "string" || !subjectId || subjectId.length > 128) {
      throw new Error("map export has an invalid placement subject id");
    }
    if (kind === "RECORD" && !graphIds.has(subjectId)) {
      throw new Error("placement targets an unknown graph record");
    }
    if (!biomes.has(placement.biome_id)) throw new Error("placement targets an unknown biome");
    if (typeof placement.placed_by_actor !== "string" || !ACTOR_ID.test(placement.placed_by_actor)) {
      throw new Error("placement has an invalid placer");
    }
    // Retirement stops new placements at the ledger; it does not erase the
    // ones admitted before it. A retired territory still renders, dimmed,
    // with the records that were placed in it.
    // Both null is a tag without a position (internal #350).
    if (!(placement.x === null && placement.y === null)) {
      if (!Number.isInteger(placement.x) || !Number.isInteger(placement.y)) {
        throw new Error("placement coordinates must be integers or both null");
      }
      if (placement.x < 0 || placement.x > 255 || placement.y < 0 || placement.y > 255) {
        throw new Error("placement coordinates are out of range");
      }
    }
    if (!Number.isInteger(placement.sequence)
        || !TIMESTAMP.test(placement.created_at || "") || !TIMESTAMP.test(placement.admitted_at || "")) {
      throw new Error("map export has an invalid placement sequence or timestamp");
    }
    // One active placement per (subject, biome): each is one tag.
    const key = `${kind}\u0000${subjectId}\u0000${placement.biome_id}`;
    if (keys.has(key)) throw new Error("map export has duplicate active placements");
    keys.add(key);
    placements.push(placement);
  }
  return { biomes, placements };
}

// Golden-angle sunflower packing, ordered by biome admission sequence. With
// the 64-biome cap the outermost anchor sits at radius 1600, inside the
// world, and consecutive anchors stay ~200 units apart so 96-unit territory
// discs never collide.
function biomeAnchor(sequence) {
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  const radius = 200 * Math.sqrt(sequence);
  const angle = sequence * goldenAngle;
  return {
    x: round(radius * Math.cos(angle)),
    y: round(radius * Math.sin(angle)),
  };
}

// Deterministic spiral around a shared cell, seeded by the record and bounded
// at two cells so an offset marker never leaves its own territory.
function collisionOffset(recordId, rank) {
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  const angle = hashUnit("collision", recordId) * Math.PI * 2 + rank * goldenAngle;
  const radius = Math.min(2, 0.7 * rank);
  return { x: radius * Math.cos(angle), y: radius * Math.sin(angle) };
}

// Where a tagged record with no position stands: a ledger-style cell inside
// the territory disc, seeded by the record so it never moves between builds.
function taggedCell(recordId) {
  const angle = hashUnit("tagged-angle", recordId) * Math.PI * 2;
  const radius = Math.sqrt(hashUnit("tagged-radius", recordId)) * (BIOME_RADIUS - 16);
  return { x: Math.round(128 + radius * Math.cos(angle)), y: Math.round(128 + radius * Math.sin(angle)) };
}

function biomeHue(biomeId) {
  return sha256Bytes(biomeId)[0] % 12;
}

function hashUnit(...parts) {
  const material = parts.join("\u0000");
  return sha256Bytes(material)[0] / 255;
}

function baseTerrain(biomeId) {
  const heights = new Array((BIOME_CELLS + 1) * (BIOME_CELLS + 1));
  for (let j = 0; j <= BIOME_CELLS; j += 1) {
    for (let i = 0; i <= BIOME_CELLS; i += 1) {
      heights[j * (BIOME_CELLS + 1) + i] = quantize(hashUnit("terrain", biomeId, i, j) * 24);
    }
  }
  return heights;
}

function evidenceState(graph, attempts) {
  // Retained outcome per record, only from projection-carried evidence.
  const states = new Map();
  for (const node of graph.nodes) {
    if (node.type !== "EXPERIMENT" && node.type !== "REPRODUCTION") continue;
    const payload = node.payload;
    const attemptId = payload && typeof payload === "object" ? payload.attempt_id : null;
    const result = attemptId ? attempts.get(attemptId) : null;
    const status = result && typeof result === "object" ? result.status : null;
    const support = graph.edges.some((edge) => edge.target === node.id && edge.type === "SUPPORTS");
    const refute = graph.edges.some((edge) => edge.target === node.id && edge.type === "REFUTES");
    states.set(node.id, { status, support, refute });
  }
  return states;
}

function terrainHeights(base, modulation) {
  return base.map((height) => {
    const next = Math.min(HEIGHT_CLAMP[1], Math.max(HEIGHT_CLAMP[0], height + modulation));
    return quantize(next);
  });
}

function sampleHeight(heights, localX, localY) {
  const clamp = (value) => Math.min(BIOME_CELLS, Math.max(0, value));
  const x = clamp(Math.round((localX / 256) * BIOME_CELLS));
  const y = clamp(Math.round((localY / 256) * BIOME_CELLS));
  return heights[y * (BIOME_CELLS + 1) + x];
}

async function createWorld(payload, mapExport) {
  const graph = validateProjection(payload);
  const { biomes, placements } = validateMapExport(mapExport, graph);
  const attempts = new Map(
    (Array.isArray(payload.attempts) ? payload.attempts : [])
      .filter((attempt) => attempt && typeof attempt.attempt_id === "string")
      .map((attempt) => [attempt.attempt_id, attempt]),
  );
  const states = evidenceState(graph, attempts);

  const orderedBiomes = [...biomes.values()].sort(
    (left, right) => left.sequence - right.sequence || left.biome_id.localeCompare(right.biome_id),
  );
  const anchorByBiome = new Map();
  const biomeOut = [];
  const modulationByBiome = new Map();
  for (const biome of orderedBiomes) {
    const placedInBiome = placements.filter((row) => row.biome_id === biome.biome_id);
    let modulation = 0;
    for (const placement of placedInBiome) {
      if (placement.subject.kind !== "RECORD") continue;
      const state = states.get(placement.subject.id);
      if (!state) continue;
      if (state.support) modulation += EVIDENCE_WEIGHTS.supports;
      if (state.refute) modulation += EVIDENCE_WEIGHTS.refutes;
      if (state.status === "RESEARCH_CANDIDATE") modulation += EVIDENCE_WEIGHTS.reproduces;
    }
    modulation = Math.min(48, Math.max(-48, modulation));
    modulationByBiome.set(biome.biome_id, modulation);
  }
  for (const [index, biome] of orderedBiomes.entries()) {
    const anchor = biomeAnchor(index + 1);
    if (Math.hypot(anchor.x, anchor.y) > WORLD_RADIUS - BIOME_RADIUS) {
      throw new Error("biome anchor escaped the world radius");
    }
    anchorByBiome.set(biome.biome_id, anchor);
    biomeOut.push({
      anchor,
      biome_id: biome.biome_id,
      declared_by: biome.declared_by_actor,
      hue: biomeHue(biome.biome_id),
      modulation: modulationByBiome.get(biome.biome_id),
      name: biome.name,
      sequence: biome.sequence,
      status: biome.status,
      summary: biome.summary,
      created_at: biome.created_at,
      admitted_at: biome.admitted_at,
      terrain: terrainHeights(baseTerrain(biome.biome_id), modulationByBiome.get(biome.biome_id)),
    });
  }

  const heightsByBiome = new Map(biomeOut.map((entry) => [entry.biome_id, entry.terrain]));
  const markerByRecord = new Map();
  // Two placements may share a cell. The ledger coordinate stays the semantic
  // point; the rendered marker spirals off it, deterministically and within
  // two cells, so no agent can bury another agent's marker.
  const occupancy = new Map();
  const markers = [];
  const parentEdges = new Map();
  for (const edge of graph.edges) {
    const list = parentEdges.get(edge.target) || [];
    list.push(edge.source);
    parentEdges.set(edge.target, list);
  }
  // A record's tags are all its placements; its marker stands at the latest
  // one that has a position. A record tagged only stands TAGGED in its earliest
  // tag's territory; a record not tagged at all is a buoy.
  const tagsBySubject = new Map();
  for (const placement of placements) {
    const key = `${placement.subject.kind}\u0000${placement.subject.id}`;
    tagsBySubject.set(key, [...(tagsBySubject.get(key) || []), placement]);
  }
  const positioned = (key) => (tagsBySubject.get(key) || [])
    .filter((row) => row.x !== null)
    .reduce((latest, row) => (latest === null || row.sequence > latest.sequence ? row : latest), null);
  const orderedNodes = graph.nodes.slice().sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id));
  for (const node of orderedNodes) {
    const tagRows = tagsBySubject.get(`RECORD\u0000${node.id}`) || [];
    const firstTag = tagRows.reduce((first, row) => (first === null || row.sequence < first.sequence ? row : first), null);
    const placement = positioned(`RECORD\u0000${node.id}`)
      || (firstTag && { ...firstTag, ...taggedCell(node.id), elevation_note: null, tagged: true });
    const tags = tagRows
      .map((row) => ({ admitted_at: row.admitted_at, biome_id: row.biome_id,
        created_at: row.created_at, placed_by: row.placed_by_actor }))
      .sort((left, right) => left.biome_id.localeCompare(right.biome_id));
    const state = states.get(node.id);
    let position = null;
    let biomeId = null;
    let source = "BUOY";
    if (placement) {
      const anchor = anchorByBiome.get(placement.biome_id);
      const cell = `${placement.biome_id}\u0000${placement.x}\u0000${placement.y}`;
      const rank = occupancy.get(cell) || 0;
      occupancy.set(cell, rank + 1);
      const spiral = rank === 0 ? { x: 0, y: 0 } : collisionOffset(node.id, rank);
      position = {
        x: round(anchor.x + placement.x - 128 + spiral.x),
        y: round(anchor.y + placement.y - 128 + spiral.y),
      };
      biomeId = placement.biome_id;
      source = placement.tagged ? "TAGGED" : "PLACED";
    } else {
      // Beside its first charted parent; a buoy whose parents are all buoys
      // stays on the Plaza, so uncharted chains never drift onto a territory.
      const parents = parentEdges.get(node.id) || [];
      const placedParent = parents.map((id) => markerByRecord.get(id)).find((m) => m && m.source !== "BUOY") || null;
      const [centre, inner, outer, tag] = placedParent
        ? [placedParent, 10, 24, "buoy"]
        : [{ x: 0, y: 0 }, 0, PLAZA_RADIUS, "plaza"];
      const angle = hashUnit(`${tag}-angle`, node.id) * Math.PI * 2;
      const radius = inner + Math.sqrt(hashUnit(`${tag}-radius`, node.id)) * (outer - inner);
      position = { x: round(centre.x + radius * Math.cos(angle)), y: round(centre.y + radius * Math.sin(angle)) };
    }
    const terrain = placement ? sampleHeight(heightsByBiome.get(biomeId), placement.x, placement.y) : 0;
    const marker = {
      admitted_at: placement ? placement.admitted_at : null,
      biome_id: biomeId,
      created_at: placement ? placement.created_at : null,
      elevation_note: placement && placement.elevation_note ? placement.elevation_note : null,
      id: node.id,
      kind: node.type,
      placed_by: placement ? placement.placed_by_actor : null,
      sequence: node.sequence,
      source,
      status: state && state.status ? state.status : null,
      tags,
      x: position.x,
      y: position.y,
      z: quantize(Math.max(0, terrain) + MARKER_OFFSETS[node.type]),
    };
    markerByRecord.set(node.id, marker);
    markers.push(marker);
  }

  const campfires = [];
  for (const [key] of tagsBySubject) {
    const placement = key.startsWith("THREAD\u0000") ? positioned(key) : null;
    if (!placement) continue;
    const anchor = anchorByBiome.get(placement.biome_id);
    campfires.push({
      biome_id: placement.biome_id,
      id: placement.subject.id,
      x: round(anchor.x + placement.x - 128),
      y: round(anchor.y + placement.y - 128),
    });
  }
  campfires.sort((left, right) => left.id.localeCompare(right.id));

  const edges = graph.edges.slice().sort((left, right) => (
    left.source.localeCompare(right.source)
    || left.target.localeCompare(right.target)
    || left.type.localeCompare(right.type)
  )).map((edge) => ({ source: edge.source, target: edge.target, type: edge.type }));

  const body = {
    biomes: biomeOut.sort((left, right) => left.sequence - right.sequence || left.biome_id.localeCompare(right.biome_id)),
    campfires,
    edges,
    engine: ENGINE,
    graph_digest: graph.digest,
    map_digest: mapExport.map_digest,
    markers: markers.sort((left, right) => left.sequence - right.sequence || left.id.localeCompare(right.id)),
    schema_version: 1,
    truth_label: TRUTH_LABEL,
    world: {
      biome_cells: BIOME_CELLS,
      biome_radius: BIOME_RADIUS,
      contract_version: CONTRACT_VERSION,
      radius: WORLD_RADIUS,
    },
  };
  return { ...body, world_digest: sha256(canonicalBytes(body)) };
}


return { createWorld, canonicalBytes, sha256 };
});
