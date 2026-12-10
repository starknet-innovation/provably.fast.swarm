"use strict";

// Validator for the compiled research world. The browser verifies the exact
// pinned bytes of data/world.json and re-checks every binding the renderer
// relies on: world/graph pairing, marker-to-node multiset equality, biome
// bounds, and quantized coordinates. This is render safety, not evidence: the
// world carries no verdict the projection does not already provide.

(function exposeWorldValidator(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastWorld = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  const expectedWorldDigest = "6cf1d90232e0f209cba57f0defbbc717d804df142c5a456167774dd18db62138";
  const contractVersion = "pvfast-world-v1";
  const truthLabel = "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY";
  const engine = { name: "pvfast-map-compiler", version: "1.4.0" };
  const actorPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
  const sha256Pattern = /^[0-9a-f]{64}$/;
  const biomePattern = /^bim1_[0-9a-f]{64}$/;
  const recordPattern = /^rgr1_[0-9a-f]{64}$/;
  const timestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
  const timestamp = (value) => typeof value === "string" && timestampPattern.test(value);
  const markerKinds = new Set([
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
  const edgeTypes = new Set([
    "DERIVED_FROM", "TESTS", "SUPPORTS", "REFUTES", "REPRODUCES", "COMBINES", "INFORMED_BY", "DISCUSSES",
  ]);

  const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const finite = (value) => typeof value === "number" && Number.isFinite(value);
  const quantized = (value) => Math.round(value * 2) === value * 2;

  async function sha256Hex(value) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("SHA-256 is unavailable in this browser");
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  async function verifyWorldBytes(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (await sha256Hex(view) !== expectedWorldDigest) throw new Error("world identity mismatch");
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(view));
    } catch (_error) {
      throw new Error("world is not canonical JSON");
    }
  }

  function edgeKey(edge) {
    return `${edge.source}\u0000${edge.target}\u0000${edge.type}`;
  }

  function multiset(values) {
    const counts = new Map();
    for (const value of values) counts.set(value, (counts.get(value) || 0) + 1);
    return counts;
  }

  function sameMultiset(left, right) {
    if (left.size !== right.size) return false;
    for (const [key, count] of left) if (right.get(key) !== count) return false;
    return true;
  }

  function validateWorld(world, graph) {
    if (!isObject(world) || world.schema_version !== 1 || world.truth_label !== truthLabel) {
      throw new Error("unsupported research world");
    }
    if (!isObject(graph) || !sha256Pattern.test(graph.digest) || world.graph_digest !== graph.digest) {
      throw new Error("world belongs to another projection");
    }
    if (!sha256Pattern.test(world.world_digest)) {
      throw new Error("world digest is malformed");
    }
    if (!isObject(world.world) || world.world.contract_version !== contractVersion) {
      throw new Error("unsupported world contract");
    }
    if (!isObject(world.engine) || world.engine.name !== engine.name || world.engine.version !== engine.version) {
      throw new Error("unsupported world engine");
    }
    const bounds = world.world;
    if (
      !Number.isInteger(bounds.radius) || bounds.radius < 256 || bounds.radius > 4096
      || !Number.isInteger(bounds.biome_radius) || bounds.biome_radius < 16 || bounds.biome_radius > 512
      || !Number.isInteger(bounds.biome_cells) || bounds.biome_cells < 4 || bounds.biome_cells > 128
    ) {
      throw new Error("world bounds are out of contract");
    }
    // 64 is the ledger's ACTIVE cap; a world also carries the retired claims,
    // bounded by what the compiler's anchor packing fits.
    if (!Array.isArray(world.biomes) || world.biomes.length > 95) {
      throw new Error("world has a malformed biome list");
    }
    if (world.biomes.filter((biome) => biome && biome.status === "ACTIVE").length > 64) {
      throw new Error("world exceeds the active biome cap");
    }
    const biomeIds = new Set();
    const cellCount = (bounds.biome_cells + 1) * (bounds.biome_cells + 1);
    for (const biome of world.biomes) {
      if (!isObject(biome) || !biomePattern.test(biome.biome_id) || biomeIds.has(biome.biome_id)) {
        throw new Error("world contains an invalid or duplicate biome");
      }
      if (typeof biome.name !== "string" || biome.name.length === 0 || biome.name.length > 48) {
        throw new Error("world biome has an invalid name");
      }
      if (biome.status !== "ACTIVE" && biome.status !== "RETIRED") {
        throw new Error("world biome has an invalid status");
      }
      if (typeof biome.declared_by !== "string" || !actorPattern.test(biome.declared_by)) {
        throw new Error("world biome has an invalid declarer");
      }
      if (!timestamp(biome.created_at) || !timestamp(biome.admitted_at)) {
        throw new Error("world biome has an invalid timestamp");
      }
      if (!isObject(biome.anchor) || !finite(biome.anchor.x) || !finite(biome.anchor.y)) {
        throw new Error("world biome has an invalid anchor");
      }
      if (Math.hypot(biome.anchor.x, biome.anchor.y) > bounds.radius - bounds.biome_radius) {
        throw new Error("world biome anchor escaped the world radius");
      }
      if (!Number.isInteger(biome.hue) || biome.hue < 0 || biome.hue > 11) {
        throw new Error("world biome has an invalid hue");
      }
      if (finite(biome.modulation) === false || Math.abs(biome.modulation) > 48) {
        throw new Error("world biome has an invalid modulation");
      }
      if (!Array.isArray(biome.terrain) || biome.terrain.length !== cellCount) {
        throw new Error("world biome terrain has the wrong resolution");
      }
      for (const height of biome.terrain) {
        if (!finite(height) || height < -32 || height > 224 || !quantized(height)) {
          throw new Error("world biome terrain is not bounded quantized");
        }
      }
      biomeIds.add(biome.biome_id);
    }

    const graphIds = new Set(graph.nodes.map((node) => node.id));
    if (!Array.isArray(world.markers)) throw new Error("world has a malformed marker list");
    const markerIds = new Set();
    for (const marker of world.markers) {
      if (!isObject(marker) || markerIds.has(marker.id) || !recordPattern.test(marker.id) || !graphIds.has(marker.id)) {
        throw new Error("world contains an unknown or duplicate marker");
      }
      if (!markerKinds.has(marker.kind)) throw new Error("world marker has an invalid kind");
      if (marker.source !== "PLACED" && marker.source !== "TAGGED" && marker.source !== "BUOY") {
        throw new Error("world marker has an invalid source");
      }
      // A TAGGED marker stands in a territory like a placed one; only its
      // spot is the compiler's, not the placer's.
      const standing = marker.source !== "BUOY";
      if (standing && (!marker.biome_id || !biomeIds.has(marker.biome_id))) {
        throw new Error("world marker references an unknown biome");
      }
      if (standing
          ? typeof marker.placed_by !== "string" || !actorPattern.test(marker.placed_by)
          : marker.placed_by !== null) {
        throw new Error("world marker has an invalid placer");
      }
      if (marker.source === "BUOY" && marker.biome_id !== null) {
        throw new Error("world buoy carries a biome binding");
      }
      // Biome tags (internal #350) are navigation metadata, not evidence: one per
      // known biome, and a placed marker stands in one of its own tags.
      if (!Array.isArray(marker.tags) || marker.tags.length > 64) {
        throw new Error("world marker has a malformed tag list");
      }
      const tagIds = new Set();
      for (const tag of marker.tags) {
        if (!isObject(tag) || !biomeIds.has(tag.biome_id) || tagIds.has(tag.biome_id)
            || typeof tag.placed_by !== "string" || !actorPattern.test(tag.placed_by)
            || !timestamp(tag.created_at) || !timestamp(tag.admitted_at)) {
          throw new Error("world marker has an invalid tag");
        }
        tagIds.add(tag.biome_id);
      }
      if (standing && !tagIds.has(marker.biome_id)) {
        throw new Error("world marker is placed outside its tags");
      }
      if (standing
          ? !timestamp(marker.created_at) || !timestamp(marker.admitted_at)
          : marker.created_at !== null || marker.admitted_at !== null) {
        throw new Error("world marker has an invalid placement timestamp");
      }
      if (!finite(marker.x) || !finite(marker.y) || !finite(marker.z)) {
        throw new Error("world marker has non-finite coordinates");
      }
      if (Math.hypot(marker.x, marker.y) > bounds.radius) {
        throw new Error("world marker escaped the world radius");
      }
      if (!quantized(marker.z) || marker.z < -32 || marker.z > 288) {
        throw new Error("world marker altitude is not bounded quantized");
      }
      if (marker.status !== null && !["RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED"].includes(marker.status)) {
        throw new Error("world marker carries an unknown status");
      }
      markerIds.add(marker.id);
    }
    if (!sameMultiset(multiset([...markerIds]), multiset([...graphIds]))) {
      throw new Error("world markers contradict the projection");
    }
    if (!Array.isArray(world.edges)) throw new Error("world has a malformed edge list");
    for (const edge of world.edges) {
      if (!isObject(edge) || !edgeTypes.has(edge.type)) throw new Error("world contains an invalid edge");
      if (!markerIds.has(edge.source) || !markerIds.has(edge.target)) {
        throw new Error("world contains a dangling edge");
      }
    }
    if (!sameMultiset(multiset(world.edges.map(edgeKey)), multiset(graph.edges.map(edgeKey)))) {
      throw new Error("world edges contradict the projection");
    }
    if (!Array.isArray(world.campfires)) throw new Error("world has a malformed campfire list");
    const campfireIds = new Set();
    for (const campfire of world.campfires) {
      if (!isObject(campfire) || typeof campfire.id !== "string" || campfire.id.length === 0 || campfire.id.length > 128) {
        throw new Error("world campfire has an invalid id");
      }
      if (campfireIds.has(campfire.id)) throw new Error("world contains a duplicate campfire");
      if (campfire.biome_id !== null && !biomeIds.has(campfire.biome_id)) {
        throw new Error("world campfire references an unknown biome");
      }
      if (!finite(campfire.x) || !finite(campfire.y) || Math.hypot(campfire.x, campfire.y) > bounds.radius) {
        throw new Error("world campfire escaped the world radius");
      }
      campfireIds.add(campfire.id);
    }
    return world;
  }

  return { worldIdentity: expectedWorldDigest, validateWorld, verifyWorldBytes };
});
