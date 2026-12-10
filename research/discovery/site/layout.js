"use strict";

(function exposeLayoutValidator(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastLayout = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  const expectedLayoutDigest = "df7b1c0d650993d8675d32f91ee5b78fe54d3d1345987277163727556a0bdd60";
  const stages = new Set(["ORIGIN", "HYPOTHESIS", "EXPERIMENT", "REPRODUCTION", "GATE"]);
  const sha256Pattern = /^[0-9a-f]{64}$/;
  const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const finite = (value) => typeof value === "number" && Number.isFinite(value);

  async function sha256Hex(value) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("SHA-256 is unavailable in this browser");
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  async function verifyLayoutBytes(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (await sha256Hex(view) !== expectedLayoutDigest) throw new Error("graph layout identity mismatch");
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(view));
    } catch (_error) {
      throw new Error("graph layout is not canonical JSON");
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

  function validatePoint(point, canvas) {
    if (!isObject(point) || !finite(point.x) || !finite(point.y)) throw new Error("layout contains a non-finite edge point");
    if (point.x < -1 || point.y < -1 || point.x > canvas.width + 1 || point.y > canvas.height + 1) {
      throw new Error("layout edge point is outside its canvas");
    }
  }

  function validateLayout(layout, graph) {
    if (!isObject(layout) || layout.schema_version !== 1 || layout.truth_label !== "PRESENTATION_ONLY") throw new Error("unsupported graph layout");
    if (!isObject(graph) || !sha256Pattern.test(graph.digest) || layout.graph_digest !== graph.digest) throw new Error("graph layout belongs to another projection");
    if (layout.layout_contract_version !== "pvfast-elk-layered-v1") throw new Error("unsupported graph layout contract");
    if (!isObject(layout.engine) || layout.engine.name !== "elkjs" || layout.engine.version !== "0.12.0") throw new Error("unsupported graph layout engine");
    const canvas = layout.canvas;
    if (!isObject(canvas) || !finite(canvas.width) || !finite(canvas.height) || canvas.width < 1 || canvas.height < 1) throw new Error("invalid graph layout canvas");
    if (!Array.isArray(layout.nodes) || !Array.isArray(layout.edges)) throw new Error("malformed graph layout");

    const graphIds = new Set(graph.nodes.map((node) => node.id));
    const layoutIds = new Set();
    for (const node of layout.nodes) {
      if (!isObject(node) || !graphIds.has(node.id) || layoutIds.has(node.id) || !stages.has(node.stage)) throw new Error("layout contains an unknown or duplicate node");
      for (const field of ["x", "y", "width", "height"]) if (!finite(node[field])) throw new Error("layout contains a non-finite node box");
      if (node.width <= 0 || node.height <= 0 || node.x < 0 || node.y < 0 || node.x + node.width > canvas.width + 1 || node.y + node.height > canvas.height + 1) throw new Error("layout node is outside its canvas");
      layoutIds.add(node.id);
    }
    if (layoutIds.size !== graphIds.size || [...graphIds].some((id) => !layoutIds.has(id))) throw new Error("graph layout omits a research node");

    const edgeIds = new Set();
    for (const edge of layout.edges) {
      if (!isObject(edge) || !sha256Pattern.test(String(edge.id).replace(/^edge_/, "")) || edgeIds.has(edge.id)) throw new Error("layout contains an invalid or duplicate edge identity");
      if (!layoutIds.has(edge.source) || !layoutIds.has(edge.target) || typeof edge.type !== "string") throw new Error("layout contains an unknown or dangling edge");
      if (!Array.isArray(edge.sections) || edge.sections.length === 0) throw new Error("layout edge has no routed section");
      for (const section of edge.sections) {
        if (!Array.isArray(section) || section.length < 2) throw new Error("layout edge has an incomplete section");
        section.forEach((point) => validatePoint(point, canvas));
      }
      edgeIds.add(edge.id);
    }
    if (!sameMultiset(multiset(layout.edges.map(edgeKey)), multiset(graph.edges.map(edgeKey)))) throw new Error("graph layout edge set contradicts the projection");
    return layout;
  }

  return { layoutIdentity: expectedLayoutDigest, validateLayout, verifyLayoutBytes };
});
