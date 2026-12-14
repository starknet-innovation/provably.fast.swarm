"use strict";

/* Research map view controller: lazy-load data/world.json, verify its pinned
 * digest, revalidate it against the live projection, render the 3D scene, and
 * build the keyboard/screen-reader Atlas table from the same validated world.
 * The map is presentation only: it renders no verdict the projection does not
 * already carry, and a failed world load never suppresses graph evidence.
 */

(function exposeWorldScene(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastWorldScene = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  const WORLD_MAX_BYTES = 4 * 1024 * 1024;
  const KIND_LABELS = {
    HUMAN_SEED: "origin seed",
    HUMAN_INTERVENTION: "intervention",
    LEAD: "hypothesis",
    EXPERIMENT: "experiment",
    REPRODUCTION: "reproduction",
    MEMORY_CAPSULE: "memory capsule",
    FINALIST_HANDOFF: "finalist handoff",
    SOURCE: "external source",
    DISCUSSION_THREAD: "discussion thread",
    DISCUSSION_OUTCOME: "discussion outcome",
    DISCUSSION_REPLY: "discussion reply",
  };
  const STATUS_LABELS = {
    RESEARCH_CANDIDATE: "research candidate",
    VALID_NOT_FASTER: "valid, not faster",
    REJECTED: "rejected",
    INFRASTRUCTURE_FAILED: "infrastructure failed",
  };

  function text(element, value) {
    element.textContent = value;
  }

  function labelFor(marker) {
    const status = marker.status ? `: ${STATUS_LABELS[marker.status] || marker.status}` : "";
    return `${KIND_LABELS[marker.kind] || marker.kind}${status}`;
  }

  function el(name, className, content, parent) {
    const node = document.createElement(name);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    if (parent) parent.appendChild(node);
    return node;
  }

  async function fetchWorld() {
    const response = await fetch("data/world.json", { cache: "no-store" });
    if (!response.ok) throw new Error(`world fetch failed: ${response.status}`);
    if (!response.body) throw new Error("world fetch has no body");
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > WORLD_MAX_BYTES) throw new Error("world exceeds its byte limit");
      chunks.push(value);
    }
    const bytes = new Uint8Array(received);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return bytes;
  }

  // One Atlas entry: the record's title (from the verified projection) as the
  // button, its type and status beneath. A record with no usable title falls
  // back to the type label, so a redacted record never gains text it lacks.
  function atlasEntry(list, marker, titles, hooks) {
    const item = el("li", null, null, list);
    const title = titles && titles.get(marker.id);
    const markerButton = el("button", "atlas-marker", title || labelFor(marker), item);
    markerButton.type = "button";
    markerButton.dataset.recordId = marker.id;
    markerButton.addEventListener("click", () => {
      hooks.flyTo(marker.x, marker.y);
      hooks.select(marker);
    });
    if (title) el("p", "atlas-kind", labelFor(marker), item);
    return item;
  }

  function titleIndex(graph) {
    const titles = new Map();
    for (const node of (graph && graph.nodes) || []) {
      if (!node.redacted && typeof node.title === "string" && node.title.trim()) {
        // Cut by code point, not UTF-16 unit, so an emoji is never split.
        const points = Array.from(node.title);
        titles.set(node.id, points.length > 120 ? `${points.slice(0, 119).join("")}…` : node.title);
      }
    }
    return titles;
  }

  function buildAtlas(container, world, hooks, titles) {
    container.textContent = "";
    for (const biome of world.biomes) {
      const section = el("li", "atlas-biome", null, container);
      const head = el("div", "atlas-biome-head", null, section);
      const button = el("button", "atlas-fly", biome.name, head);
      button.type = "button";
      button.addEventListener("click", () => hooks.flyTo(biome.anchor.x, biome.anchor.y));
      el("span", `atlas-status atlas-status-${biome.status.toLowerCase()}`, biome.status, head);
      el("p", "atlas-summary", biome.summary, section);
      el("p", "atlas-attribution", `Claimed by ${biome.declared_by}`, section);
      const list = el("ul", "atlas-markers", null, section);
      // A record is listed under every territory it is tagged with (internal #350);
      // it is drawn once, where its latest positioned placement puts it, or
      // in its earliest tag's territory when it has no position.
      for (const marker of world.markers) {
        const tag = (marker.tags || []).find((entry) => entry.biome_id === biome.biome_id);
        const drawn = marker.biome_id === biome.biome_id;
        if (!tag && !drawn) continue;
        const item = atlasEntry(list, marker, titles, hooks);
        if (drawn && marker.elevation_note) el("p", "atlas-note", marker.elevation_note, item);
        el("p", "atlas-attribution",
          drawn && marker.source === "PLACED" ? `Placed by ${marker.placed_by}` : `Tagged by ${tag.placed_by}`, item);
      }
    }
    const uncharted = world.markers.filter((marker) => marker.source === "BUOY"
      && !(marker.tags || []).length);
    if (uncharted.length) {
      const section = el("li", "atlas-biome", null, container);
      el("div", "atlas-biome-head", null, section).appendChild(
        el("span", "atlas-status atlas-status-sea", "Unsorted"),
      );
      el("p", "atlas-summary", "Records with no territory tag. They stand on the Plaza at the centre of the map, or beside a tagged record they build on.", section);
      const list = el("ul", "atlas-markers", null, section);
      for (const marker of uncharted) atlasEntry(list, marker, titles, hooks);
    }
  }

  // A live challenge (internal #461) carries a world the page built from the platform's
  // routes; every other projection loads the digest-pinned data/world.json.
  // Either way the world is validated against the graph before it is drawn.
  function worldFor(payload) {
    if (payload.live_world) return Promise.resolve(payload.live_world);
    return fetchWorld().then((bytes) => window.PvfastWorld.verifyWorldBytes(bytes));
  }

  function selectMarker(recordId) {
    const button = document.querySelector(`.atlas-marker[data-record-id="${recordId}"]`);
    if (button) button.classList.add("atlas-marker-active");
  }

  // Loads are serialised by token: a slower earlier request must never mark the
  // panel ready, fail a newer one, or leave a second scene running.
  let loadToken = 0;
  let inFlight = null;
  let activeScene = null;

  function boot(panel, payload, hooks = {}) {
    const canvasHost = panel.querySelector("#world-canvas-host");
    const atlas = panel.querySelector("#world-atlas");
    const status = panel.querySelector("#world-status");
    const empty = panel.querySelector("#world-empty");
    if (!canvasHost || !status || !atlas || !empty) return Promise.resolve();
    if (!payload.research_graph) return Promise.resolve();
    const digest = payload.research_graph.digest;
    if (panel.dataset.worldState === "ready" && panel.dataset.worldDigest === digest) {
      return Promise.resolve();
    }
    if (inFlight && panel.dataset.worldDigest === digest) return inFlight;
    const token = loadToken + 1;
    loadToken = token;
    panel.dataset.worldDigest = digest;
    panel.dataset.worldState = "loading";
    text(status, payload.live_world ? "Building the live world…" : "Verifying the world artifact…");
    inFlight = worldFor(payload)
      .then((world) => {
        if (token !== loadToken) return null;
        window.PvfastWorld.validateWorld(world, payload.research_graph);
        if (!window.PvfastWorldRuntime) throw new Error("world runtime is unavailable");
        if (activeScene) { activeScene.dispose(); activeScene = null; }
        const scene = window.PvfastWorldRuntime.createWorldScene(canvasHost, world, {
          onSelect: (marker) => {
            if (hooks && hooks.onSelect) hooks.onSelect(marker);
          },
          // Optional scenery colours from the page; absent, the scene is unchanged.
          palette: hooks && hooks.palette,
        });
        buildAtlas(atlas, world, {
          flyTo: (x, y) => scene.flyTo(x, y),
          select: (marker) => {
            if (hooks && hooks.onSelect) hooks.onSelect(marker);
          },
        }, titleIndex(payload.research_graph));
        empty.hidden = Boolean(world.markers.length);
        text(
          status,
          payload.live_world
            ? `Live world, built in the page from the platform (not pinned): ${world.biomes.length} territories, ${world.markers.length} records.`
            : `World verified against the pinned projection: ${world.biomes.length} territories, ${world.markers.length} records.`,
        );
        panel.dataset.worldState = "ready";
        activeScene = scene;
        return scene;
      })
      .catch((error) => {
        if (token !== loadToken) return null;
        panel.dataset.worldState = "failed";
        empty.hidden = false;
        text(status, `Map unavailable: ${error.message}`);
        return null;
      })
      .finally(() => {
        if (token === loadToken) inFlight = null;
      });
    return inFlight;
  }

  // Verified world data for views other than the map (People counts
  // placements, internal #271): same fetch, digest verification and graph binding as
  // boot. Cached per graph digest, so a refreshed projection gets a world
  // validated against it; a stale load never replaces a newer one. Rejects on
  // any failure.
  let verifiedWorld = null;
  function loadVerifiedWorld(payload) {
    const digest = payload.research_graph.digest;
    if (!verifiedWorld || verifiedWorld.digest !== digest) {
      const entry = { digest, promise: null };
      entry.promise = worldFor(payload)
        .then((world) => { window.PvfastWorld.validateWorld(world, payload.research_graph); return world; });
      entry.promise.catch(() => { if (verifiedWorld === entry) verifiedWorld = null; });
      verifiedWorld = entry;
    }
    return verifiedWorld.promise;
  }

  return { boot, selectMarker, labelFor, buildAtlas, loadVerifiedWorld, titleIndex };
});
