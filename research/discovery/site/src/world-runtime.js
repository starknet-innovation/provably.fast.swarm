/* Research map 3D runtime: low-poly world renderer over the compiled
 * data/world.json artifact. Presentation only: this code never computes a
 * verdict, never widens evidence, and renders only state the validated
 * projection already carries. Geometries, colors, and positions come from the
 * digest-pinned world; nothing here can strengthen what the map claims.
 *
 * Exposed as window.PvfastWorldRuntime by the rollup IIFE build.
 */

import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

const COLORS = {
  background: 0x08090a,
  fog: 0x0a0b0c,
  water: 0x0e1620,
  plaza: 0x1a1b1d,
  seed: 0xf7f8f8,
  lead: 0x8a8f98,
  experiment: 0x4c5dd7,
  reproduction: 0x00b8cc,
  memory: 0x7857d8,
  handoff: 0x7170ff,
  intervention: 0x565a61,
  supports: 0x27a644,
  refutes: 0xeb5757,
  reproduces: 0x00b8cc,
  lineage: 0x91908e,
  candidate: 0x27a644,
  notFaster: 0x8a8f98,
  rejected: 0xeb5757,
  infrastructure: 0xf0bf00,
  selection: 0xa3d915,
};

const STATUS_COLORS = {
  RESEARCH_CANDIDATE: COLORS.candidate,
  VALID_NOT_FASTER: COLORS.notFaster,
  REJECTED: COLORS.rejected,
  INFRASTRUCTURE_FAILED: COLORS.infrastructure,
};

const EDGE_COLORS = {
  SUPPORTS: COLORS.supports,
  REFUTES: COLORS.refutes,
  REPRODUCES: COLORS.reproduces,
  DERIVED_FROM: COLORS.lineage,
  TESTS: COLORS.lineage,
  COMBINES: COLORS.lineage,
  INFORMED_BY: COLORS.lineage,
};

const KIND_COLORS = {
  HUMAN_SEED: COLORS.seed,
  HUMAN_INTERVENTION: COLORS.intervention,
  MEMORY_CAPSULE: COLORS.memory,
  LEAD: COLORS.lead,
  EXPERIMENT: COLORS.experiment,
  REPRODUCTION: COLORS.reproduction,
  FINALIST_HANDOFF: COLORS.handoff,
};

const KIND_GEOMETRY = {
  HUMAN_SEED: () => new THREE.BoxGeometry(9, 26, 9),
  HUMAN_INTERVENTION: () => new THREE.BoxGeometry(6, 12, 6),
  LEAD: () => new THREE.ConeGeometry(6, 14, 4),
  EXPERIMENT: () => new THREE.OctahedronGeometry(7),
  REPRODUCTION: () => new THREE.OctahedronGeometry(9),
  MEMORY_CAPSULE: () => new THREE.BoxGeometry(14, 6, 9),
  FINALIST_HANDOFF: () => new THREE.ConeGeometry(9, 22, 4),
};

function biomeColor(hue, shade) {
  const color = new THREE.Color().setHSL(((hue % 12) + 0.5) / 12, 0.4, 0.46 * shade);
  return color;
}

function markerColor(marker) {
  if (marker.status && STATUS_COLORS[marker.status]) return new THREE.Color(STATUS_COLORS[marker.status]);
  return new THREE.Color(KIND_COLORS[marker.kind] ?? COLORS.lineage);
}

function buildBiomeIsland(biome, bounds) {
  const cells = biome.terrain.length ? Math.sqrt(biome.terrain.length) - 1 : 8;
  const rings = Math.round(Math.max(4, Math.min(10, cells / 3)));
  const sectors = Math.round(Math.max(10, Math.min(20, cells / 2)));
  // Display scale: compiled heights are 0..~24 units; a uniform 4x vertical
  // exaggeration keeps the low-poly relief legible while marker altitudes use
  // the same factor, so no marker is buried or floats off its ground.
  const heightScale = 4;
  const geometry = new THREE.BufferGeometry();
  const positions = [];
  const index = [];
  const heightAt = (ring, sector) => {
    const t = ring / rings;
    if (t >= 1) return 0;
    const gx = Math.round(((ring / rings) * 0.9 + 0.05) * cells);
    const gy = Math.round(((sector / sectors) * 0.9 + 0.05) * cells);
    const clampedX = Math.min(cells, gx);
    const clampedY = Math.min(cells, gy);
    return (8 + biome.terrain[clampedY * (cells + 1) + clampedX]) * heightScale * (1 - t * t);
  };
  for (let ring = 0; ring <= rings; ring += 1) {
    for (let sector = 0; sector < sectors; sector += 1) {
      const angle = (sector / sectors) * Math.PI * 2;
      const radius = (ring / rings) * bounds.biome_radius;
      const y = heightAt(ring, sector);
      positions.push(
        biome.anchor.x + radius * Math.cos(angle),
        y,
        biome.anchor.y + radius * Math.sin(angle),
      );
    }
  }
  for (let ring = 0; ring < rings; ring += 1) {
    for (let sector = 0; sector < sectors; sector += 1) {
      const a = ring * sectors + sector;
      const b = ring * sectors + ((sector + 1) % sectors);
      const c = (ring + 1) * sectors + sector;
      const d = (ring + 1) * sectors + ((sector + 1) % sectors);
      index.push(a, c, b, b, c, d);
    }
  }
  geometry.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  geometry.setIndex(index);
  geometry.computeVertexNormals();
  const material = new THREE.MeshLambertMaterial({
    color: biomeColor(biome.hue, biome.status === "RETIRED" ? 0.45 : 1),
    flatShading: true,
  });
  const mesh = new THREE.Mesh(geometry, material);
  mesh.userData.biome = biome;
  return mesh;
}

function buildEdges(world) {
  const group = new THREE.Group();
  const materialByType = new Map();
  const vectorOf = new Map();
  for (const marker of world.markers) {
    vectorOf.set(marker.id, new THREE.Vector3(marker.x, marker.z * 4 + 6, marker.y));
  }
  for (const edge of world.edges) {
    const from = vectorOf.get(edge.source);
    const to = vectorOf.get(edge.target);
    if (!from || !to) continue;
    const distance = from.distanceTo(to);
    const mid = from.clone().add(to).multiplyScalar(0.5);
    mid.y += Math.min(160, distance * 0.25);
    const curve = new THREE.QuadraticBezierCurve3(from, mid, to);
    const points = curve.getPoints(Math.max(8, Math.min(48, Math.round(distance / 24))));
    const geometry = new THREE.BufferGeometry().setFromPoints(points);
    let material = materialByType.get(edge.type);
    if (!material) {
      material = new THREE.LineBasicMaterial({ color: EDGE_COLORS[edge.type] || COLORS.lineage, transparent: true, opacity: 0.55 });
      materialByType.set(edge.type, material);
    }
    const line = new THREE.Line(geometry, material);
    line.userData = { source: edge.source, target: edge.target };
    // Every edge at once is a hairball over the territories: a record's own
    // edges show only once it is selected (focusEdges).
    line.visible = false;
    group.add(line);
  }
  return group;
}

// The scenery colours, which a page may override to match its own theme. Only
// the ground, water, light and backdrop change: markers, edges and territories
// keep the colours that carry meaning. An unknown key or a value that is not a
// 24-bit colour is ignored, so the default scene is exactly the one without it.
const DEFAULT_PALETTE = Object.freeze({
  background: COLORS.background, fog: COLORS.fog, water: 0x11202e, plaza: COLORS.plaza,
  shelf: 0x23252a, shelfRim: 0x34343a, sky: 0x9fb0c0, ground: 0x2a3520, ambient: 0x8a8f98,
});
function scenePalette(overrides) {
  const palette = { ...DEFAULT_PALETTE };
  if (overrides && typeof overrides === "object") {
    for (const key of Object.keys(DEFAULT_PALETTE)) {
      const value = overrides[key];
      if (Number.isInteger(value) && value >= 0 && value <= 0xffffff) palette[key] = value;
    }
  }
  return palette;
}

// A flat text label that always faces the camera: a territory's name, or the
// Plaza's. Presentation only; the Atlas carries the same names as text.
function textLabel(text, y, x = 0, z = 0) {
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d");
  const font = "600 40px system-ui, -apple-system, sans-serif";
  context.font = font;
  canvas.width = Math.ceil(context.measureText(text).width) + 24;
  canvas.height = 56;
  context.font = font;
  context.textAlign = "center";
  context.textBaseline = "middle";
  // Light text with a dark outline reads on both the light and dark themes.
  context.lineJoin = "round";
  context.lineWidth = 8;
  context.strokeStyle = "rgba(20, 21, 23, 0.85)";
  context.strokeText(text, canvas.width / 2, canvas.height / 2);
  context.fillStyle = "#f2f1ec";
  context.fillText(text, canvas.width / 2, canvas.height / 2);
  const texture = new THREE.CanvasTexture(canvas);
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: texture, transparent: true, depthWrite: false, fog: false }));
  sprite.scale.set((canvas.width / canvas.height) * 18, 18, 1);
  sprite.position.set(x, y, z);
  // After the translucent sea, which would otherwise wash out a far label.
  sprite.renderOrder = 5;
  return sprite;
}

export function createWorldScene(container, world, hooks = {}) {
  const bounds = world.world;
  let palette = scenePalette(hooks.palette);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const renderer = new THREE.WebGLRenderer({ antialias: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setSize(container.clientWidth, Math.max(320, container.clientHeight));
  renderer.domElement.classList.add("world-canvas");
  renderer.domElement.setAttribute("role", "img");
  renderer.domElement.setAttribute(
    "aria-label",
    "Research map: a low-poly archipelago where each island is a declared research territory",
  );
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(palette.background);
  scene.fog = new THREE.FogExp2(palette.fog, 0.00028);

  const camera = new THREE.PerspectiveCamera(
    55,
    Math.max(0.01, container.clientWidth / Math.max(320, container.clientHeight)),
    1,
    bounds.radius * 6,
  );
  // Biomes are 128-unit islands inside a 2048-unit world: the default camera
  // sits close enough that territory shapes read, not at survey distance.
  camera.position.set(bounds.radius * 0.22, bounds.radius * 0.16, bounds.radius * 0.3);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = !reduced;
  controls.dampingFactor = 0.08;
  controls.maxPolarAngle = Math.PI * 0.47;
  controls.minDistance = 60;
  controls.maxDistance = bounds.radius * 2;
  controls.target.set(0, 0, 0);

  const hemisphere = new THREE.HemisphereLight(palette.sky, palette.ground, 1.15);
  scene.add(hemisphere);
  const sun = new THREE.DirectionalLight(0xffffff, 1.7);
  sun.position.set(bounds.radius * 0.4, bounds.radius * 0.9, bounds.radius * 0.25);
  scene.add(sun);
  const ambient = new THREE.AmbientLight(palette.ambient, 0.55);
  scene.add(ambient);

  const water = new THREE.Mesh(
    new THREE.CircleGeometry(bounds.radius * 1.35, 72),
    new THREE.MeshLambertMaterial({ color: palette.water, transparent: true, opacity: 0.92 }),
  );
  water.rotation.x = -Math.PI / 2;
  water.position.y = 0;
  scene.add(water);

  const plaza = new THREE.Mesh(
    new THREE.CylinderGeometry(96, 104, 4, 10),
    new THREE.MeshLambertMaterial({ color: palette.plaza, flatShading: true }),
  );
  plaza.position.y = -1;
  scene.add(plaza);

  // Each label floats above its ground and the markers standing on it.
  const top = (markers) => Math.max(0, ...markers.map((marker) => marker.z * 4 + 20));
  for (const biome of world.biomes) {
    scene.add(buildBiomeIsland(biome, bounds));
    const peak = Math.max((8 + Math.max(0, ...biome.terrain)) * 4, top(world.markers.filter((marker) => marker.biome_id === biome.biome_id)));
    scene.add(textLabel(biome.name, peak + 24, biome.anchor.x, biome.anchor.y));
  }
  // Records with no territory stand on the Plaza (engine 1.4.0); say so.
  const buoys = world.markers.filter((marker) => marker.source === "BUOY");
  if (buoys.length) scene.add(textLabel("Unsorted", top(buoys) + 24));
  // The selected record's ring, drawn over everything so it is never hidden
  // inside a crowd of markers.
  const halo = new THREE.Mesh(
    new THREE.TorusGeometry(11, 1.8, 8, 32),
    new THREE.MeshBasicMaterial({ color: COLORS.selection, depthTest: false, transparent: true }),
  );
  halo.rotation.x = -Math.PI / 2;
  halo.renderOrder = 10;
  halo.visible = false;
  scene.add(halo);
  const markerById = new Map(world.markers.map((marker) => [marker.id, marker]));
  const edgeGroup = buildEdges(world);
  scene.add(edgeGroup);

  const markerIndex = new Map();
  // Where each marker sits, so a page can show the map as it stood earlier.
  const placements = [];
  const pickables = [];
  const materialsByKind = new Map();
  for (const [kind, makeGeometry] of Object.entries(KIND_GEOMETRY)) {
    const markers = world.markers.filter((marker) => marker.kind === kind);
    if (!markers.length) continue;
    const geometry = makeGeometry();
    const material = new THREE.MeshLambertMaterial({ flatShading: true });
    const mesh = new THREE.InstancedMesh(geometry, material, markers.length);
    mesh.userData.kind = kind;
    const matrix = new THREE.Matrix4();
    const quaternion = new THREE.Quaternion();
    const scale = new THREE.Vector3(1, 1, 1);
    markers.forEach((marker, instanceIndex) => {
      quaternion.setFromAxisAngle(new THREE.Vector3(0, 1, 0), marker.sequence * 0.9);
      matrix.compose(
        new THREE.Vector3(
          marker.x,
          marker.z * 4 + (kind === "MEMORY_CAPSULE" ? 26 : 0),
          marker.y,
        ),
        quaternion,
        scale,
      );
      mesh.setMatrixAt(instanceIndex, matrix);
      mesh.setColorAt(instanceIndex, markerColor(marker));
      markerIndex.set(`${kind}:${instanceIndex}`, marker);
      placements.push({ id: marker.id, mesh, instanceIndex, matrix: matrix.clone() });
    });
    mesh.instanceMatrix.needsUpdate = true;
    if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true;
    materialsByKind.set(kind, material);
    scene.add(mesh);
    pickables.push(mesh);
  }

  const shelf = new THREE.Mesh(
    new THREE.BoxGeometry(120, 6, 60),
    new THREE.MeshLambertMaterial({ color: palette.shelf, flatShading: true }),
  );
  shelf.position.set(bounds.radius * 0.92, 2, 0);
  shelf.rotation.y = Math.PI / 2;
  scene.add(shelf);
  const shelfRim = new THREE.Mesh(
    new THREE.BoxGeometry(126, 3, 4),
    new THREE.MeshLambertMaterial({ color: palette.shelfRim }),
  );
  shelfRim.position.set(bounds.radius * 0.92, 6, 0);
  scene.add(shelfRim);

  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  const overlay = document.createElement("div");
  overlay.className = "world-marker-label";
  overlay.hidden = true;
  container.appendChild(overlay);

  let hovered = null;
  let frame = null;
  let running = true;

  function pick(event) {
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(pickables, false);
    if (!hits.length) return null;
    const hit = hits[0];
    return markerIndex.get(`${hit.object.userData.kind}:${hit.instanceId}`) || null;
  }

  function showLabel(event, marker) {
    if (!marker) {
      overlay.hidden = true;
      return;
    }
    const rect = renderer.domElement.getBoundingClientRect();
    overlay.textContent = marker.kind.replace(/_/g, " ").toLowerCase();
    overlay.style.left = `${event.clientX - rect.left + 12}px`;
    overlay.style.top = `${event.clientY - rect.top - 8}px`;
    overlay.hidden = false;
  }

  renderer.domElement.addEventListener("pointermove", (event) => {
    const marker = pick(event);
    if (marker !== hovered) {
      hovered = marker;
      if (marker && hooks.onHover) hooks.onHover(marker);
    }
    showLabel(event, marker);
  });
  renderer.domElement.addEventListener("click", (event) => {
    const marker = pick(event);
    if (marker && hooks.onSelect) hooks.onSelect(marker);
  });

  function resize() {
    const width = container.clientWidth;
    const height = Math.max(320, container.clientHeight);
    renderer.setSize(width, height);
    camera.aspect = Math.max(0.01, width / height);
    camera.updateProjectionMatrix();
  }
  const resizeObserver = new ResizeObserver(resize);
  resizeObserver.observe(container);
  resize();

  // A fly-to is a state the single render loop reads; a second loop of its
  // own would have to re-implement rendering and would leave the canvas
  // frozen the moment it stopped rescheduling.
  let flight = null;

  // Draw only while the canvas can be seen: a hidden or scrolled-away map
  // otherwise renders every frame for as long as the page is open.
  let visible = true;
  const visibility = typeof IntersectionObserver === "function" ? new IntersectionObserver((entries) => {
    const seen = entries.some((entry) => entry.isIntersecting);
    if (seen && !visible && running) { visible = true; frame = window.requestAnimationFrame(animate); }
    else if (!seen) visible = false;
  }) : null;
  if (visibility) visibility.observe(renderer.domElement);

  function animate(now) {
    if (!running || !visible) return;
    frame = window.requestAnimationFrame(animate);
    if (flight) {
      const t = Math.min(1, ((now ?? performance.now()) - flight.startedAt) / 700);
      const eased = 1 - Math.pow(1 - t, 3);
      camera.position.lerpVectors(flight.start, flight.end, eased);
      if (t >= 1) flight = null;
    }
    controls.update();
    renderer.render(scene, camera);
  }
  animate();

  function flyTo(x, y) {
    const target = new THREE.Vector3(x, 0, y);
    controls.target.copy(target);
    if (reduced) {
      flight = null;
      camera.position.set(target.x + bounds.radius * 0.25, bounds.radius * 0.4, target.z + bounds.radius * 0.25);
      controls.update();
      return;
    }
    flight = {
      start: camera.position.clone(),
      end: target.clone().add(new THREE.Vector3(bounds.radius * 0.2, bounds.radius * 0.35, bounds.radius * 0.2)),
      startedAt: performance.now(),
    };
  }

  function dispose() {
    running = false;
    window.cancelAnimationFrame(frame);
    resizeObserver.disconnect();
    if (visibility) visibility.disconnect();
    controls.dispose();
    scene.traverse((object) => {
      if (object.geometry) object.geometry.dispose();
      if (object.material) {
        if (object.material.map) object.material.map.dispose(); // a label's canvas texture
        object.material.dispose();
      }
    });
    renderer.dispose();
    overlay.remove();
    renderer.domElement.remove();
  }

  // Show only the given records (and the edges between them); null shows all.
  // Presentation only: a hidden marker is scaled to nothing, so it cannot be
  // picked, and the world itself is unchanged.
  const hiddenMatrix = new THREE.Matrix4().makeScale(0, 0, 0);
  let shown = null;
  let focused = null;
  function syncEdges() {
    for (const line of edgeGroup.children) {
      const { source, target } = line.userData;
      line.visible = (source === focused || target === focused) && (!shown || (shown.has(source) && shown.has(target)));
    }
    const marker = focused && markerById.get(focused);
    halo.visible = Boolean(marker) && (!shown || shown.has(focused));
    if (marker) halo.position.set(marker.x, marker.z * 4 + (marker.kind === "MEMORY_CAPSULE" ? 26 : 0), marker.y);
  }
  // Ring the selected record and show its edges; null clears both.
  function focusEdges(id) {
    focused = id || null;
    syncEdges();
  }
  function setVisibleRecords(ids) {
    shown = ids ? new Set(ids) : null;
    const touched = new Set();
    for (const place of placements) {
      place.mesh.setMatrixAt(place.instanceIndex, !shown || shown.has(place.id) ? place.matrix : hiddenMatrix);
      touched.add(place.mesh);
    }
    for (const mesh of touched) mesh.instanceMatrix.needsUpdate = true;
    syncEdges();
  }

  // Re-colour the scenery in place, for a page whose theme changes.
  function setPalette(overrides) {
    palette = scenePalette(overrides);
    scene.background.set(palette.background);
    scene.fog.color.set(palette.fog);
    hemisphere.color.set(palette.sky);
    hemisphere.groundColor.set(palette.ground);
    ambient.color.set(palette.ambient);
    water.material.color.set(palette.water);
    plaza.material.color.set(palette.plaza);
    shelf.material.color.set(palette.shelf);
    shelfRim.material.color.set(palette.shelfRim);
  }

  return { flyTo, dispose, setPalette, setVisibleRecords, focusEdges, markers: world.markers, hoveredMarker: () => hovered };
}
