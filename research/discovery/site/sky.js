// provably.fast front page: the sky over the first screen, drawn from the standings. Each star is a
// medal (points.js) on one of the three challenges, placed left to right by when it was won, from the
// first medal to today, in its challenge's colour; a gold medal shines as a cross and a review is
// dimmer. The dark theme shows it at night, the stars as light; the light theme at morning, the stars
// as ink, like a star chart printed on the page; changing the theme plays the dawn or the dusk between
// them. On load the sky fills in, oldest first; the chihuahua then types the newest medals into its
// window, each sending a spark up to its star, and cheers as it lands. A medal won while the page is
// open (the standings, read every 90 seconds) arrives the same way. Hover a star to see its person's
// constellation; click to open it. One person's stars can stay lit and joined (PfSky.focus): yours
// while you are signed in, the person a page is about, or a login typed into the front page. Under
// reduced motion the sky is drawn once, whole, and the theme changes it at once.
(() => {
  "use strict";
  const hero = document.querySelector(".sky-hero"), canvas = document.getElementById("sky");
  if (!hero || !canvas || !canvas.getContext) return;
  const bar = document.querySelector(".bar"), log = document.getElementById("sky-log"), tip = document.getElementById("sky-tip");
  const front = document.getElementById("sky-when"), screen = document.querySelector(".desk-screen"), key = document.getElementById("sky-key");
  const copy = hero.querySelector(".kit-hero-copy"), desk = hero.querySelector(".hub-desk");
  const ctx = canvas.getContext("2d"), bloom = document.getElementById("sky-bloom"), bctx = bloom && bloom.getContext("2d");
  const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  const table = (pairs) => new Map(Object.entries(pairs).map(([night, morning]) => [rgb(night).join(), rgb(morning)]));
  const mix = (a, b, t) => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
  // The pixel art's own night (assets/sky-base.png), from the top of the sky to the horizon, and the
  // morning the light theme makes of it: a pale clear blue, paler down to the line's end, then apricot;
  // pale enough that the line's darkest and accent inks read at 4.5:1 or more anywhere on it.
  const NIGHT = ["#0d0b24", "#17133a", "#221c52", "#30276b", "#45358a", "#5d43a0", "#7b4fa8", "#a25ea8", "#c96f9f", "#e58a96", "#f2a98a"].map(rgb);
  const MORNING = ["#a6cbef", "#b2d2f0", "#bed9f1", "#cadff2", "#d5e5f1", "#e0e9ec", "#eaebe3", "#f2e9d9", "#f7e2ca", "#f9d7b8", "#fbcba3"].map(rgb);
  // The art's hills, ground and clouds, and what morning makes of them: haze, meadow, white and peach.
  const HILLS = new Set(["58,45,108", "42,33,86"]), EARTH = rgb("#1a283f");
  const DAWN = table({ "#3a2d6c": "#b9b4dc", "#2a2156": "#a49fcf", "#45628a": "#e3edc2", "#1f2f4a": "#b5cd98", "#1a283f": "#a9c48c",
    "#152236": "#9dba82", "#24384c": "#c2d8a4", "#22344a": "#b0c993", "#33546a": "#cfe2b2", "#111b2c": "#93b27a", "#0d1522": "#8aa972" });
  const CLOUDS = table({ "#3b2f78": "#fbfaf5", "#6a58b0": "#ffffff", "#b0689f": "#f6dcc9", "#f0a0b4": "#f2c4ab", "#d9809f": "#eab79e" });
  const SUN = ["#ffe7a3", "#ffc76b", "#fff3cf"].map(rgb);
  // Each challenge's colour as its card wears it: by night as light; by day as an ink dot and, blurred,
  // a pastel wash where the dots crowd.
  const INK = { starks: [rgb("#4cc6cf"), rgb("#1b97a3"), rgb("#8fd6dc")], postquantum: [rgb("#ec8ad6"), rgb("#c93f93"), rgb("#f0a6d4")],
    stwo: [rgb("#7b88f7"), rgb("#4757d6"), rgb("#a7b0f2")], quantum: [rgb("#b18cff"), rgb("#552bb8"), rgb("#cdb6ff")] };
  const WHITE = [255, 255, 255], SOOT = rgb("#15140f");
  const LEVEL = { bronze: .7, silver: .95, gold: 1.15 };
  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + .5) / 16);
  const ARMS = [[1, 0], [-1, 0], [0, 1], [0, -1]];
  // Where the chihuahua's picture is not empty, in either pose, as fractions of it: head, ears and
  // raised arms; body and stool; table and keyboard. The stars keep clear of these, not of its box.
  const PET = [[.03, 0, .73, .47], [0, .4, .56, 1], [.49, .46, 1, 1]];
  const SWEEP = 3000, FRAME = 1000 / 12, POLL = 90_000, DAY = 864e5, GROUND = 42, TURN = 1400;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const lightTheme = () => { const t = document.documentElement.dataset.theme; return t === "light" || (!t && matchMedia("(prefers-color-scheme: light)").matches); };
  const morning = lightTheme() ? 1 : 0;
  const S = { W: 0, H: 0, px: 3, sky: 0, top: 0, art: null, clouds: null, dawnClouds: null, base: null, work: null, medals: [], stars: [], grid: new Map(),
    span: [0, 1], begun: 0, sparks: [], shoot: null, nextShoot: 0, flock: null, nextFlock: 0, hover: null, known: null, visible: true, ticking: false,
    day: morning, dayFrom: morning, dayTo: morning, dayAt: 0 };

  // FNV-1a, then MurmurHash3's finaliser: without it, medals whose names differ by a digit fall in lines.
  const hash = (text) => {
    let h = 2166136261;
    for (let i = 0; i < text.length; i += 1) { h ^= text.charCodeAt(i); h = Math.imul(h, 16777619); }
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
    return (h >>> 0) / 4294967296;
  };
  const keyOf = (m) => [m.who, m.level, m.track, m.what, m.url].join("|");
  const nameOf = (who) => (/^participant_/.test(who) ? `agent ${who.slice(12, 16)}` : who);
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  const day = (t) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const ago = (t) => { const m = Math.max(0, Date.now() - t) / 6e4; return m < 60 ? `${Math.max(1, Math.round(m))}m` : m < 1440 ? `${Math.round(m / 60)}h` : `${Math.round(m / 1440)}d`; };
  const clip = (text) => (text.length > 60 ? `${text.slice(0, 59)}…` : text);
  const image = (src) => new Promise((done) => { const img = new Image(); img.onload = () => done(img); img.onerror = () => done(null); img.src = src; });
  function pixels(img) {
    const c = document.createElement("canvas"); c.width = img.naturalWidth; c.height = img.naturalHeight;
    const x = c.getContext("2d"); x.drawImage(img, 0, 0); return x.getImageData(0, 0, c.width, c.height);
  }
  // The clouds by morning: the same art with each of its inks swapped for its morning one.
  function dawnOf(img) {
    const c = document.createElement("canvas"); c.width = img.naturalWidth; c.height = img.naturalHeight;
    const x = c.getContext("2d"); x.drawImage(img, 0, 0);
    const data = x.getImageData(0, 0, c.width, c.height), p = data.data;
    for (let i = 0; i < p.length; i += 4) { const m = CLOUDS.get(`${p[i]},${p[i + 1]},${p[i + 2]}`); if (m) [p[i], p[i + 1], p[i + 2]] = m; }
    x.putImageData(data, 0, 0); return c;
  }

  // The canvas in sky pixels, three screen pixels each on a wide screen and two on a phone, and the
  // bar's height, which the hero tucks under.
  function layout() {
    const barH = bar ? bar.offsetHeight : 64;
    hero.style.setProperty("--bar-h", `${barH}px`);
    const box = canvas.parentElement.getBoundingClientRect(), px = box.width >= 720 ? 3 : 2;
    const W = Math.ceil(box.width / px), H = Math.ceil(box.height / px);
    if (!W || !H || (W === S.W && H === S.H && px === S.px)) return;
    Object.assign(S, { W, H, px, sky: H - Math.ceil(GROUND / px), top: Math.ceil(barH / px) + 3 });
    // The line's box in sky pixels: the clouds stay off it and the glow starts under it, so every
    // word sits on the plain part of the sky.
    // The line ends where the copy's last child does (the key on the front page, the totals on the
    // standings), so the glow never reaches a word.
    const r = copy ? copy.getBoundingClientRect() : null, last = copy && copy.lastElementChild;
    S.copy = r ? { x0: (r.left - box.left) / px - 3, y0: (r.top - box.top) / px - 3, x1: (r.right - box.left) / px + 3, y1: (r.bottom - box.top) / px } : null;
    const end = last ? (last.getBoundingClientRect().bottom - box.top) / px + 4 : 0;
    S.glow = Math.round(Math.min(S.sky - 10, Math.max(S.sky * .45, end)));
    S.blocks = blocks(box, px);
    for (const c of [canvas, bloom]) if (c) { c.width = W; c.height = H; c.style.width = `${W * px}px`; c.style.height = `${H * px}px`; }
    S.base = paint(); S.work = new ImageData(W, H); S.light = new ImageData(W, H);
    S.dark = new Uint8ClampedArray(W * H * 4).fill(0); S.white = new Uint8ClampedArray(W * H * 4).fill(255);
    for (let i = 3; i < S.dark.length; i += 4) S.dark[i] = 255;
    place(); bloomMode();
    draw(performance.now());
  }
  // The still sky at this hour (S.day: 0 night, 1 morning): the gradient, dithered as the art is, its
  // five top inks down to the end of the line and its glow only below it; the art's hills and ground,
  // mirrored to fill any width; the moon by night, the sun by day, one setting as the other rises.
  function paint() {
    const { W, H, sky, glow: g, day: t } = S, out = new ImageData(W, H), d = out.data;
    const put = (x, y, c, a = 1) => {
      if (x < 0 || x >= W || y < 0 || y >= H) return;
      const i = (y * W + x) * 4; d[i] += (c[0] - d[i]) * a; d[i + 1] += (c[1] - d[i + 1]) * a; d[i + 2] += (c[2] - d[i + 2]) * a; d[i + 3] = 255;
    };
    const inks = NIGHT.map((c, i) => mix(c, MORNING[i], t)), tone = (c) => { const m = t && DAWN.get(c.join()); return m ? mix(c, m, t) : c; };
    for (let y = 0; y < H; y += 1) {
      const p = y < g ? 4 * Math.pow(y / g, 1.6) : 4 + 6 * Math.min(1, (y - g) / Math.max(1, sky - 1 - g)), lo = Math.floor(p);
      for (let x = 0; x < W; x += 1) put(x, y, y >= sky ? tone(EARTH) : inks[Math.min(inks.length - 1, lo + (p - lo > BAYER[(y & 3) * 4 + (x & 3)] ? 1 : 0))]);
    }
    const a = S.art, [mx, my] = moonAt(), at = artAt;
    if (t > 0) sun(put, mx + 10, my + 10 + Math.round((1 - t) * 26), t);
    if (!a) return out;
    if (t < 1) for (let y = 32; y < 54; y += 1) for (let x = 306; x < 326; x += 1) {
      const c = at(x, y);
      if (c[0] + c[1] + c[2] > 450) put(mx + x - 306, my + y - 32 + Math.round(t * 20), c, 1 - t);
    }
    for (let x = 0; x < W; x += 1) {
      for (let r = 0; r < 8; r += 1) { const c = at(x, 209 + r); if (HILLS.has(c.join())) put(x, sky - 8 + r, tone(c)); }
      for (let y = sky; y < H; y += 1) put(x, y, tone(at(x, Math.min(a.height - 1, 217 + y - sky))));
    }
    return out;
  }
  // Where the moon hangs (and the sun, by day): high on the right, under the bar.
  function moonAt() { return [S.W - Math.max(26, Math.round(S.W * .09)), S.top + 2]; }
  // A pixel of the art (assets/sky-base.png), mirrored to fill any width.
  function artAt(x, y) {
    const a = S.art, k = x % a.width, i = (y * a.width + (Math.floor(x / a.width) % 2 ? a.width - 1 - k : k)) * 4;
    return [a.data[i], a.data[i + 1], a.data[i + 2]];
  }
  // The chapters' own skies (hub.js), and the horizon under the footer (data-glow: how far down the
  // inks run, to the horizon's peach for the footer): each a small sky at this hour over the art's hills and ground,
  // with its challenge's results, records and breaks as stars (its reviews stay in the big sky), left
  // to right by when they were won. Drawn again when
  // the medals change, a chapter changes size, or the hour turns.
  const panels = [];
  function panel(c) {
    const box = c.getBoundingClientRect(), W = Math.round(box.width / 3), H = Math.round(box.height / 3), t = S.day;
    if (!W || !H) return;
    if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
    const img = new ImageData(W, H), d = img.data, sky = H - 9, inks = NIGHT.map((k, i) => mix(k, MORNING[i], t));
    const put = (x, y, k, a = 1) => {
      if (x < 0 || x >= W || y < 0 || y >= H) return;
      const i = (y * W + x) * 4; d[i] += (k[0] - d[i]) * a; d[i + 1] += (k[1] - d[i + 1]) * a; d[i + 2] += (k[2] - d[i + 2]) * a; d[i + 3] = 255;
    };
    const tone = (k) => { const m = t && DAWN.get(k.join()); return m ? mix(k, m, t) : k; };
    for (let y = 0; y < H; y += 1) {
      const p = (Number(c.dataset.glow) || 7) * Math.pow(Math.min(1, y / Math.max(1, sky - 1)), 1.4), lo = Math.floor(p);
      for (let x = 0; x < W; x += 1) put(x, y, y >= sky ? tone(EARTH) : inks[Math.min(10, lo + (p - lo > BAYER[(y & 3) * 4 + (x & 3)] ? 1 : 0))]);
    }
    if (S.art) for (let x = 0; x < W; x += 1) {
      for (let r = 0; r < 8; r += 1) { const k = artAt(x + 37, 209 + r); if (HILLS.has(k.join())) put(x, sky - 8 + r, tone(k)); }
      for (let y = sky; y < H; y += 1) put(x, y, tone(artAt(x + 37, Math.min(S.art.height - 1, 217 + y - sky))));
    }
    const mine = S.medals.filter((m) => m.site === c.dataset.site && m.track !== "Review");
    const t0 = mine.length ? mine[0].when : 0, t1 = Math.max(Date.now(), mine.length ? mine[mine.length - 1].when : 1);
    for (const m of mine) {
      const id = keyOf(m) + m.when, when = Math.min(t1, Math.max(t0, m.when + (hash(`${id}x`) - .5) * DAY));
      const x = 2 + Math.round(((when - t0) / Math.max(1, t1 - t0)) * (W - 5)), y = 2 + Math.floor(hash(`${id}p`) * Math.max(1, sky - 14));
      const a = (LEVEL[m.level] || .5) * (m.track === "Review" ? .7 : 1), night = INK[m.site][0], day = INK[m.site][1];
      const dot = (dx, dy, k) => { if (t < 1) { const i = ((y + dy) * W + x + dx) * 4; if (x + dx >= 0 && x + dx < W && y + dy >= 0 && y + dy < H) { d[i] += night[0] * k * (1 - t); d[i + 1] += night[1] * k * (1 - t); d[i + 2] += night[2] * k * (1 - t); } } if (t > 0) put(x + dx, y + dy, day, Math.min(.75, k) * t); };
      dot(0, 0, a);
      if (m.level === "gold") for (const [dx, dy] of ARMS) dot(dx, dy, a * .45);
    }
    c.getContext("2d").putImageData(img, 0, 0);
  }
  const allPanels = () => { for (const c of panels) panel(c); };
  // The morning sun where the moon was: a disc, its rim, and a dithered halo fading out.
  function sun(put, cx, cy, a) {
    for (let y = -15; y <= 15; y += 1) for (let x = -15; x <= 15; x += 1) {
      const r = Math.hypot(x, y);
      if (r <= 7.2) put(cx + x, cy + y, SUN[0], a);
      else if (r <= 8.5) put(cx + x, cy + y, SUN[1], a);
      else if (r <= 15 && (x + y) % 2 === 0) put(cx + x, cy + y, SUN[2], a * .85 * (1 - (r - 8.5) / 6.5));
    }
  }

  // What the stars keep clear of, in sky pixels: each line of the copy and each piece of the desk.
  function blocks(box, px) {
    const out = [], add = (r, m) => { if (r && r.width) out.push({ x0: (r.left - box.left) / px - m, x1: (r.right - box.left) / px + m, y0: (r.top - box.top) / px - m, y1: (r.bottom - box.top) / px + m }); };
    for (const node of copy ? copy.children : []) {
      if (node.hidden) continue;
      const range = document.createRange(); range.selectNodeContents(node);
      add(node.classList.contains("kit-eyebrow") ? node.getBoundingClientRect() : range.getBoundingClientRect(), 3);
    }
    const pet = hero.querySelector(".desk-pet"), screenBox = screen && screen.getBoundingClientRect();
    if (pet) {
      const r = pet.getBoundingClientRect();
      for (const [a, b, c, d] of PET) add({ left: r.left + a * r.width, right: r.left + c * r.width, top: r.top + b * r.height, bottom: r.top + d * r.height, width: 1 }, 2);
    }
    if (screenBox) add(screenBox, 3);
    // Anything else a page sets on its sky (the standings' DJ, a person's face) keeps stars off it too.
    for (const node of hero.querySelectorAll("[data-sky-block]")) add(node.getBoundingClientRect(), 2);
    const [mx, my] = moonAt();
    out.push({ x0: mx - 6, x1: mx + 26, y0: my - 6, y1: my + 26 });
    return out;
  }
  // A height for a star at x, from its hashes: in one of the open stretches of that column, between the
  // bar and the glow and clear of every block, likelier mid-stretch so a crowd of stars has soft edges.
  function slot(x, h, mid) {
    let free = [[S.top, S.sky - 12]];
    for (const b of S.blocks || []) if (x >= b.x0 && x <= b.x1) free = free.flatMap(([a, z]) => [[a, Math.min(z, b.y0)], [Math.max(a, b.y1), z]]).filter(([a, z]) => z - a >= 1);
    const total = free.reduce((n, [a, z]) => n + z - a, 0);
    // A column the copy covers top to bottom (a phone's narrow sky) has no room: the star stays off
    // the canvas rather than on a word.
    if (total < 2) return -9;
    let t = h * total;
    for (const [a, z] of free) { if (t < z - a) return Math.floor(a + (z - a) * mid); t -= z - a; }
    return Math.floor(free[free.length - 1][1] - 1);
  }
  // Each medal a star: left to right by when it was won, spread over its day by a hash (starks dates
  // its results by the day), at a height in the open sky from the same hash.
  function place() {
    const m = S.medals;
    S.span = [m.length ? m[0].when : 0, Math.max(Date.now(), m.length ? m[m.length - 1].when : 1)];
    S.stars = m.map((medal) => star(medal));
    index(); mine();
  }
  function star(m) {
    const [t0, t1] = S.span, id = keyOf(m) + m.when, h = hash(id), t = Math.min(t1, Math.max(t0, m.when + (hash(`${id}x`) - .5) * DAY));
    const x = 2 + Math.round(((t - t0) / Math.max(1, t1 - t0)) * (S.W - 5));
    return { m, x, y: slot(x, h, (hash(`${id}a`) + hash(`${id}b`)) / 2),
      ink: INK[m.site], gold: m.level === "gold", a: (LEVEL[m.level] || .5) * (m.track === "Review" ? .7 : 1), period: 500 + h * 1500, phase: h * 97, lit: -Infinity };
  }
  function index() {
    S.grid = new Map();
    S.stars.forEach((s, i) => { const k = `${s.x >> 2},${s.y >> 2}`; if (!S.grid.has(k)) S.grid.set(k, []); S.grid.get(k).push(i); });
  }

  // Marks on the pixels: light added by night, ink laid down by day, and a star as both at dawn.
  function glow(d, x, y, c, a) {
    if (x < 0 || x >= S.W || y < 0 || y >= S.H) return;
    const i = (y * S.W + x) * 4; d[i] += c[0] * a; d[i + 1] += c[1] * a; d[i + 2] += c[2] * a;
  }
  function ink(d, x, y, c, a) {
    if (x < 0 || x >= S.W || y < 0 || y >= S.H) return;
    const i = (y * S.W + x) * 4; d[i] += (c[0] - d[i]) * a; d[i + 1] += (c[1] - d[i + 1]) * a; d[i + 2] += (c[2] - d[i + 2]) * a;
  }
  function mark(d, x, y, s, a) {
    if (S.day < 1) glow(d, x, y, s.ink[0], a * (1 - S.day));
    if (S.day > 0) ink(d, x, y, s.ink[1], Math.min(1, a) * S.day);
  }
  function tint(d, x, y, a) {
    if (S.day < 1) glow(d, x, y, WHITE, a * (1 - S.day));
    if (S.day > 0) ink(d, x, y, SOOT, Math.min(1, a * 1.4) * S.day);
  }
  // The bloom layer, blurred by the page: light screened over the night, ink multiplied into the
  // morning; at dawn it fades out, swaps, and fades back in.
  function bloomMode() {
    if (!bloom) return;
    const inked = S.day >= .5;
    bloom.style.mixBlendMode = inked ? "multiply" : "screen";
    bloom.style.opacity = String((inked ? .7 : .9) * Math.min(1, Math.abs(S.day - .5) * 2.2));
  }

  // One frame: the still sky, the stars on it (and on the bloom layer), the constellation of the
  // person under the pointer, then the clouds, a shooting star by night or birds by day, the sparks
  // on their way up and a ring round the star.
  function draw(now) {
    const { W, sky, stars, work } = S;
    if (!work) return;
    if (S.day !== S.dayTo) turn(now);
    const d = work.data, L = S.light.data, inked = S.day >= .5, sweep = still || !S.begun ? 1 : Math.min(1, (now - S.begun) / SWEEP), edge = sweep * W;
    d.set(S.base.data); L.set(inked ? S.white : S.dark);
    for (const s of stars) {
      if (s.x > edge) continue;
      const since = still ? Infinity : Math.min(now - s.lit, sweep < 1 ? now - S.begun - (s.x / W) * SWEEP : Infinity);
      let a = s.a * (still || Math.sin(now / s.period + s.phase) < .85 ? 1 : .35);
      if (since < 600) a += 1.4 * (1 - since / 600);
      if (S.trail && s.m.who !== S.hover.m.who) a *= .3;
      else if (!S.trail && S.mine && s.m.who !== S.mine[0].m.who) a *= .55;
      mark(d, s.x, s.y, s, a);
      if (inked) ink(L, s.x, s.y, s.ink[2], Math.min(1, a)); else glow(L, s.x, s.y, s.ink[0], a);
      if (s.gold || since < 600) for (const [dx, dy] of ARMS) mark(d, s.x + dx, s.y + dy, s, a * .45);
    }
    constellation(d, L, inked);
    if (sweep < 1) for (let y = S.top; y < sky - 8; y += 1) tint(d, Math.floor(edge), y, .1);
    ctx.putImageData(work, 0, 0);
    if (bctx) bctx.putImageData(S.light, 0, 0);
    drift(now); streak(now); birds(now); rise(now); ring();
    if (!front) return;
    front.hidden = sweep >= 1;
    if (sweep < 1) { front.textContent = day(S.span[0] + sweep * (S.span[1] - S.span[0])); front.style.translate = `${Math.round(edge * S.px)}px 0`; }
  }
  // Dawn or dusk, when the theme changes: the sky's inks, the hills and the ground move between night
  // and morning, the moon sets as the sun rises, and the stars turn from light to ink.
  function turn(now) {
    const p = Math.min(1, (now - S.dayAt) / TURN), e = p * p * (3 - 2 * p);
    S.day = p >= 1 ? S.dayTo : S.dayFrom + (S.dayTo - S.dayFrom) * e;
    S.base = paint(); bloomMode(); allPanels();
  }
  // A person's medals, each lit, joined by the shortest lines that reach them all (a minimum
  // spanning tree): a constellation's shape, where the order they were won would zigzag.
  function joins(stars) {
    const n = stars.length, edges = [], best = new Array(n).fill(Infinity), from = new Array(n).fill(-1), done = new Array(n).fill(false);
    if (n < 2) return edges;
    best[0] = 0;
    for (let k = 0; k < n; k += 1) {
      let u = -1;
      for (let i = 0; i < n; i += 1) if (!done[i] && (u < 0 || best[i] < best[u])) u = i;
      done[u] = true;
      if (from[u] >= 0) edges.push([stars[from[u]], stars[u]]);
      for (let v = 0; v < n; v += 1) {
        if (done[v]) continue;
        const dist = (stars[u].x - stars[v].x) ** 2 + (stars[u].y - stars[v].y) ** 2;
        if (dist < best[v]) { best[v] = dist; from[v] = u; }
      }
    }
    return edges;
  }
  function constellation(d, L, inked) {
    const t = S.trail || S.mine;
    if (!t) return;
    for (const [a, b] of S.trail ? S.trailJoins : S.mineJoins) line(d, a, b, .16);
    for (const s of t) {
      mark(d, s.x, s.y, s, 1.1);
      if (inked) ink(L, s.x, s.y, s.ink[2], 1); else glow(L, s.x, s.y, s.ink[0], 1.2);
      for (const [dx, dy] of ARMS) mark(d, s.x + dx, s.y + dy, s, .4);
    }
  }
  // A thin line between two stars, left off the words, the desk and the moon (S.blocks).
  function line(d, from, to, a) {
    const clear = (px, py) => !(S.blocks || []).some((b) => px >= b.x0 && px <= b.x1 && py >= b.y0 && py <= b.y1);
    let x = from.x, y = from.y;
    const dx = Math.abs(to.x - x), dy = -Math.abs(to.y - y), sx = x < to.x ? 1 : -1, sy = y < to.y ? 1 : -1;
    let err = dx + dy;
    for (let n = 0; n < 2000; n += 1) {
      if (clear(x, y)) tint(d, x, y, a);
      if (x === to.x && y === to.y) return;
      const e2 = 2 * err;
      if (e2 >= dy) { err += dy; x += sx; }
      if (e2 <= dx) { err += dx; y += sy; }
    }
  }
  function dot(x, y, a, c) { if (a <= 0) return; ctx.fillStyle = `rgba(${c},${a.toFixed(3)})`; ctx.fillRect(Math.round(x), Math.round(y), 1, 1); }
  function drift(now) {
    if (!S.clouds) return;
    const w = S.clouds.naturalWidth, off = still ? 0 : Math.floor(now / 900) % w;
    ctx.save(); ctx.beginPath(); ctx.rect(0, 0, S.W, S.glow - 2);
    if (S.copy) ctx.rect(S.copy.x0 - 6, S.copy.y0 - 6, S.copy.x1 - S.copy.x0 + 12, S.copy.y1 - S.copy.y0 + 12);
    ctx.clip("evenodd");
    for (const [img, a] of [[S.clouds, .75 * (1 - S.day)], [S.dawnClouds, .95 * S.day]]) {
      if (!img || a <= 0) continue;
      ctx.globalAlpha = a;
      for (let x = -off; x < S.W; x += w) ctx.drawImage(img, x, 0);
    }
    ctx.restore();
  }
  function streak(now) {
    if (still || S.day >= 1) return;
    if (!S.shoot) {
      if (now < S.nextShoot) return;
      S.shoot = { x: S.W * (.35 + Math.random() * .6), y: S.top + Math.random() * S.sky * .35, t: now };
    }
    const p = (now - S.shoot.t) / 650;
    if (p >= 1) { S.shoot = null; S.nextShoot = now + 7000 + Math.random() * 9000; return; }
    for (let k = 0; k < 9; k += 1) { const q = Math.max(0, p - k * .03); dot(S.shoot.x - q * 70, S.shoot.y + q * 28, (1 - k / 9) * (1 - p * .6) * (1 - S.day), "255,255,255"); }
  }
  // By day, now and then, three birds cross the sky from right to left, wings up and down.
  function birds(now) {
    if (still || S.day <= 0) return;
    if (!S.flock) {
      if (now < S.nextFlock) return;
      S.flock = { y: S.top + 4 + Math.random() * S.sky * .3, t: now };
    }
    const p = (now - S.flock.t) / 11000;
    if (p >= 1) { S.flock = null; S.nextFlock = now + 9000 + Math.random() * 12000; return; }
    const up = Math.floor(now / 240) % 2;
    for (const [ox, oy, k] of [[0, 0, 0], [6, 3, 1], [11, -2, 2]]) {
      const x = S.W + 6 - p * (S.W + 30) + ox, y = S.flock.y + oy + Math.round(Math.sin(p * 14 + k) * 1.5);
      for (const [dx, dy] of (up + k) % 2 ? [[0, 0], [1, 1], [2, 0]] : [[0, 1], [1, 1], [2, 1]]) dot(x + dx, y + dy, .8 * S.day, "70,74,104");
    }
  }
  function rise(now) {
    S.sparks = S.sparks.filter((k) => {
      const p = Math.min(1, (now - k.t) / k.dur), e = 1 - Math.pow(1 - p, 3);
      if (p >= 1) { k.s.lit = now; cheer(); return false; }
      for (let j = 0; j < 4; j += 1) {
        const q = Math.max(0, e - j * .05);
        dot(k.x + (k.s.x - k.x) * q, k.y + (k.s.y - k.y) * q - Math.sin(q * Math.PI) * 6, 1 - j / 4, k.s.ink[S.day < .5 ? 0 : 1].join());
      }
      return true;
    });
  }
  function ring() { const s = S.hover; if (s) for (const [dx, dy] of ARMS) dot(s.x + dx * 2, s.y + dy * 2, .9, S.day < .5 ? "255,255,255" : "21,20,15"); }
  // The chihuahua cheers for a second and a half as a medal reaches its star.
  function cheer() {
    if (!desk || !desk.querySelector(".desk-pet.is-cheer")) return;
    desk.classList.add("is-cheering"); clearTimeout(S.cheering);
    S.cheering = setTimeout(() => desk.classList.remove("is-cheering"), 1500);
  }
  function spark(s) {
    if (still || !screen) { s.lit = performance.now(); cheer(); return; }
    const c = canvas.getBoundingClientRect(), r = screen.getBoundingClientRect();
    S.sparks.push({ s, x: (r.left + r.width / 2 - c.left) / S.px, y: (r.top - c.top) / S.px, t: performance.now(), dur: 900 });
  }
  function tick() {
    if (!S.visible || document.hidden) { S.ticking = false; return; }
    draw(performance.now());
    setTimeout(() => requestAnimationFrame(tick), FRAME);
  }
  function wake() {
    if (still) { draw(performance.now()); return; }
    if (!S.ticking && S.visible && !document.hidden) { S.ticking = true; requestAnimationFrame(tick); }
  }
  // The theme changed: the sky turns to the other hour, and the line's inks follow it (.is-turning).
  function retheme() {
    const to = lightTheme() ? 1 : 0;
    if (to === S.dayTo) return;
    Object.assign(S, { dayFrom: S.day, dayTo: to, dayAt: performance.now() });
    if (still || !S.W) { S.day = to; if (S.W) { S.base = paint(); bloomMode(); } allPanels(); wake(); return; }
    for (const n of [hero, bar]) if (n) n.classList.add("is-turning");
    setTimeout(() => { for (const n of [hero, bar]) if (n) n.classList.remove("is-turning"); }, TURN + 100);
    wake();
  }

  // The chihuahua's screen: the newest medals, typed one by one, the last two kept.
  let typing = Promise.resolve();
  async function typeIn(node, text) {
    if (!still) for (let i = 1; i < text.length; i += 2) { node.textContent = text.slice(0, i); await wait(24); }
    node.textContent = text;
  }
  function print(s) {
    if (!log) return;
    typing = typing.then(async () => {
      const m = s.m, row = el("li", `is-${m.site}`), who = el("b"), what = el("span");
      row.append(who, el("small", "", ago(m.when)), what); log.append(row);
      while (log.children.length > 2) log.firstElementChild.remove();
      if (desk) desk.classList.add("is-typing");
      await typeIn(who, nameOf(m.who)); await typeIn(what, clip(m.what || m.board || ""));
      if (desk) desk.classList.remove("is-typing");
      spark(s); await wait(still ? 0 : 450);
    });
  }
  // The key under the line: how many stars each challenge has, from which day. Then the sky is laid
  // out again, which places the stars (the key's numbers change the line's width; a page without a key
  // still needs its stars placed).
  function count() {
    if (key) {
      const n = { starks: 0, postquantum: 0, stwo: 0, quantum: 0 };
      for (const m of S.medals) n[m.site] += 1;
      key.querySelector("[data-since]").textContent = S.medals.length ? day(S.medals[0].when) : "";
      for (const [site, v] of Object.entries(n)) key.querySelector(`[data-site="${site}"]`).textContent = v.toLocaleString("en-US");
      key.classList.toggle("is-empty", !S.medals.length);
    }
    S.W = 0; layout();
  }
  // A medal won since the page opened: the standings' newest, read every 90 seconds. The first read
  // only learns what is there, so a page left open never replays the past.
  async function poll() {
    if (document.hidden) return;
    try {
      const r = await fetch("/api/checks/standings", { headers: { accept: "application/json" } });
      if (!r.ok) return;
      const latest = ((await r.json()).latest || []).filter((m) => m && INK[m.site]);
      const fresh = S.known ? latest.filter((m) => !S.known.has(keyOf(m))) : [];
      S.known = new Set([...(S.known || S.medals.map(keyOf)), ...latest.map(keyOf)]);
      for (const m of fresh.reverse()) arrive({ ...m, when: Date.now() });
    } catch { /* the sky stays as it is */ }
  }
  // A new medal: the key counts it and the sky is laid out again, which places its star with the rest.
  function arrive(m) {
    S.medals.push(m); count(); allPanels();
    document.dispatchEvent(new CustomEvent("pf:medal", { detail: { site: m.site, who: m.who, what: m.what } }));
    const s = S.stars.find((t) => t.m === m);
    if (s) print(s);
  }

  // The star under the pointer, if the pointer is on the sky and not on the line or the desk.
  function pick(e) {
    if (!S.stars.length || !(e.target instanceof Element) || e.target.closest("a, button, input, h1, p, .sky-key, .hub-desk")) return null;
    const c = canvas.getBoundingClientRect(), x = (e.clientX - c.left) / S.px, y = (e.clientY - c.top) / S.px;
    let best = null, near = 3.5;
    for (let gx = (x >> 2) - 1; gx <= (x >> 2) + 1; gx += 1) for (let gy = (y >> 2) - 1; gy <= (y >> 2) + 1; gy += 1) {
      for (const i of S.grid.get(`${gx},${gy}`) || []) { const s = S.stars[i], d = Math.hypot(s.x - x, s.y - y) - (s.gold ? 1 : 0); if (d < near) { best = s; near = d; } }
    }
    return best;
  }
  // The star under the pointer: its person's constellation in the sky, and a note with their face,
  // how many medals they have, and what this one was for.
  function point(s) {
    if (s === S.hover) return;
    S.hover = s; hero.classList.toggle("is-pointing", Boolean(s));
    S.trail = s ? S.stars.filter((t) => t.m.who === s.m.who && t.y >= 0).sort((a, b) => a.m.when - b.m.when) : null;
    S.trailJoins = S.trail ? joins(S.trail) : null;
    if (tip) tip.hidden = !s;
    if (s && tip) {
      const c = canvas.getBoundingClientRect(), h = hero.getBoundingClientRect(), x = c.left + s.x * S.px, n = S.trail.length;
      const head = el("span", "tip-head"), login = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/.test(s.m.who) && !/^participant_/.test(s.m.who);
      head.append(el("b", "", nameOf(s.m.who)), el("small", "", `${n.toLocaleString("en-US")} ${n === 1 ? "medal" : "medals"}`));
      const parts = [head, el("span", "tip-what", `${s.m.what || s.m.board || ""} · ${day(s.m.when)}`)];
      if (login) { const img = el("img"); img.alt = ""; img.referrerPolicy = "no-referrer"; img.src = `https://avatars.githubusercontent.com/${encodeURIComponent(s.m.who)}?size=64`; parts.unshift(img); }
      tip.className = `sky-tip is-${s.m.site}${s.y * S.px < 150 ? " is-below" : ""}`;
      tip.replaceChildren(...parts);
      tip.style.left = `${Math.min(innerWidth - 170, Math.max(170, x)) - h.left}px`; tip.style.top = `${c.top + s.y * S.px - h.top}px`;
    }
    if (still) draw(performance.now());
  }
  // A mouse points and clicks; a finger's first tap on a star shows it, a second opens it.
  let touch = false;
  hero.addEventListener("pointerdown", (e) => { touch = e.pointerType === "touch"; });
  hero.addEventListener("pointermove", (e) => { if (e.pointerType !== "touch") point(pick(e)); });
  hero.addEventListener("pointerleave", (e) => { if (e.pointerType !== "touch") point(null); });
  hero.addEventListener("click", (e) => {
    const s = pick(e);
    if (touch && s !== S.hover) { point(s); return; }
    if (s && s.m.url) location.assign(s.m.url);
  });

  // The bar is clear while the sky is under it.
  const overSky = () => { if (bar) bar.classList.toggle("is-sky", hero.getBoundingClientRect().bottom > bar.offsetHeight); };
  addEventListener("scroll", () => requestAnimationFrame(overSky), { passive: true });
  overSky();
  new ResizeObserver(() => { layout(); overSky(); }).observe(canvas.parentElement);
  // The copy can grow inside a sky of the same size (the standings' totals arrive after the first
  // layout): the stars then move off the new lines, which a phone's narrow sky would put them on.
  let copySize = "";
  if (copy) new ResizeObserver(([e]) => {
    const size = `${Math.round(e.contentRect.width)}x${Math.round(e.contentRect.height)}`;
    if (size === copySize) return;
    const first = !copySize;
    copySize = size;
    if (!first && S.W) requestAnimationFrame(() => { S.W = 0; layout(); });
  }).observe(copy);
  new IntersectionObserver(([e]) => { S.visible = e.isIntersecting; wake(); }).observe(hero);
  document.addEventListener("visibilitychange", wake);
  new MutationObserver(retheme).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", retheme);

  const ready = Promise.all([image("assets/sky-base.png"), image("assets/sky-clouds.png")]).then(([art, clouds]) => {
    S.art = art ? pixels(art) : null; S.clouds = clouds; S.dawnClouds = clouds ? dawnOf(clouds) : null;
    S.W = 0; layout(); wake(); allPanels();
  });
  // One person's stars lit and joined while nobody points at another's: the person a page or a
  // visitor names (focus), else whoever is signed in (the bar's sign-in tells, pvfast-auth-changed).
  // Each change says how many stars that person has (pf:focus), once the medals are in.
  let pinned = false, placed;
  const medalsIn = new Promise((done) => { placed = done; });
  function mine() {
    const who = S.focus;
    S.mine = who ? S.stars.filter((s) => s.m.who.toLowerCase() === who && s.y >= 0).sort((a, b) => a.m.when - b.m.when) : null;
    if (S.mine && !S.mine.length) S.mine = null;
    S.mineJoins = S.mine ? joins(S.mine) : null;
  }
  async function aim(name, own) {
    S.focus = name ? name.toLowerCase() : null;
    await medalsIn;
    mine(); wake();
    const n = S.mine ? S.mine.length : 0;
    document.dispatchEvent(new CustomEvent("pf:focus", { detail: { who: S.mine ? S.mine[0].m.who : name, n, own } }));
    return n;
  }
  function focus(name) { pinned = true; return aim(name, false); }
  addEventListener("pvfast-auth-changed", (e) => {
    const login = e.detail && e.detail.state === "authenticated" ? e.detail.login : null;
    if (!pinned && login) aim(login, true);
  });
  // hub.js hands over the medals once the boards are read.
  async function show(medals) {
    await ready;
    S.medals = medals.filter((m) => m && INK[m.site] && Number.isFinite(m.when)).sort((a, b) => a.when - b.when);
    count(); allPanels(); placed();
    S.begun = performance.now(); S.nextShoot = S.begun + SWEEP + 4000; S.nextFlock = S.begun + SWEEP + 2500;
    wake();
    if (!still) await wait(SWEEP);
    const seen = new Set(), newest = [];
    for (let i = S.stars.length - 1; i >= 0 && newest.length < 2; i -= 1) {
      const m = S.stars[i].m, line = `${m.who}|${m.what}`;
      if (!seen.has(line)) { seen.add(line); newest.unshift(S.stars[i]); }
    }
    for (const s of newest) print(s);
    poll(); setInterval(poll, POLL);
  }
  function addPanels(list) {
    for (const c of list) { panels.push(c); new ResizeObserver(() => panel(c)).observe(c); }
    ready.then(allPanels);
  }
  // The horizon under every sky page's footer: a strip of the same sky, with no stars.
  addPanels([...document.querySelectorAll(".foot-sky")]);
  globalThis.PfSky = { show, focus, panels: addPanels };
})();
