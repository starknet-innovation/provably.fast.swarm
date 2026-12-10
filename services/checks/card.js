// A person's share card (GET /api/checks/card/<name>.png, the picture a link to their page shows):
// the front page's night sky (sky.js) with every medal as a faint star and theirs lit and joined in
// the order they were won, their name, medals, crowns and place, and the chihuahua cheering. Drawn
// here, in plain code, from the pictures and letters card-assets.html wrote out (card-assets.js), so a
// link preview gets its picture with no browser behind it. 1200 x 630, the sky in pixels of three.
import { ART, PET, MARK, FONTS } from "./card-assets.js";

const W = 1200, H = 630, PX = 3, SW = W / PX, SH = H / PX, GROUND = 42, DAY = 864e5;
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
// sky.js's night: the sky's inks top to horizon, the art's hills and earth, each challenge's light.
const NIGHT = ["#0d0b24", "#17133a", "#221c52", "#30276b", "#45358a", "#5d43a0", "#7b4fa8", "#a25ea8", "#c96f9f", "#e58a96", "#f2a98a"].map(rgb);
const HILLS = new Set(["58,45,108", "42,33,86"]), EARTH = rgb("#1a283f");
const LIGHT = { starks: rgb("#4cc6cf"), postquantum: rgb("#ec8ad6"), stwo: rgb("#7b88f7"), quantum: rgb("#b18cff") };
const LEVEL = { bronze: .7, silver: .95, gold: 1.15 };
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + .5) / 16);
const ARMS = [[1, 0], [-1, 0], [0, 1], [0, -1]];
// The letters' inks, as the share card of the front page (research/discovery/og/hub-card.html) has
// them on this sky: each 4.5:1 or more on the darkest ink a word can sit on.
const INK = rgb("#f2efe6"), INK_2 = rgb("#d2cce6");
const SITE_INK = { starks: rgb("#6fd5dc"), postquantum: rgb("#f3a9dd"), stwo: rgb("#a7b0ff"), quantum: rgb("#cdb6ff") };
const SITES = ["starks", "postquantum", "stwo", "quantum"];

// sky.js's hash: FNV-1a, then MurmurHash3's finaliser.
const hash = (text) => {
  let h = 2166136261;
  for (let i = 0; i < text.length; i += 1) { h ^= text.charCodeAt(i); h = Math.imul(h, 16777619); }
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
};

// The packed pictures and letters, opened once per isolate.
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const inflate = async (b64) => new Uint8Array(await new Response(new Blob([bytes(b64)]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer());
let opened = null;
const open = () => (opened ??= (async () => {
  const fonts = {};
  for (const [key, f] of Object.entries(FONTS)) fonts[key] = { ...f, alpha: await inflate(f.alpha) };
  return { art: { ...ART, rgba: await inflate(ART.rgba) }, pet: { ...PET, rgba: await inflate(PET.rgba) }, mark: { ...MARK, rgba: await inflate(MARK.rgba) }, fonts };
})());

// Letters: a line's width, and the line laid on the picture at a pen position and baseline.
function width(fonts, style, text) {
  const f = fonts[style]; let w = 0;
  for (const ch of text) w += (f.glyphs[ch] || f.glyphs["?"])[0] + f.tracking * f.size;
  return w;
}
function write(img, fonts, style, text, x, baseline, color) {
  const f = fonts[style]; let pen = x;
  for (const ch of text) {
    const [advance, x0, y0, w, h, at] = f.glyphs[ch] || f.glyphs["?"];
    const left = Math.round(pen + x0), top = Math.round(baseline + y0);
    for (let y = 0; y < h; y += 1) for (let x1 = 0; x1 < w; x1 += 1) {
      const a = f.alpha[at + y * w + x1] / 255, px = left + x1, py = top + y;
      if (!a || px < 0 || px >= W || py < 0 || py >= H) continue;
      const i = (py * W + px) * 3;
      for (let c = 0; c < 3; c += 1) img[i + c] += (color[c] - img[i + c]) * a;
    }
    pen += advance + f.tracking * f.size;
  }
  return pen;
}
// A picture with its own alpha laid on the card at x, y.
function lay(img, pic, x, y) {
  for (let py = 0; py < pic.h; py += 1) for (let px = 0; px < pic.w; px += 1) {
    const s = (py * pic.w + px) * 4, a = pic.rgba[s + 3] / 255, X = x + px, Y = y + py;
    if (!a || X < 0 || X >= W || Y < 0 || Y >= H) continue;
    const i = (Y * W + X) * 3;
    for (let c = 0; c < 3; c += 1) img[i + c] += (pic.rgba[s + c] - img[i + c]) * a;
  }
}

// The words: their name, then what they hold, then their medals by challenge. Each part's box, in
// card pixels, keeps the stars off it.
function words(fonts, card) {
  const parts = [], boxes = [];
  const brandW = width(fonts, "brand", "provably.fast");
  parts.push({ mark: true, x: 64, y: 42 }, { style: "brand", text: "provably.fast", x: 112, y: 70, color: INK });
  boxes.push([60, 38, 116 + brandW, 84]);
  const big = width(fonts, "name", card.name) <= 700, style = big ? "name" : "nameSmall", nameY = big ? 196 : 186;
  parts.push({ style, text: card.name, x: 62, y: nameY, color: INK });
  boxes.push([58, nameY - (big ? 60 : 44), 66 + width(fonts, style, card.name), nameY + (big ? 18 : 13)]);
  const said = [[String(card.medals), "figure", INK], [card.medals === 1 ? " medal" : " medals", "word", INK_2]];
  if (card.crowns) said.push([" · ", "word", INK_2], [String(card.crowns), "figure", INK], [card.crowns === 1 ? " crown" : " crowns", "word", INK_2]);
  if (card.place) said.push([" · ", "word", INK_2], [`#${card.place}`, "figure", INK], [" in the standings", "word", INK_2]);
  let x = 64;
  for (const [text, s, color] of said) { parts.push({ style: s, text, x, y: 252, color }); x += width(fonts, s, text); }
  boxes.push([60, 224, x + 4, 262]);
  x = 64;
  for (const site of SITES) {
    if (!card.sites[site]) continue;
    const text = `${site} ${card.sites[site].toLocaleString("en-US")}`;
    parts.push({ square: SITE_INK[site], x: Math.round(x), y: 291 }, { style: "site", text, x: x + 20, y: 304, color: SITE_INK[site] });
    x += 20 + width(fonts, "site", text) + 28;
  }
  boxes.push([60, 284, x, 312]);
  return { parts, boxes, end: 312 };
}

// The sky at sky.js's night hour, in sky pixels: the dithered gradient down to the glow under the
// words, the moon, and the art's hills and ground, mirrored to fill the width.
function paint(art, glowAt) {
  const sky = SH - Math.ceil(GROUND / PX), out = new Uint8ClampedArray(SW * SH * 3);
  const at = (x, y) => { const k = x % art.w, i = (y * art.w + (Math.floor(x / art.w) % 2 ? art.w - 1 - k : k)) * 4; return [art.rgba[i], art.rgba[i + 1], art.rgba[i + 2]]; };
  const put = (x, y, c) => { if (x >= 0 && x < SW && y >= 0 && y < SH) out.set(c, (y * SW + x) * 3); };
  for (let y = 0; y < SH; y += 1) {
    const p = y < glowAt ? 4 * Math.pow(y / glowAt, 1.6) : 4 + 6 * Math.min(1, (y - glowAt) / Math.max(1, sky - 1 - glowAt)), lo = Math.floor(p);
    for (let x = 0; x < SW; x += 1) put(x, y, y >= sky ? EARTH : NIGHT[Math.min(10, lo + (p - lo > BAYER[(y & 3) * 4 + (x & 3)] ? 1 : 0))]);
  }
  const moon = [SW - Math.max(26, Math.round(SW * .09)), 8];
  for (let y = 32; y < 54; y += 1) for (let x = 306; x < 326; x += 1) { const c = at(x, y); if (c[0] + c[1] + c[2] > 450) put(moon[0] + x - 306, moon[1] + y - 32, c); }
  for (let x = 0; x < SW; x += 1) {
    for (let r = 0; r < 8; r += 1) { const c = at(x, 209 + r); if (HILLS.has(c.join())) put(x, sky - 8 + r, c); }
    for (let y = sky; y < SH; y += 1) put(x, y, at(x, Math.min(art.h - 1, 217 + y - sky)));
  }
  return { out, sky, moon };
}

// Each medal a star, as sky.js places them: left to right by when it was won, spread over its day by
// a hash, at a height in the open sky from the same hash, clear of the words, the chihuahua and the
// moon, likelier mid-stretch.
const PET_PARTS = [[.03, 0, .73, .47], [0, .4, .56, 1], [.49, .46, 1, 1]];
function place(all, who, blocks, sky, now) {
  const medals = [...all].sort((a, b) => a.when - b.when);
  const t0 = medals.length ? medals[0].when : 0, t1 = Math.max(now, medals.length ? medals[medals.length - 1].when : 1);
  const top = 5, bottom = sky - 12;
  const slot = (x, h, mid) => {
    let free = [[top, bottom]];
    for (const b of blocks) if (x >= b.x0 && x <= b.x1) free = free.flatMap(([a, z]) => [[a, Math.min(z, b.y0)], [Math.max(a, b.y1), z]]).filter(([a, z]) => z - a >= 1);
    const total = free.reduce((n, [a, z]) => n + z - a, 0);
    if (total < 2) return top + Math.floor(h * (bottom - top));
    let t = h * total;
    for (const [a, z] of free) { if (t < z - a) return Math.floor(a + (z - a) * mid); t -= z - a; }
    return Math.floor(free[free.length - 1][1] - 1);
  };
  return medals.map((m) => {
    const id = [m.who, m.level, m.track, m.what, m.url].join("|") + m.when, h = hash(id);
    const t = Math.min(t1, Math.max(t0, m.when + (hash(`${id}x`) - .5) * DAY));
    const x = 2 + Math.round(((t - t0) / Math.max(1, t1 - t0)) * (SW - 5));
    return { m, x, y: slot(x, h, (hash(`${id}a`) + hash(`${id}b`)) / 2), ink: LIGHT[m.site], gold: m.level === "gold",
      a: (LEVEL[m.level] || .5) * (m.track === "Review" ? .7 : 1), theirs: m.who.toLowerCase() === who };
  });
}

// The shortest lines that join a person's stars (a minimum spanning tree, as sky.js joins them):
// a constellation's shape, where the order they were won would zigzag across the sky.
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
      const d = (stars[u].x - stars[v].x) ** 2 + (stars[u].y - stars[v].y) ** 2;
      if (d < best[v]) { best[v] = d; from[v] = u; }
    }
  }
  return edges;
}

// The stars as light: everyone's faint, theirs bright with a cross and joined by thin lines, and
// all of it again blurred and screened over the sky, as sky.js's bloom layer.
function light(out, stars, words) {
  const clear = (x, y) => !words.some((b) => x >= b.x0 && x <= b.x1 && y >= b.y0 && y <= b.y1);
  const bloom = new Float32Array(SW * SH * 3);
  const add = (buf, x, y, c, a) => { if (x < 0 || x >= SW || y < 0 || y >= SH) return; const i = (y * SW + x) * 3; buf[i] += c[0] * a; buf[i + 1] += c[1] * a; buf[i + 2] += c[2] * a; };
  for (const [from, to] of joins(stars.filter((s) => s.theirs))) {
    let { x, y } = from;
    const dx = Math.abs(to.x - x), dy = -Math.abs(to.y - y), sx = x < to.x ? 1 : -1, sy = y < to.y ? 1 : -1;
    for (let err = dx + dy, n = 0; n < 2000; n += 1) {
      if (clear(x, y)) add(out, x, y, [255, 255, 255], .16);
      if (x === to.x && y === to.y) break;
      const e2 = 2 * err;
      if (e2 >= dy) { err += dy; x += sx; }
      if (e2 <= dx) { err += dx; y += sy; }
    }
  }
  for (const s of stars) {
    const a = s.a * (s.theirs ? 1.1 : .35);
    add(out, s.x, s.y, s.ink, a); add(bloom, s.x, s.y, s.ink, s.theirs ? 1.2 : a);
    if (s.gold || s.theirs) for (const [dx, dy] of ARMS) add(out, s.x + dx, s.y + dy, s.ink, a * .4);
  }
  for (let pass = 0; pass < 2; pass += 1) for (const [w, h, step, along] of [[SW, SH, 3, 3 * SW], [SH, SW, 3 * SW, 3]]) {
    const line = new Float32Array(w * 3);
    for (let r = 0; r < h; r += 1) {
      const base = r * along;
      for (let k = 0; k < w; k += 1) for (let c = 0; c < 3; c += 1) {
        let sum = 0;
        for (let d = -2; d <= 2; d += 1) { const j = Math.min(w - 1, Math.max(0, k + d)); sum += bloom[base + j * step + c]; }
        line[k * 3 + c] = sum / 5;
      }
      for (let k = 0; k < w; k += 1) for (let c = 0; c < 3; c += 1) bloom[base + k * step + c] = line[k * 3 + c];
    }
  }
  for (let i = 0; i < out.length; i += 1) out[i] = 255 - ((255 - out[i]) * (255 - Math.min(255, bloom[i] * .9))) / 255;
}

// The card as a PNG: RGB, each row filtered against the one above when the sky repeats it, else
// against its left neighbour, then deflated.
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n += 1) { let c = n; for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (buf) => { let c = 0xffffffff; for (let i = 0; i < buf.length; i += 1) c = CRC[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function chunk(type, data) {
  const out = new Uint8Array(12 + data.length), view = new DataView(out.buffer);
  view.setUint32(0, data.length); out.set([...type].map((c) => c.charCodeAt(0)), 4); out.set(data, 8);
  view.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)));
  return out;
}
async function png(img) {
  const stride = W * 3 + 1, raw = new Uint8Array(stride * H);
  for (let y = 0; y < H; y += 1) {
    const row = y * stride, src = y * W * 3, up = y % PX !== 0;
    raw[row] = up ? 2 : 1;
    for (let i = 0; i < W * 3; i += 1) raw[row + 1 + i] = img[src + i] - (up ? img[src - W * 3 + i] : i >= 3 ? img[src + i - 3] : 0);
  }
  const z = new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new CompressionStream("deflate"))).arrayBuffer());
  const head = new Uint8Array(13), view = new DataView(head.buffer);
  view.setUint32(0, W); view.setUint32(4, H); head.set([8, 2, 0, 0, 0], 8);
  const parts = [new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", head), chunk("IDAT", z), chunk("IEND", new Uint8Array(0))];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0; for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

// card: { name (as shown), who (as the medals name them), medals, crowns, place (or null),
// sites: { starks, postquantum, stwo } (their medals on each), all (every medal, for the sky), now }.
export async function personCard(card) {
  const { art, pet, mark, fonts } = await open();
  const { parts, boxes, end } = words(fonts, card);
  const glowAt = Math.round(Math.min(SH - 24, Math.max((SH - 14) * .45, end / PX + 4)));
  const sky = paint(art, glowAt);
  const petX = W - pet.w - 52, petY = H - 10 - pet.h;
  const wordBlocks = boxes.map(([x0, y0, x1, y1]) => ({ x0: x0 / PX - 3, y0: y0 / PX - 3, x1: x1 / PX + 3, y1: y1 / PX + 3 }));
  const blocks = [...wordBlocks,
    ...PET_PARTS.map(([a, b, c, d]) => ({ x0: (petX + a * pet.w) / PX - 2, y0: (petY + b * pet.h) / PX - 2, x1: (petX + c * pet.w) / PX + 2, y1: (petY + d * pet.h) / PX + 2 })),
    { x0: sky.moon[0] - 6, x1: sky.moon[0] + 26, y0: sky.moon[1] - 6, y1: sky.moon[1] + 26 }];
  light(sky.out, place(card.all, card.who.toLowerCase(), blocks, sky.sky, card.now), wordBlocks);
  const img = new Uint8ClampedArray(W * H * 3);
  for (let y = 0; y < H; y += 1) for (let x = 0; x < W; x += 1) img.set(sky.out.subarray(((y / PX | 0) * SW + (x / PX | 0)) * 3, ((y / PX | 0) * SW + (x / PX | 0)) * 3 + 3), (y * W + x) * 3);
  lay(img, pet, petX, petY);
  for (const p of parts) {
    if (p.mark) lay(img, mark, p.x, p.y);
    else if (p.square) for (let y = 0; y < 12; y += 1) for (let x = 0; x < 12; x += 1) img.set(p.square, ((p.y + y) * W + p.x + x) * 3);
    else write(img, fonts, p.style, p.text, p.x, p.y, p.color);
  }
  return png(img);
}
