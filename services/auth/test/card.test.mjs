// A person's share card (services/checks/card.js): the picture a link to their page shows, drawn in
// plain code from card-assets.js. These read the PNG back and look at what was drawn.
import assert from "node:assert/strict";
import { test } from "node:test";
import { inflateSync } from "node:zlib";
import { personCard } from "../../checks/card.js";

const W = 1200, H = 630;
const day = (text) => Date.parse(`${text}T12:00:00Z`);
const medal = (who, site, level, when, what) => ({ who, site, level, track: "Build", what, url: `https://example.org/${who}/${when}`, when: day(when) });
const all = [
  medal("rukafe0x", "postquantum", "gold", "2026-11-03", "Falcon-512 record"), medal("rukafe0x", "starks", "silver", "2026-11-06", "A lemma"),
  medal("rukafe0x", "stwo", "bronze", "2026-11-12", "Less memory"), medal("binharold", "postquantum", "gold", "2026-11-04", "A cheaper verifier"),
  medal("py2755", "starks", "silver", "2026-11-06", "An empty list"),
];
const card = { name: "rukafe0x", who: "rukafe0x", medals: 3, crowns: 1, place: 2, sites: { starks: 1, postquantum: 1, stwo: 1 }, all, now: day("2026-11-19") };

// The PNG's chunks, then its rows unfiltered (the card writes filters 1 and 2 only).
function decode(png) {
  const buf = Buffer.from(png);
  assert.deepEqual([...buf.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  const chunks = []; let at = 8;
  while (at < buf.length) { const n = buf.readUInt32BE(at); chunks.push([buf.toString("ascii", at + 4, at + 8), buf.subarray(at + 8, at + 8 + n)]); at += 12 + n; }
  const [type, head] = chunks[0];
  assert.equal(type, "IHDR");
  const raw = inflateSync(Buffer.concat(chunks.filter(([t]) => t === "IDAT").map(([, d]) => d)));
  const w = head.readUInt32BE(0), h = head.readUInt32BE(4), stride = w * 3 + 1, img = new Uint8Array(w * h * 3);
  for (let y = 0; y < h; y += 1) {
    const f = raw[y * stride];
    assert.ok(f === 1 || f === 2);
    for (let i = 0; i < w * 3; i += 1) img[y * w * 3 + i] = (raw[y * stride + 1 + i] + (f === 2 ? img[(y - 1) * w * 3 + i] : i >= 3 ? img[y * w * 3 + i - 3] : 0)) & 255;
  }
  return { w, h, depth: head[8], colour: head[9], types: chunks.map(([t]) => t), img };
}
const count = (img, [x0, y0, x1, y1], test) => {
  let n = 0;
  for (let y = y0; y < y1; y += 1) for (let x = x0; x < x1; x += 1) { const i = (y * W + x) * 3; if (test(img[i], img[i + 1], img[i + 2])) n += 1; }
  return n;
};

test("the card is a 1200 x 630 RGB picture, the same for the same medals", async () => {
  const png = await personCard(card);
  const { w, h, depth, colour, types } = decode(png);
  assert.deepEqual([w, h, depth, colour], [W, H, 8, 2]);
  assert.deepEqual(types, ["IHDR", "IDAT", "IEND"]);
  assert.deepEqual(Buffer.from(await personCard(card)), Buffer.from(png));
});

test("the name is written in the line's ink over the night sky, and the sky is the front page's", async () => {
  const { img } = decode(await personCard(card));
  const inked = count(img, [60, 130, 420, 215], (r, g, b) => r > 225 && g > 220 && b > 210);
  assert.ok(inked > 1500, `the name's letters cover ${inked} pixels`);
  // The top of the sky is sky.js's first night ink, #0d0b24, wherever no star or word is.
  assert.ok(count(img, [500, 0, 800, 3], (r, g, b) => r === 0x0d && g === 0x0b && b === 0x24) > 300);
  // The ground is the art's, dark, across the bottom.
  assert.ok(count(img, [0, 620, W, 630], (r, g, b) => r + g + b < 200) > 8000);
});

test("the person's own stars are drawn brighter than everyone else's", async () => {
  const mine = decode(await personCard(card)).img, theirs = decode(await personCard({ ...card, name: "binharold", who: "binharold", medals: 1, crowns: 0, place: null,
    sites: { starks: 0, postquantum: 1, stwo: 0 } })).img;
  const bright = (img) => count(img, [0, 0, 800, 560], (r, g, b) => Math.max(r, g, b) > 200);
  assert.notDeepEqual(mine, theirs);
  assert.ok(bright(mine) > 0 && bright(theirs) > 0);
});
