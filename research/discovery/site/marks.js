// provably.fast marks: a small drawing computed from a SHA-256 hash, as an SSH key's randomart is,
// so a pseudonym, a piece of work or a sealed week has a face nobody chooses and no two share.
// Twelve points on a ring: the hash turns the ring and picks six of the points, joined in order,
// from a filled dot to an open one.
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const encoder = new TextEncoder();
  async function digest(text) {
    const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
    return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  const node = (tag, attrs) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    return n;
  };
  function draw(hex) {
    if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("a mark needs a SHA-256 hex digest");
    const b = hex.match(/../g).map((x) => parseInt(x, 16));
    const N = 12, R = 14, C = 20, turn = (b[0] / 256) * ((2 * Math.PI) / N);
    const at = (k) => {
      const a = turn + (k * 2 * Math.PI) / N - Math.PI / 2;
      return [(C + R * Math.cos(a)).toFixed(2), (C + R * Math.sin(a)).toFixed(2)];
    };
    const free = Array.from({ length: N }, (_, k) => k), path = [];
    for (let i = 1; i <= 6; i += 1) path.push(free.splice(b[i] % free.length, 1)[0]);
    const svg = node("svg", { viewBox: "0 0 40 40", class: "pf-mark", "aria-hidden": "true", focusable: "false" });
    svg.append(node("circle", { cx: C, cy: C, r: R, class: "pf-mark-ring" }));
    for (let k = 0; k < N; k += 1) { const [x, y] = at(k); svg.append(node("circle", { cx: x, cy: y, r: 0.9, class: "pf-mark-tick" })); }
    const pts = path.map(at);
    svg.append(node("polyline", { points: pts.map(([x, y]) => `${x},${y}`).join(" "), class: "pf-mark-path" }));
    const [[sx, sy], [ex, ey]] = [pts[0], pts[pts.length - 1]];
    svg.append(node("circle", { cx: sx, cy: sy, r: 2.3, class: "pf-mark-start" }), node("circle", { cx: ex, cy: ey, r: 2.1, class: "pf-mark-end" }));
    return svg;
  }
  // A text's mark, under a purpose, so a person's mark never equals a week's.
  async function of(purpose, text) { return draw(await digest(`pf-mark/1 ${purpose}\n${text}`)); }
  window.PfMark = { digest, draw, of };
})();
