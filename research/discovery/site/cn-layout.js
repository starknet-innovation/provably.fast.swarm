// The research graph's layout (the constellation in v2.js), in a file of its own so a worker can run
// it: solved on the page, it held starks.provably.fast's research page for 0.5 s of a 0.7 s first
// draw at 1,674 records (25 November 2026). The page reads this file as a script too: its code keys
// the layouts the browser keeps, and it solves on the page where no worker can start.
(function () {
  "use strict";

  // A few hundred steps of springs, repulsion and anchors (time across, territory down) that
  // settle the same way every time for the same records. Past a few hundred records, two small
  // records push each other only within 132 px (side by side, the widest any rule below reaches for
  // them), found through a grid of that size; a record big enough to reach further still meets every
  // other. Every pair, 320 times over, held the page for 6.6 s at 1,657 records (starks.provably.fast,
  // 23 November 2026). The grid still took 2.1 s at 1,674 (25 November): it met every record in the
  // nine cells around each one, each pair twice, up to 264 px apart, through Math.hypot. Now each
  // pair of neighbouring cells meets once, only within 132 px, through Math.sqrt: 0.8 s.
  function cnLayout(nodes, links, bands) {
    const n = nodes.length, W = Math.min(1180, Math.max(760, n * 82)), H = Math.max(440, bands * 150 + 110);
    nodes.forEach((d, i) => {
      d.tx = 70 + (i / Math.max(1, n - 1)) * (W - 140);
      d.ty = bands > 1 ? 70 + (d.band + 0.5) * ((H - 140) / bands) : H / 2;
      d.x = d.tx; d.y = d.ty + (((i * 37) % 60) - 30); d.vx = 0; d.vy = 0;
    });
    // Keep the total spring strength bounded at hubs. Otherwise a large
    // fan-in can overshoot on every step and send records far outside the
    // viewport, making Fit shrink the whole graph into an invisible speck.
    const degree = new Map(nodes.map((d) => [d, 0]));
    for (const l of links) { degree.set(l.s, degree.get(l.s) + 1); degree.set(l.t, degree.get(l.t) + 1); }
    const pair = (a, b, alpha) => {
      let dx = b.x - a.x, dy = b.y - a.y; const d = Math.sqrt(dx * dx + dy * dy) || 0.01; dx /= d; dy /= d;
      // Repulsion has a floor at 24px: two records starting almost on top of each other would
      // otherwise be flung tens of thousands of px apart, and Fit would frame the outlier.
      const push = (2400 * alpha) / Math.max(d * d, 576);
      a.vx -= dx * push; a.vy -= dy * push; b.vx += dx * push; b.vy += dy * push;
      const min = a.r + b.r + 46;
      if (d < min) { const gap = (min - d) / 2; a.x -= dx * gap; a.y -= dy * gap; b.x += dx * gap; b.y += dy * gap; }
      const across = Math.abs(b.x - a.x);
      if (Math.abs(b.y - a.y) < 46 && across < 132) { const gap = (132 - across) / 2 * (b.x >= a.x ? 1 : -1); a.x -= gap * 0.5; b.x += gap * 0.5; }
    };
    const near = n > 300, reach = 132;
    const wide = nodes.map((d) => d.r * 2 + 46 > reach);
    const cell = (v) => Math.floor(v / reach);
    // A cell meets itself and four of its eight neighbours, (+1,-1), (+1,0), (+1,+1) and (0,+1), so
    // each pair of neighbouring cells is visited once.
    const ahead = [65535, 65536, 65537, 1];
    for (let t = 0; t < 320; t += 1) {
      const alpha = 1 - t / 320;
      if (!near) {
        for (let i = 0; i < n; i += 1) for (let j = i + 1; j < n; j += 1) pair(nodes[i], nodes[j], alpha);
      } else {
        const grid = new Map();
        for (let i = 0; i < n; i += 1) {
          if (wide[i]) continue;
          const key = cell(nodes[i].x) * 65536 + cell(nodes[i].y), list = grid.get(key);
          if (list) list.push(i); else grid.set(key, [i]);
        }
        const meet = (i, j) => {
          const a = nodes[i], b = nodes[j], dx = b.x - a.x, dy = b.y - a.y;
          if (dx * dx + dy * dy <= reach * reach) pair(a, b, alpha);
        };
        for (const [key, list] of grid) {
          for (let p = 0; p < list.length; p += 1) for (let q = p + 1; q < list.length; q += 1) meet(list[p], list[q]);
          for (const step of ahead) {
            const other = grid.get(key + step);
            if (other) for (const i of list) for (const j of other) meet(Math.min(i, j), Math.max(i, j));
          }
        }
        for (let i = 0; i < n; i += 1) {
          if (!wide[i]) continue;
          for (let j = 0; j < n; j += 1) if (j !== i && (!wide[j] || j > i)) pair(nodes[Math.min(i, j)], nodes[Math.max(i, j)], alpha);
        }
      }
      for (const l of links) {
        const dx = l.t.x - l.s.x, dy = l.t.y - l.s.y, d = Math.sqrt(dx * dx + dy * dy) || 1, k = ((d - 150) / d) * 0.04 * alpha / Math.max(1, degree.get(l.s) / 4, degree.get(l.t) / 4);
        l.s.vx += dx * k; l.s.vy += dy * k; l.t.vx -= dx * k; l.t.vy -= dy * k;
      }
      for (const d of nodes) { d.vx = (d.vx + (d.tx - d.x) * 0.05 * alpha) * 0.62; d.vy = (d.vy + (d.ty - d.y) * 0.035 * alpha) * 0.62; d.x += d.vx; d.y += d.vy; }
    }
    return { W, H };
  }
  // One layout: each record's size and territory in order, the links between them as index pairs.
  // Its places come back as x, y per record.
  function solve({ r, band, links, bands }) {
    const nodes = r.map((radius, i) => ({ r: radius, band: band[i] }));
    cnLayout(nodes, links.map(([s, t]) => ({ s: nodes[s], t: nodes[t] })), bands);
    const xy = new Float64Array(2 * nodes.length);
    nodes.forEach((d, i) => { xy[2 * i] = d.x; xy[2 * i + 1] = d.y; });
    return xy;
  }

  if (typeof window !== "undefined") {
    window.PvfastCnLayout = { cnLayout, solve, src: document.currentScript ? document.currentScript.src : null };
    return;
  }
  // In a worker: a message { id, r, band, links, bands } is answered { id, xy }.
  self.onmessage = ({ data }) => {
    const xy = solve(data);
    self.postMessage({ id: data.id, xy }, [xy.buffer]);
  };
})();
