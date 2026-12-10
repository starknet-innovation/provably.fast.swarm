// The provably.fast sites' shared chart (kit.css draws it): two measures at once, as model
// benchmark pages plot them, every entry against the baseline it was measured with. Where the
// entries compete on both measures, the region they reach is shaded up to the frontier no entry
// beats. Static: the drawing is final.
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  function node(tag, attrs = {}, text = null) {
    const el = document.createElementNS(NS, tag);
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
    if (text !== null) el.textContent = text;
    return el;
  }

  // spec: { label, x: axis, y: axis, better: { x: 1 | -1, y: 1 | -1 }, best: "words for the best corner",
  //   frontier: true | false,
  //   zones: [{ from, to, label }] (a stretch of the x axis set apart, named at its top),
  //   points: [{ name, sub, short, x, y, color, href, base, ghost, now, at: "ne" | "nw" | "se" | "sw" | "e" | "w" }],
  //   trails: [{ color, points: [[x, y], ...] }] }
  // axis: { title, ticks, min, max, log, fmt }
  function pareto(root, spec) {
    const draw = () => {
      const w = Math.round(root.getBoundingClientRect().width);
      if (!w || w === root.drawnAt) return;
      root.drawnAt = w;
      root.replaceChildren(plot(w, spec));
    };
    draw();
    if ("ResizeObserver" in window) new ResizeObserver(() => requestAnimationFrame(draw)).observe(root);
  }

  function plot(W, spec) {
    const narrow = W < 560;
    // Tall on a phone, a little taller than wide screens on a tablet, so labels keep their room.
    const H = narrow ? Math.round(W * 1.1) : W < 900 ? Math.round(W * 0.62) : Math.round(Math.min(470, Math.max(360, W * 0.42)));
    const L = narrow ? 40 : 58, R = narrow ? 12 : 24, T = 34, B = narrow ? 50 : 58;
    const scale = (axis) => (v) => (axis.log ? Math.log2(v) : v);
    const sx = scale(spec.x), sy = scale(spec.y);
    const X = (v) => L + ((sx(v) - sx(spec.x.min)) / (sx(spec.x.max) - sx(spec.x.min))) * (W - L - R);
    const Y = (v) => T + ((sy(spec.y.max) - sy(v)) / (sy(spec.y.max) - sy(spec.y.min))) * (H - T - B);
    const svg = node("svg", { class: `kit-pareto-svg${narrow ? " is-narrow" : ""}`, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": spec.label });
    const id = `kp${(pareto.n = (pareto.n || 0) + 1)}`;
    const defs = node("defs");
    const shade = node("linearGradient", { id: `${id}-shade`, x1: 0, y1: 0, x2: 1, y2: 1 });
    shade.append(node("stop", { offset: 0, class: "kit-pareto-stop-a" }), node("stop", { offset: 1, class: "kit-pareto-stop-b" }));
    const edge = node("linearGradient", { id: `${id}-edge`, x1: 0, y1: 0, x2: 1, y2: 0 });
    edge.append(node("stop", { offset: 0, class: "kit-pareto-edge-a" }), node("stop", { offset: 1, class: "kit-pareto-edge-b" }));
    // The best quarter of the plot, where both measures are better, lit from its corner.
    const corner = { x: spec.better.x > 0 ? 1 : 0, y: spec.better.y > 0 ? 0 : 1 };
    const glow = node("linearGradient", { id: `${id}-best`, x1: corner.x, y1: corner.y, x2: 1 - corner.x, y2: 1 - corner.y });
    glow.append(node("stop", { offset: 0, class: "kit-pareto-best-a" }), node("stop", { offset: 1, class: "kit-pareto-best-b" }));
    defs.append(shade, edge, glow);
    svg.append(defs);
    const qw = (W - R - L) / 2, qh = (H - B - T) / 2;
    svg.append(node("rect", { class: "kit-pareto-best", x: spec.better.x > 0 ? L + qw : L, y: spec.better.y > 0 ? T : T + qh, width: qw, height: qh, rx: 12, fill: `url(#${id}-best)` }));

    // Grid and ticks.
    const grid = node("g", { class: "kit-pareto-grid" });
    for (const v of spec.x.ticks) {
      grid.append(node("line", { x1: X(v), x2: X(v), y1: T, y2: H - B }));
      grid.append(node("text", { class: "kit-pareto-tick", x: X(v), y: H - B + 20, "text-anchor": "middle" }, spec.x.fmt(v)));
    }
    for (const v of spec.y.ticks) {
      grid.append(node("line", { x1: L, x2: W - R, y1: Y(v), y2: Y(v) }));
      grid.append(node("text", { class: "kit-pareto-tick", x: L - 10, y: Y(v) + 4, "text-anchor": "end" }, spec.y.fmt(v)));
    }
    const towardX = spec.better.x > 0 ? "→" : "←", towardY = spec.better.y > 0 ? "↑" : "↓";
    grid.append(node("text", { class: "kit-pareto-title", x: W - R, y: H - 10, "text-anchor": "end" }, spec.better.x > 0 ? `${spec.x.title} ${towardX}` : `${towardX} ${spec.x.title}`));
    grid.append(node("text", { class: "kit-pareto-title", x: L - 10, y: T - 16 }, `${towardY} ${spec.y.title}`));
    svg.append(grid);
    for (const zone of spec.zones || []) {
      const x0 = X(zone.from), x1 = X(zone.to);
      svg.append(node("rect", { class: "kit-pareto-zone", x: Math.min(x0, x1), y: T, width: Math.abs(x1 - x0), height: H - B - T, rx: 10 }));
      svg.append(node("text", { class: "kit-pareto-zone-text", x: (x0 + x1) / 2, y: T + 16, "text-anchor": "middle" }, zone.label));
    }

    // What the entries reach: every point no other entry beats on both measures, as a staircase.
    const entries = spec.points.filter((p) => !p.base && !p.ghost);
    const beats = (a, b) => spec.better.x * (a.x - b.x) >= 0 && spec.better.y * (a.y - b.y) >= 0 && (a.x !== b.x || a.y !== b.y);
    const front = entries.filter((p) => !entries.some((q) => beats(q, p))).sort((a, b) => spec.better.y * (b.y - a.y));
    if (front.length && spec.frontier !== false) {
      const worstX = spec.better.x > 0 ? spec.x.min : spec.x.max, worstY = spec.better.y > 0 ? spec.y.min : spec.y.max;
      const stairs = [[worstX, front[0].y]];
      front.forEach((p, i) => { stairs.push([p.x, p.y]); if (front[i + 1]) stairs.push([p.x, front[i + 1].y]); });
      stairs.push([front[front.length - 1].x, worstY]);
      const path = stairs.map(([x, y], i) => `${i ? "L" : "M"}${X(x).toFixed(1)} ${Y(y).toFixed(1)}`).join(" ");
      svg.append(node("path", { class: "kit-pareto-reach", d: `${path} L${X(worstX).toFixed(1)} ${Y(worstY).toFixed(1)} Z`, fill: `url(#${id}-shade)` }));
      svg.append(node("path", { class: "kit-pareto-front", d: path, stroke: `url(#${id}-edge)` }));
    }
    for (const trail of spec.trails || []) {
      const g = node("g", { class: "kit-pareto-trail" });
      g.style.setProperty("--c", trail.color);
      g.append(node("polyline", { points: trail.points.map(([x, y]) => `${X(x).toFixed(1)},${Y(y).toFixed(1)}`).join(" ") }));
      for (const [x, y] of trail.points) g.append(node("circle", { cx: X(x), cy: Y(y), r: 2.6 }));
      svg.append(g);
    }

    // An entry's own baseline, where it has one: a small ring, named by the entry's label.
    for (const p of spec.points.filter((q) => q.ghost)) {
      const g = node("g", { class: "kit-pareto-ghost" });
      g.style.setProperty("--c", p.color);
      g.append(node("circle", { cx: X(p.x), cy: Y(p.y), r: 5 }));
      svg.append(g);
    }
    // The entries, the baseline as a ring, each named beside its point.
    for (const p of spec.points.filter((q) => !q.ghost)) {
      const g = node(p.href ? "a" : "g", { class: `kit-pareto-point${p.base ? " is-base" : ""}${p.now ? " is-now" : ""}` });
      if (p.href) g.setAttribute("href", p.href);
      g.style.setProperty("--c", p.color);
      const cx = X(p.x), cy = Y(p.y);
      if (p.now) g.append(node("circle", { class: "kit-pareto-ring", cx, cy, r: 22 }));
      g.append(node("circle", { class: "kit-pareto-halo", cx, cy, r: p.base ? 20 : 15 }), node("circle", { class: "kit-pareto-dot", cx, cy, r: p.base ? 10 : 7 }));
      if (p.base) g.append(node("circle", { class: "kit-pareto-core", cx, cy, r: 3.5 }));
      const at = p.at || "ne", east = at.endsWith("e"), dx = (at.length === 1 ? 16 : 11) + (p.base ? 6 : 0);
      // The baseline's label stands a line higher on a phone, clear of the entries along its row.
      const ys = (at[0] === "n" ? [-25, -10] : at[0] === "s" ? [25, 40] : [-3, 12]).map((v) => v + (p.base ? Math.sign(v || 1) * 6 : 0) - (p.base && narrow ? 22 : 0));
      const tx = cx + (east ? dx : -dx), anchor = east ? "start" : "end";
      const label = node("text", { class: "kit-pareto-label", x: tx, y: cy + ys[0], "text-anchor": anchor });
      label.append(node("tspan", { class: "kit-pareto-name" }, p.name));
      const sub = narrow && p.short !== undefined ? p.short : p.sub;
      if (sub) label.append(node("tspan", { class: "kit-pareto-sub", x: tx, y: cy + ys[1] }, sub));
      g.append(label);
      svg.append(g);
    }
    // The corner every entry wants to reach, named in it.
    const arrow = spec.better.y > 0 ? (spec.better.x > 0 ? "↗" : "↖") : (spec.better.x > 0 ? "↘" : "↙");
    // At the best quarter's top edge, clear of the entries that crowd its far corner; on a phone,
    // where "Best" is one short word, in the corner itself.
    const bx = spec.better.x > 0 ? W - R - 10 : L + 10, by = spec.better.y > 0 ? T + 18 : narrow ? H - B - 12 : T + qh + 18;
    svg.append(node("text", { class: "kit-pareto-better", x: bx, y: by, "text-anchor": spec.better.x > 0 ? "end" : "start" },
      spec.best && !narrow ? `Best: ${spec.best} ${arrow}` : `Best ${arrow}`));
    return svg;
  }

  window.Kit = { pareto };
})();
