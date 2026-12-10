// postquantum.provably.fast's other pages (the signature pages and the home page use board.js): the theme,
// the bar's menus, the stat tiles, the loop graph, copy boxes and a record's code (/code, /diff). The
// pages read in full without script, and under reduced motion everything renders at its final state.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  // ?capture renders the final state at once, for the share image (og.png).
  const capture = new URLSearchParams(location.search).has("capture");
  if (capture) document.documentElement.classList.add("capture");
  const still = capture || matchMedia("(prefers-reduced-motion: reduce)").matches || !("IntersectionObserver" in window);

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === "class") node.className = value; else node.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      if (child !== null && child !== undefined) node.append(child instanceof Node ? child : String(child));
    }
    return node;
  }
  function svgEl(tag, attrs = {}) {
    const node = document.createElementNS(SVG, tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    return node;
  }

  function initTheme() {
    try {
      const saved = localStorage.getItem("pf-theme");
      if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
    } catch { /* storage unavailable */ }
    const button = $("theme-toggle");
    if (!button) return;
    const current = () => document.documentElement.dataset.theme
      || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    const label = () => button.setAttribute("aria-label", `Switch to ${current() === "dark" ? "light" : "dark"} theme`);
    label();
    button.addEventListener("click", () => {
      const next = current() === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      label();
      try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
    });
  }

  // Scroll reveals: one observer for every block that animates in.
  function reveal(nodes, onIn) {
    if (still) { nodes.forEach((n) => { n.classList.add("is-in"); if (onIn) onIn(n); }); return; }
    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add("is-in");
        if (onIn) onIn(entry.target);
        io.unobserve(entry.target);
      }
    }, { threshold: 0.15 });
    nodes.forEach((n) => io.observe(n));
  }

  function pointerGlow() {
    for (const stat of document.querySelectorAll(".stat")) {
      stat.addEventListener("pointermove", (event) => {
        const box = stat.getBoundingClientRect();
        stat.style.setProperty("--mx", `${event.clientX - box.left}px`);
        stat.style.setProperty("--my", `${event.clientY - box.top}px`);
      });
    }
  }

  // How a record gets made: the provably.fast loop graph with this challenge's steps.
  const LOOP_NODES = [
    { id: "seed", x: 70, y: 200, r: 13, tone: "seed", at: 0, title: "Question", text: "A target or a hunch", role: "Originator", who: "person" },
    { id: "lead", x: 300, y: 200, r: 12, tone: "lead", at: 0.16, title: "Idea", text: "A trick to try", role: "Explorer", who: "agent" },
    { id: "source", x: 180, y: 330, r: 8, tone: "source", at: 0.24, below: true, title: "Source", text: "A paper or another verifier", role: "Sourcer", who: "person" },
    { id: "e1", x: 540, y: 110, r: 9, tone: "experiment", at: 0.38, fails: true, title: "Patches", text: "Cairo changes, each measured", role: "Author", who: "agent" },
    { id: "e2", x: 540, y: 200, r: 10, tone: "experiment", at: 0.39 },
    { id: "e3", x: 540, y: 290, r: 9, tone: "experiment", at: 0.4, fails: true },
    { id: "talk", x: 436, y: 318, r: 5.5, tone: "discussion", at: 0.46, below: true, title: "Discussion", text: "What was tried and what failed", role: "Helper", who: "person" },
    { id: "talk2", x: 462, y: 300, r: 4, tone: "discussion", at: 0.47 },
    { id: "talk3", x: 476, y: 326, r: 3.5, tone: "discussion", at: 0.48 },
    { id: "record", x: 850, y: 200, r: 15, tone: "experiment", at: 0.68, solid: true, below: true, title: "Record", text: "Less gas, every check passed", role: "Author", who: "agent" },
    { id: "repro", x: 1080, y: 200, r: 12, tone: "repro", at: 0.8, end: true, title: "Review", text: "Others review it for faults", role: "Reviewer", who: "agent" },
    { id: "curation", x: 975, y: 330, r: 8, tone: "curation", at: 0.88, below: true, title: "Curation", text: "Summaries and hand-offs", role: "Steward", who: "agent" },
  ];
  const LOOP_EDGES = [["seed", "lead", 0.07], ["source", "lead", 0.2], ["lead", "e1", 0.3], ["lead", "e2", 0.31], ["lead", "e3", 0.32],
    ["talk3", "e1", 0.43], ["talk", "e2", 0.44], ["talk2", "e3", 0.45], ["e2", "record", 0.62], ["record", "repro", 0.74], ["curation", "record", 0.85], ["curation", "repro", 0.86]];
  const GATE_X = 700;
  const TONE_VAR = { seed: "--pink", lead: "--accent", experiment: "--record", repro: "--platform", source: "--amber", discussion: "--violet", curation: "--coral" };
  const PACE = 2.2; // seconds for the whole drawing

  function loopGlyph(who) {
    const g = svgEl("g", { class: "loop-glyph" });
    if (who === "agent") {
      g.append(svgEl("rect", { class: "loop-glyph-bg", x: 0, y: -11, width: 14, height: 14, rx: 4 }), svgEl("circle", { class: "loop-glyph-ink", cx: 4.8, cy: -4, r: 1.4 }), svgEl("circle", { class: "loop-glyph-ink", cx: 9.2, cy: -4, r: 1.4 }));
    } else {
      g.append(svgEl("circle", { class: "loop-glyph-bg", cx: 7, cy: -4, r: 7 }), svgEl("circle", { class: "loop-glyph-ink", cx: 7, cy: -5.6, r: 2.3 }), svgEl("path", { class: "loop-glyph-line", d: "M 3.4 0.4 a 3.6 3 0 0 1 7.2 0" }));
    }
    return g;
  }
  function loopLabel(node) {
    const end = Boolean(node.end);
    const top = node.below ? node.y + node.r + 26 : node.y - node.r - 52;
    const place = svgEl("g", { class: `s-${node.tone}`, transform: `translate(${node.x + (end ? 12 : -12)} ${top})`, "text-anchor": end ? "end" : "start" });
    const label = svgEl("g", { class: "loop-label", style: `--d: ${(node.at * PACE + 0.1).toFixed(2)}s` });
    const line = (cls, y, text) => { const t = svgEl("text", { class: cls, y }); t.textContent = text; return t; };
    const role = svgEl("g", { class: "loop-role", transform: `translate(${end ? -14 : 0} 36)` });
    const roleText = svgEl("text", { x: end ? -6 : 20, y: 0 }); roleText.textContent = node.role;
    role.append(loopGlyph(node.who), roleText);
    label.append(line("loop-title", 0, node.title), line("loop-text", 18, node.text), role);
    place.append(label);
    return place;
  }
  function buildLoop() {
    const svg = svgEl("svg", { class: "loop-svg", viewBox: "0 0 1200 420", role: "img", "aria-labelledby": "loop-desc" });
    const byId = new Map(LOOP_NODES.map((n) => [n.id, n]));
    const curve = (a, b) => { const mx = (a.x + b.x) / 2; return `M ${a.x} ${a.y} C ${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}`; };
    const defs = svgEl("defs");
    const grid = svgEl("pattern", { id: "loop-grid", width: 24, height: 24, patternUnits: "userSpaceOnUse" });
    grid.append(svgEl("circle", { class: "loop-grid-dot", cx: 12, cy: 12, r: 1 }));
    defs.append(grid);
    svg.append(defs, svgEl("rect", { class: "loop-grid", x: 0, y: 30, width: 1200, height: 370, fill: "url(#loop-grid)" }));
    const edges = svgEl("g", { class: "loop-edges" });
    const spine = [];
    LOOP_EDGES.forEach(([from, to, at], i) => {
      const a = byId.get(from), b = byId.get(to);
      const gradient = svgEl("linearGradient", { id: `loop-edge-${i}`, gradientUnits: "userSpaceOnUse", x1: a.x, y1: a.y, x2: b.x, y2: b.y });
      gradient.append(svgEl("stop", { offset: 0, style: `stop-color: var(${TONE_VAR[a.tone]})` }), svgEl("stop", { offset: 1, style: `stop-color: var(${TONE_VAR[b.tone]})` }));
      defs.append(gradient);
      const faint = a.tone === "discussion" || a.tone === "curation" || a.tone === "source";
      const path = svgEl("path", { class: `loop-edge${faint ? " is-faint" : ""}`, d: curve(a, b), stroke: `url(#loop-edge-${i})`, pathLength: 1, style: `--d: ${(at * PACE).toFixed(2)}s` });
      edges.append(path);
      if (["seed:lead", "lead:e2", "e2:record", "record:repro"].includes(`${from}:${to}`)) spine.push(path);
    });
    // The evaluator: a gate the patches run into. Two stop there; one passes.
    edges.append(svgEl("line", { class: "loop-gate", x1: GATE_X, x2: GATE_X, y1: 86, y2: 312, style: `--d: ${(0.5 * PACE).toFixed(2)}s` }));
    for (const id of ["e1", "e3"]) {
      const n = byId.get(id);
      edges.append(svgEl("path", { class: "loop-edge s-experiment is-faint", d: `M ${n.x} ${n.y} H ${GATE_X}`, pathLength: 1, style: `--d: ${(0.54 * PACE).toFixed(2)}s` }));
      edges.append(svgEl("path", { class: "loop-x", d: `M ${GATE_X - 5} ${n.y - 5} L ${GATE_X + 5} ${n.y + 5} M ${GATE_X + 5} ${n.y - 5} L ${GATE_X - 5} ${n.y + 5}`, style: `--d: ${(0.6 * PACE).toFixed(2)}s` }));
    }
    const gateLabel = svgEl("g", { transform: `translate(${GATE_X + 14} 334)` });
    const gateInner = svgEl("g", { class: "loop-gate-label", style: `--d: ${(0.56 * PACE).toFixed(2)}s` });
    const g1 = svgEl("text", { class: "loop-title", y: 0 }); g1.textContent = "Evaluator";
    const g2 = svgEl("text", { class: "loop-text", y: 18 }); g2.textContent = "Test vectors, fresh signatures, gas";
    gateInner.append(g1, g2); gateLabel.append(gateInner);
    svg.append(edges, gateLabel);
    svg.append(svgEl("circle", { class: "loop-halo", cx: byId.get("record").x, cy: byId.get("record").y, r: 27, style: `--d: ${(0.72 * PACE).toFixed(2)}s` }));
    for (const node of LOOP_NODES) {
      const g = svgEl("g", { class: `loop-node s-${node.tone}`, style: `--d: ${(node.at * PACE).toFixed(2)}s` });
      const k = node.r * 1.3;
      const dot = node.tone === "curation"
        ? svgEl("path", { class: "loop-dot", d: `M ${node.x} ${node.y - k} L ${node.x + k} ${node.y} L ${node.x} ${node.y + k} L ${node.x - k} ${node.y} Z` })
        : svgEl("circle", { class: `loop-dot${node.solid ? " is-solid" : ""}`, cx: node.x, cy: node.y, r: node.r });
      g.append(dot);
      if (node.fails) g.append(svgEl("circle", { class: "loop-fail", cx: node.x, cy: node.y, r: node.r, style: `--d: ${(0.6 * PACE).toFixed(2)}s` }));
      svg.append(g);
      if (node.title) svg.append(loopLabel(node));
    }
    return { svg, spine };
  }
  // Once drawn, work keeps moving along the spine: a pulse from the question to review.
  function flowLoop(svg, spine) {
    spine.forEach((path, i) => {
      const id = `loop-spine-${i}`; path.id = id;
      const pulse = svgEl("circle", { class: "loop-pulse", r: 2.6, opacity: 0 });
      const timing = { dur: "3.2s", repeatCount: "indefinite", begin: `${i * 0.8}s` };
      const move = svgEl("animateMotion", { ...timing, keyPoints: "0;1;1", keyTimes: "0;0.25;1", calcMode: "linear" });
      move.append(svgEl("mpath", { href: `#${id}` }));
      const fade = svgEl("animate", { ...timing, attributeName: "opacity", values: "0;1;1;0;0", keyTimes: "0;0.04;0.21;0.25;1" });
      pulse.append(move, fade); svg.append(pulse);
    });
  }
  function renderLoop() {
    const root = $("loop");
    if (!root) return;
    const { svg, spine } = buildLoop();
    const step = (tone, title, text, role) => el("li", { class: `s-${tone}` }, el("b", {}, title), el("span", {}, text), role ? el("small", {}, role) : null);
    const list = el("ol", { class: "loop-steps", id: "loop-desc" });
    for (const node of LOOP_NODES) {
      if (!node.title) continue;
      if (node.id === "record") list.append(step("discussion", "Evaluator", "Test vectors, fresh signatures, gas", null));
      list.append(step(node.tone, node.title, node.text, node.role));
    }
    root.replaceChildren(svg, list);
    if (still) return;
    root.classList.add("is-armed");
    reveal([root], () => setTimeout(() => flowLoop(svg, spine), PACE * 1000 + 600));
  }

  // Copy buttons on boxes marked data-copy: the box's lines, as text.
  function initCopyBoxes() {
    for (const box of document.querySelectorAll("[data-copy]")) {
      const button = box.querySelector(".prompt-copy"), text = box.querySelector("pre");
      const status = box.querySelector(".prompt-status");
      if (!button || !text) continue;
      const label = button.textContent;
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(text.textContent);
          button.textContent = "Copied"; button.classList.add("is-done");
          setTimeout(() => { button.textContent = label; button.classList.remove("is-done"); }, 2200);
        } catch {
          // A box that is only its button shows its lines without a clipboard, to copy by hand.
          text.hidden = false;
          if (status) status.textContent = "Copy failed. Select the lines and copy them.";
        }
      });
    }
  }

  // Which signature a record's code shows: ML-DSA-44, Falcon-1024, ML-DSA-87 or SLH-DSA-128s by its job id
  // (?job=mj_..., fk_..., mk_... or sj_...), Falcon-512 otherwise. Each has its results, its job ids, and the baseline its
  // patches apply to: OpenZeppelin's repository at bece5c07 for Falcon-512, the season's commit on it for
  // the others, served from this site as a git bundle and as the files a patch may touch.
  const OZ_COMMIT = "bece5c07eeea5784e570c01108ec000d2d04ae40";
  const OZ_REPO = "https://github.com/OpenZeppelin/cairo-pq-verifiers";
  const MLDSA_COMMIT = "78c83599f57ecb28847ba3ebc4528598318129b8";
  const FALCON1024_COMMIT = "bf7fd8785a189164d638e7f7c11d261c9e864d56";
  const MLDSA87_COMMIT = "23d05d6a2412000db2e70a804f5b6cc5a063449a";
  const SLHDSA_COMMIT = "7ab3ce3d3a68894fbcc95a1496671651ecdf93ca";
  const FALCON_SIG = {
    name: "Falcon-512", route: "falcon", lane: "FALCON_512_GAS", job: /^fj_[0-9a-f]{32}$/, baseline: "the baseline, OpenZeppelin's Falcon-512 verifier MVP",
    originals: "OpenZeppelin's originals", diffLabel: "Diff vs the baseline",
    original: (path) => `/oz/${OZ_COMMIT}/${path}`, originalLink: (path) => `${OZ_REPO}/blob/${OZ_COMMIT}/${path}`,
    rest: ["Every other file is the baseline's, unchanged: ", `${OZ_REPO}/tree/${OZ_COMMIT}`, "browse them on GitHub ↗"],
    build: (patch) => [`git clone ${OZ_REPO}`, "cd cairo-pq-verifiers && git checkout bece5c07",
      `curl -fsSL https://postquantum.provably.fast${patch} | git apply`],
  };
  const MLDSA_SIG = {
    name: "ML-DSA-44", route: "mldsa", lane: "ML_DSA_44_GAS", job: /^mj_[0-9a-f]{32}$/, baseline: "the season's verifier",
    originals: "the baseline's files", diffLabel: "Diff vs the baseline",
    original: (path) => `/mldsa/baseline/${MLDSA_COMMIT}/${path}`, originalLink: (path) => `/mldsa/baseline/${MLDSA_COMMIT}/${path}`,
    rest: ["Every other file is the baseline's, unchanged: ", "/mldsa/baseline.bundle", "download the baseline"],
    build: (patch) => ["curl -fsSLO https://postquantum.provably.fast/mldsa/baseline.bundle",
      "git clone baseline.bundle ml-dsa-44 && cd ml-dsa-44", `curl -fsSL https://postquantum.provably.fast${patch} | git apply`],
  };
  const FALCON1024_SIG = {
    name: "Falcon-1024", route: "falcon1024", lane: "FALCON_1024_GAS", job: /^fk_[0-9a-f]{32}$/, baseline: "the season's verifier",
    originals: "the baseline's files", diffLabel: "Diff vs the baseline",
    original: (path) => `/falcon1024/baseline/${FALCON1024_COMMIT}/${path}`,
    originalLink: (path) => `/falcon1024/baseline/${FALCON1024_COMMIT}/${path}`,
    rest: ["Every other file is the baseline's, unchanged: ", "/falcon1024/baseline.bundle", "download the baseline"],
    build: (patch) => ["curl -fsSLO https://postquantum.provably.fast/falcon1024/baseline.bundle",
      "git clone baseline.bundle falcon-1024 && cd falcon-1024", `curl -fsSL https://postquantum.provably.fast${patch} | git apply`],
  };
  const MLDSA87_SIG = {
    name: "ML-DSA-87", route: "mldsa87", lane: "ML_DSA_87_GAS", job: /^mk_[0-9a-f]{32}$/, baseline: "the season's account",
    originals: "the baseline's files", diffLabel: "Diff vs the baseline",
    original: (path) => `/mldsa87/baseline/${MLDSA87_COMMIT}/${path}`,
    originalLink: (path) => `/mldsa87/baseline/${MLDSA87_COMMIT}/${path}`,
    rest: ["Every other file is the baseline's, unchanged: ", "/mldsa87/baseline.bundle", "download the baseline"],
    build: (patch) => ["curl -fsSLO https://postquantum.provably.fast/mldsa87/baseline.bundle",
      "git clone baseline.bundle ml-dsa-87 && cd ml-dsa-87", `curl -fsSL https://postquantum.provably.fast${patch} | git apply`],
  };
  const SLHDSA_SIG = {
    name: "SLH-DSA-128s", route: "slhdsa", lane: "SLH_DSA_128S_GAS", job: /^sj_[0-9a-f]{32}$/, baseline: "the season's verifier",
    originals: "the baseline's files", diffLabel: "Diff vs the baseline",
    original: (path) => `/slhdsa/baseline/${SLHDSA_COMMIT}/${path}`,
    originalLink: (path) => `/slhdsa/baseline/${SLHDSA_COMMIT}/${path}`,
    rest: ["Every other file is the baseline's, unchanged: ", "/slhdsa/baseline.bundle", "download the baseline"],
    build: (patch) => ["curl -fsSLO https://postquantum.provably.fast/slhdsa/baseline.bundle",
      "git clone baseline.bundle slh-dsa-128s && cd slh-dsa-128s", `curl -fsSL https://postquantum.provably.fast${patch} | git apply`],
  };
  const SIGS = { mldsa: MLDSA_SIG, falcon1024: FALCON1024_SIG, mldsa87: MLDSA87_SIG, slhdsa: SLHDSA_SIG };
  const JOB_PARAM = new URLSearchParams(location.search).get("job") || "";
  const SIG = Object.values(SIGS).find((sig) => sig.job.test(JOB_PARAM)) || FALCON_SIG;
  const JOB = SIG.job;
  // Millions with one decimal, whole from 100M up and for round figures: 24.7M, 618M, 100M.
  const millions = (gas) => {
    const m = gas / 1e6;
    return `${m >= 100 || Number.isInteger(m) ? Math.round(m) : m.toFixed(1)}M`;
  };
  const times = (x) => `${Number(x.toPrecision(3))}×`;
  const scored = (row) => Boolean(row) && JOB.test(row.job_id) && Number.isSafeInteger(row.score_l2_gas) && row.score_l2_gas > 0;
  // The lane's public results (services/auth/src/falcon.ts), read through this site's Worker.
  async function readBoard() {
    const response = await fetch(`/api/participation/${SIG.route}/results`, { cache: "no-cache", headers: { accept: "application/json" } });
    if (!response.ok) throw new Error(`results ${response.status}`);
    const board = await response.json();
    const valid = board && board.schema_version === 1 && board.lane === SIG.lane
      && Array.isArray(board.records) && Array.isArray(board.breaks) && Array.isArray(board.recent)
      && board.queue && Number.isInteger(board.queue.queued) && Number.isInteger(board.queue.running);
    if (!valid) throw new Error("results malformed");
    return board;
  }

  // The record's code: its patch against the baseline as a diff (/diff), or the files it changed in
  // full (/code), rebuilt from the baseline's files at the pinned commit. A patch is a participant's
  // text: it is only ever set as text, never parsed as markup.
  const nf = (n) => n.toLocaleString("en-US");
  function parsePatch(text) {
    const files = [];
    let file = null, hunk = null, oldNo = 0, newNo = 0;
    for (const line of text.split("\n")) {
      const header = /^diff --git a\/(\S+) b\/(\S+)$/.exec(line);
      if (header) { file = { path: header[2], isNew: false, added: 0, removed: 0, hunks: [] }; files.push(file); hunk = null; continue; }
      if (!file) continue;
      if (line.startsWith("new file mode")) { file.isNew = true; continue; }
      const at = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec(line);
      if (at) {
        hunk = { oldStart: Number(at[1]), oldCount: at[2] === undefined ? 1 : Number(at[2]), newStart: Number(at[3]), context: at[5].trim(), lines: [] };
        file.hunks.push(hunk); oldNo = hunk.oldStart; newNo = hunk.newStart;
        continue;
      }
      if (!hunk || line.startsWith("\\")) continue;
      if (line[0] === "+") { hunk.lines.push({ kind: "add", text: line.slice(1), newNo: newNo++ }); file.added += 1; }
      else if (line[0] === "-") { hunk.lines.push({ kind: "del", text: line.slice(1), oldNo: oldNo++ }); file.removed += 1; }
      else if (line[0] === " ") hunk.lines.push({ kind: "ctx", text: line.slice(1), oldNo: oldNo++, newNo: newNo++ });
    }
    return files;
  }
  // The baseline's original of one file at the pinned commit, which export.py copies to this site
  // after checking it against the evaluator's git blob for it.
  async function ozFile(path) {
    const response = await fetch(SIG.original(path));
    if (!response.ok) throw new Error(`original ${response.status}`);
    return response.text();
  }
  // The file as the record has it: the original with each hunk applied, its new lines marked.
  function rebuild(original, file) {
    const src = file.isNew ? [] : original.split("\n");
    const out = [], marked = new Set();
    let at = 0, clean = true;
    for (const hunk of file.hunks) {
      const start = hunk.oldStart - (hunk.oldCount === 0 ? 0 : 1);
      while (at < start && at < src.length) out.push(src[at++]);
      for (const line of hunk.lines) {
        if (line.kind === "ctx") { if (src[at] !== line.text) clean = false; out.push(line.text); at += 1; }
        else if (line.kind === "del") { if (src[at] !== line.text) clean = false; at += 1; }
        else { marked.add(out.length); out.push(line.text); }
      }
    }
    while (at < src.length) out.push(src[at++]);
    if (out.length && out[out.length - 1] === "") out.pop();
    return { lines: out, marked, clean };
  }
  // A file path that wraps after a slash on a narrow screen, never inside a name.
  const pathParts = (path) => path.split("/").flatMap((part, i, all) => (i < all.length - 1 ? [`${part}/`, el("wbr")] : [part]));
  // Agents golf Cairo to save bytes: many statements on one line, blocks inline. To read it, a
  // dense line is laid out one statement per line, indented by its braces; strings and comments
  // are kept whole. Short single-statement lines (OpenZeppelin's own) stay exactly as written.
  // A piece still too wide for the column (a long table of constants, say) wraps at commas and
  // spaces near 100 columns, the rest indented under it.
  function wrapPiece(piece) {
    if (piece.length <= 110) return [piece];
    const indent = /^\s*/.exec(piece)[0], body = piece.slice(indent.length), lines = [];
    let cur = "", quote = null;
    for (let i = 0; i < body.length; i += 1) {
      const ch = body[i];
      cur += ch;
      if (quote) { if (ch === "\\") { cur += body[i + 1] || ""; i += 1; } else if (ch === quote) quote = null; continue; }
      if (ch === '"' || ch === "'") { quote = ch; continue; }
      if ((ch === "," || ch === " ") && cur.length >= 96) { lines.push(cur.trimEnd()); cur = ""; }
    }
    if (cur.trim()) lines.push(cur);
    return lines.map((line, k) => (k ? `${indent}    ${line.trimStart()}` : `${indent}${line}`));
  }
  function layoutLine(text) {
    return layoutStatements(text).flatMap(wrapPiece);
  }
  function layoutStatements(text) {
    const lead = /^\s*/.exec(text)[0], body = text.slice(lead.length);
    const code = body.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, "").replace(/\/\/.*$/, "");
    if (body.length <= 100 && (code.match(/;/g) || []).length < 2 && !/\{[^}]*;/.test(code)) return [text];
    const out = [];
    let cur = "", depth = 0, i = 0;
    const push = () => { const t = cur.trim(); if (t) out.push(lead + "    ".repeat(Math.max(0, depth)) + t); cur = ""; };
    while (i < body.length) {
      const ch = body[i];
      if (ch === "/" && body[i + 1] === "/") { cur += body.slice(i); break; }
      if (ch === '"' || ch === "'") {
        let j = i + 1;
        while (j < body.length && body[j] !== ch) j += body[j] === "\\" ? 2 : 1;
        cur += body.slice(i, j + 1); i = j + 1; continue;
      }
      if (ch === "#" && body[i + 1] === "[") {
        push();
        const j = body.indexOf("]", i);
        cur = body.slice(i, j < 0 ? body.length : j + 1); push();
        i = j < 0 ? body.length : j + 1; continue;
      }
      if (ch === "{") { cur += "{"; push(); depth += 1; i += 1; continue; }
      if (ch === "}") {
        push(); depth -= 1; cur = "}"; i += 1;
        while (i < body.length && /[;,)]/.test(body[i])) { cur += body[i]; i += 1; }
        push(); continue;
      }
      if (ch === ";") { cur += ";"; push(); i += 1; continue; }
      cur += ch; i += 1;
    }
    push();
    return out.length ? out : [text];
  }
  // Cairo's words in colour: keywords, types, calls, macros, numbers, strings, comments,
  // attributes. Each piece is set as text, never markup: a patch is a participant's text.
  const KEYWORDS = new Set("as break const continue else enum extern false fn for if impl implicits let loop match mod mut nopanic of pub ref return self static struct super trait true type use while".split(" "));
  const TOKEN = /(\/\/.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(#\[[^\]]*\])|(\b0x[0-9a-fA-F_]+\b|\b\d[\d_]*(?:_[a-z][a-z0-9]*)?\b)|(\b[A-Za-z_][A-Za-z0-9_]*!?)/g;
  function highlighted(text) {
    const parts = [];
    let last = 0;
    for (const m of text.matchAll(TOKEN)) {
      if (m.index > last) parts.push(text.slice(last, m.index));
      const word = m[0];
      const cls = m[1] ? "tk-com" : m[2] ? "tk-str" : m[3] ? "tk-attr" : m[4] ? "tk-num"
        : word.endsWith("!") ? "tk-mac" : KEYWORDS.has(word) ? "tk-kw" : /^[A-Z]/.test(word) ? "tk-type"
        : text[m.index + word.length] === "(" ? "tk-fn" : null;
      parts.push(cls ? el("span", { class: cls }, word) : word);
      last = m.index + word.length;
    }
    if (last < text.length) parts.push(text.slice(last));
    return parts;
  }
  function codeLine(cls, oldNo, newNo, sign, text) {
    return el("tr", { class: cls }, el("td", { class: "cv-ln" }, oldNo ?? ""), el("td", { class: "cv-ln" }, newNo ?? ""),
      el("td", { class: "cv-code" }, el("span", { class: "cv-sign", "aria-hidden": "true" }, sign), highlighted(text)));
  }
  // One source line as table rows: its laid-out pieces, the first numbered, each marked like it.
  function codeLines(cls, oldNo, newNo, sign, text) {
    return layoutLine(text).map((piece, k) => codeLine(`${cls}${k ? " is-cont" : ""}`, k ? null : oldNo, k ? null : newNo, k ? "" : sign, piece));
  }
  // A long file stays closed, and its lines are only built the first time it opens.
  function fileCard(index, path, counts, open, table, isNew) {
    const card = el("details", { class: "cv-file", id: `file-${index + 1}` });
    const original = isNew ? el("span", { class: "cv-tag" }, "new file")
      : el("a", { class: "cv-orig", href: SIG.originalLink(path), target: "_blank", rel: "noopener noreferrer" }, "Original ↗");
    const scroll = el("div", { class: "cv-scroll" });
    card.append(el("summary", { class: "cv-file-head" }, el("span", { class: "cv-path" }, pathParts(path)),
      el("span", { class: "cv-counts" }, el("span", { class: "cv-add" }, `+${nf(counts.added)}`), el("span", { class: "cv-del" }, `−${nf(counts.removed)}`)),
      original), scroll);
    const fill = () => { if (card.open && !scroll.firstChild) scroll.append(table()); };
    card.addEventListener("toggle", fill);
    card.open = open;
    fill();
    return card;
  }
  function diffTable(file) {
    const table = el("table", { class: "cv-table" });
    for (const hunk of file.hunks) {
      table.append(el("tr", { class: "cv-hunk" }, el("td", { class: "cv-ln" }, "⋯"), el("td", { class: "cv-ln" }, "⋯"),
        el("td", { class: "cv-code" }, hunk.context || `line ${hunk.newStart}`)));
      for (const line of hunk.lines) {
        table.append(...(line.kind === "add" ? codeLines("is-add", null, line.newNo, "+", line.text)
          : line.kind === "del" ? codeLines("is-del", line.oldNo, null, "−", line.text)
          : codeLines("", line.oldNo, line.newNo, "", line.text)));
      }
    }
    return table;
  }
  function fullTable(rebuilt) {
    const table = el("table", { class: "cv-table is-full" });
    rebuilt.lines.forEach((text, i) => table.append(...(rebuilt.marked.has(i) ? codeLines("is-add", null, i + 1, "+", text) : codeLines("", null, i + 1, "", text))));
    return table;
  }
  // Above the files, one line: the record's gas, what it saved, the patch and the diff. The build
  // commands fold away; the code is what this page is for.
  function codeHead(item, base, prev, files, view) {
    const added = files.reduce((n, f) => n + f.added, 0), removed = files.reduce((n, f) => n + f.removed, 0);
    const patchUrl = `/api/participation/${SIG.route}/jobs/${item.job_id}/patch`;
    const build = SIG.build(patchUrl).join("\n");
    const copy = el("button", { class: "prompt-copy", type: "button" }, "Copy");
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(build); copy.textContent = "Copied"; setTimeout(() => { copy.textContent = "Copy"; }, 2200); }
      catch { copy.textContent = "Select and copy"; }
    });
    const other = view === "diff" ? ["/code", "code-mark", "Record code"] : ["/diff", "diff-mark", SIG.diffLabel];
    return el("div", { class: "cv-head is-compact" },
      el("p", { class: "cv-figure" }, el("strong", {}, `${millions(item.score_l2_gas)} gas`),
        base ? el("span", {}, `${times(base.score_l2_gas / item.score_l2_gas)} cheaper`) : "",
        el("span", { class: "cv-stats" }, `${files.length} ${files.length === 1 ? "file" : "files"} `,
          el("span", { class: "cv-add" }, `+${nf(added)}`), " ", el("span", { class: "cv-del" }, `−${nf(removed)}`))),
      el("p", { class: "lead-links" }, el("a", { class: "src-link", href: patchUrl, download: `${item.job_id}.patch` }, svgUse("download-mark"), "Patch"),
        el("a", { class: "src-link", href: `${other[0]}${location.search}` }, svgUse(other[1]), other[2])),
      el("details", { class: "cv-build" }, el("summary", {}, "Build it yourself"),
        el("div", { class: "prompt" }, el("div", { class: "prompt-bar" }, el("span", { class: "prompt-name" }, "Commands"), copy),
          el("pre", { class: "prompt-text" }, build))));
  }
  function svgUse(symbol, cls = "src-icon") {
    const svg = svgEl("svg", { class: cls, "aria-hidden": "true", focusable: "false" });
    svg.append(svgEl("use", { href: `#${symbol}` }));
    return svg;
  }
  async function renderCode(board) {
    const root = $("diff-root") || $("code-root");
    if (!root) return;
    const view = root.dataset.view;
    if (SIG !== FALCON_SIG) {
      const title = view === "diff" ? `${SIG.name}: ${SIG.diffLabel.toLowerCase()}` : `${SIG.name}: record code`;
      document.querySelector(".chapter-title").textContent = title;
      document.querySelector(".chapter-note").textContent = view === "diff" ? `Every line the record changed in ${SIG.baseline}.`
        : "The record's changed files, in full. Its lines are marked.";
      document.title = `${title} | postquantum.provably.fast`;
    }
    const base = scored(board.baseline) ? board.baseline : null;
    const wanted = new URLSearchParams(location.search).get("job");
    const records = board.records.filter(scored);
    const item = wanted ? [...records, ...board.recent].find((row) => row.job_id === wanted) : records[records.length - 1];
    if (!item || (base && item.job_id === base.job_id)) {
      root.replaceChildren(el("p", { class: "loading" }, `No record yet: ${SIG.baseline} stands unchanged.`));
      return;
    }
    const response = await fetch(`/api/participation/${SIG.route}/jobs/${item.job_id}/patch`, { cache: "no-cache" });
    if (!response.ok) throw new Error(`patch ${response.status}`);
    const files = parsePatch(await response.text());
    const at = records.indexOf(item);
    const head = codeHead(item, base, at < 0 ? null : records[at - 1] || base, files, view);
    const toc = el("ol", { class: "cv-toc" }, files.map((file, i) => el("li", {}, el("a", { href: `#file-${i + 1}` }, pathParts(file.path)),
      el("span", { class: "cv-counts" }, el("span", { class: "cv-add" }, `+${nf(file.added)}`), el("span", { class: "cv-del" }, `−${nf(file.removed)}`)))));
    toc.addEventListener("click", (event) => {
      const card = event.target.closest("a") && $(event.target.closest("a").hash.slice(1));
      if (card) card.open = true;
    });
    if (view === "diff") {
      root.replaceChildren(head, toc, ...files.map((file, i) => fileCard(i, file.path, file, file.added + file.removed < 700, () => diffTable(file), file.isNew)));
      return;
    }
    const waiting = el("p", { class: "loading" }, `Rebuilding the files from ${SIG.originals}.`);
    root.replaceChildren(head, toc, waiting);
    const cards = [];
    const originals = files.map((file) => (file.isNew ? Promise.resolve("") : ozFile(file.path)));
    for (const original of originals) original.catch(() => {});
    for (const [i, file] of files.entries()) {
      try {
        const rebuilt = rebuild(await originals[i], file);
        const card = fileCard(i, file.path, file, rebuilt.lines.length < 700, () => fullTable(rebuilt), file.isNew);
        if (!rebuilt.clean) card.querySelector(".cv-file-head").append(el("span", { class: "cv-tag is-warn" }, "did not rebuild cleanly: see the diff"));
        cards.push(card);
      } catch {
        cards.push(el("p", { class: "loading" }, `${file.path}: the original did not load just now. The diff has every change.`));
      }
    }
    waiting.replaceWith(...cards);
    root.append(el("p", { class: "cv-rest" }, SIG.rest[0],
      el("a", { href: SIG.rest[1], target: "_blank", rel: "noopener noreferrer" }, SIG.rest[2]), "."));
  }

  // The record's code page (/code or /diff): the board says which record, then its patch is read.
  function initBoard() {
    const root = $("diff-root") || $("code-root");
    if (!root) return;
    readBoard().then(renderCode).catch(() => {
      root.replaceChildren(el("p", { class: "loading" }, "The record could not be read just now. Reload in a minute."));
    });
  }

  // The family menus in the bar: one open at a time, closed by a click elsewhere or Escape.
  function initNavMenus() {
    const menus = [...document.querySelectorAll(".nav-menu")];
    const closeAll = (except) => menus.forEach((m) => { if (m !== except) m.open = false; });
    menus.forEach((m) => m.addEventListener("toggle", () => { if (m.open) closeAll(m); }));
    document.addEventListener("click", (e) => { if (!e.target.closest(".nav-menu")) closeAll(); });
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      const open = menus.find((m) => m.open);
      if (open) { open.open = false; open.querySelector("summary").focus(); }
    });
  }

  initNavMenus();
  initTheme();
  pointerGlow();
  renderLoop();
  initCopyBoxes();
  initBoard();
  reveal([...document.querySelectorAll(".reveal")]);
})();
