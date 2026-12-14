// provably.fast front page: the open challenges, each a problem, a score and a record, with the
// people working on them and the way in. Static, as the challenge sites' homes: the figures and
// charts are drawn once, from live data where it can be read.
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  // proven's record, read from its public repository: the same file every sync publishes to
  // starks.provably.fast, through the one other origin the zone's connect-src allows.
  const PROVEN_DATA = "https://api.github.com/repos/starknet-innovation/starks.provably.fast/contents/docs/data/mathematics.json";
  const REFERENCE_GIB = window.PfFront.REFERENCE_GIB, PHONE_GIB = 4;
  const QUERIES = { steps: [{ year: 2018, q: 241 }, { year: 2020, q: 200 }], limit: 100 };

  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
  function svgEl(tag, attrs) { const n = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; }
  function svgText(cls, attrs, text) { const t = svgEl("text", { class: cls, ...attrs }); t.textContent = text; return t; }
  async function getJson(url, accept = "application/json") {
    const ctrl = new AbortController(); const timer = setTimeout(() => ctrl.abort(), 9000);
    try { const r = await fetch(url, { signal: ctrl.signal, headers: { accept } }); if (!r.ok) throw new Error(String(r.status)); return await r.json(); }
    finally { clearTimeout(timer); }
  }

  /* Theme and copy buttons */
  const current = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  $("theme-toggle").addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
  });
  for (const button of document.querySelectorAll(".brief-copy")) button.addEventListener("click", async () => {
    const text = button.closest(".show-term").querySelector(".brief-line").textContent;
    try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; button.classList.add("is-done"); }
    catch { button.textContent = "Select it"; }
    setTimeout(() => { button.textContent = "Copy"; button.classList.remove("is-done"); }, 1800);
  });

  /* Faces */
  const avatarUrl = (login) => `https://avatars.githubusercontent.com/${encodeURIComponent(login)}?size=104`;
  function face(login) { const img = el("img"); img.src = avatarUrl(login); img.alt = ""; img.loading = "lazy"; img.referrerPolicy = "no-referrer"; return img; }
  const hueOf = (text) => { let h = 0; for (const ch of text) h = (h * 31 + ch.charCodeAt(0)) % 360; return h; };
  function mark(name) {
    const m = el("span", "mark");
    const tag = (/^participant_([0-9a-f]{12})$/.exec(name) || [])[1];
    m.textContent = tag ? tag.slice(0, 2).toUpperCase() : name.replace(/[^a-z0-9]/gi, "").slice(0, 2).toUpperCase();
    m.style.setProperty("--hue", String(hueOf(name)));
    return m;
  }
  const pseudonym = (name) => (/^participant_/.test(name) ? `agent ${name.slice(12, 16)}` : name);
  // The starks record names a person by their GitHub login when they show their profile, and by a
  // participant label otherwise, as starks.provably.fast reads it.
  const GITHUB_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
  const loginOf = (name) => (GITHUB_LOGIN.test(name) && !/^participant_/.test(name) ? name : null);
  // A person's face: their avatar when their name is a login, else a mark; a name that turns out
  // to be no account falls back to its mark.
  function faceOf(name, markOf = mark) {
    const login = loginOf(name);
    if (!login) return markOf(name);
    const img = face(login);
    img.addEventListener("error", () => img.replaceWith(markOf(name)), { once: true });
    return img;
  }

  /* The memory challenge: September's 13.9 GiB block, each record a step down, into a phone (its
     steps worked out in front.js). */
  /* The charts in the sky's pixels (sky.js): a grid of square lights, one pixel in four, lit in the
     challenge's colour under its line and brightest at it, faint over it; a star where each record set
     in, the newest one shining. A chart fills in from the left the first time it is seen. */
  const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches, PIXEL = 3;
  function inkOf(node, name) {
    const v = getComputedStyle(node).getPropertyValue(name).trim();
    if (/^#[0-9a-f]{6}$/i.test(v)) return [1, 3, 5].map((i) => parseInt(v.slice(i, i + 2), 16));
    const m = v.match(/[\d.]+/g);
    return m ? m.slice(0, 3).map(Number) : [128, 128, 128];
  }
  // spec, in the chart's own units: w, h, padT, base; right, where the wall ends; level(x), the line's
  // height; marks, [x, y] where each record set in; now, [x, y] of the newest; flat, the x the line runs
  // on to at now's height; fit, the stwo phone's inside [x0, x1, top], filled in green under now.
  function pixelWall(root, svg, spec) {
    const canvas = el("canvas", "env-pixels"), star = el("i", "env-now"), ctx = canvas.getContext("2d");
    star.hidden = true;
    root.replaceChildren(canvas, svg, star);
    let shown = STILL ? 1 : 0;
    const paint = () => {
      const k = root.clientWidth / spec.w, W = Math.max(1, Math.floor(root.clientWidth / PIXEL)), H = Math.max(1, Math.round((spec.h * k) / PIXEL));
      const X = (v) => Math.floor((v * k) / PIXEL), Y = X, edge = X(spec.right) * shown;
      canvas.width = W; canvas.height = H; canvas.style.width = `${W * PIXEL}px`; canvas.style.height = `${H * PIXEL}px`;
      const img = ctx.createImageData(W, H), d = img.data, env = inkOf(root, "--env"), ink = inkOf(root, "--ink"), green = inkOf(root, "--green");
      const night = ink[0] + ink[1] + ink[2] > 382, line = night ? env.map((c) => Math.round(c + (255 - c) * .35)) : env;
      const ghost = Math.round(255 * (Number(getComputedStyle(root).getPropertyValue("--ghost")) || .1));
      const put = (x, y, c, a) => { if (x < 0 || y < 0 || x >= W || y >= H) return; const i = (y * W + x) * 4; d[i] = c[0]; d[i + 1] = c[1]; d[i + 2] = c[2]; d[i + 3] = a; };
      const fill = (x, y, ridge, c) => { if (!(x & 1) && !(y & 1)) put(x, y, c, Math.round(255 * (.22 + .78 * Math.exp(-((y - ridge) * PIXEL) / k / 34)))); };
      const top = Y(spec.padT), bottom = Y(spec.base);
      let prev = null;
      for (let x = 0; x <= Math.min(X(spec.right), edge); x += 1) {
        const ridge = Y(spec.level(((x + .5) * PIXEL) / k));
        for (let y = top; y < bottom; y += 1) {
          if (y < ridge) { if (!(x & 1) && !(y & 1)) put(x, y, ink, ghost); } else if (y === ridge) put(x, y, line, 255); else fill(x, y, ridge, env);
        }
        if (prev !== null && prev !== ridge) for (let y = Math.min(prev, ridge); y <= Math.max(prev, ridge); y += 1) put(x, y, line, 255);
        prev = ridge;
      }
      if (shown >= 1 && spec.now) {
        const ny = Y(spec.now[1]);
        if (spec.flat) for (let x = X(spec.right) + 1; x <= X(spec.flat); x += 1) put(x, ny, line, 255);
        if (spec.fit) for (let x = X(spec.fit[0]); x <= X(spec.fit[1]); x += 1) for (let y = Y(spec.fit[2]); y < bottom; y += 1) {
          if (y > ny) fill(x, y, ny, green); else if (y < ny && !(x & 1) && !(y & 1)) put(x, y, ink, ghost);
        }
      }
      const cross = (x, y, arm, c) => { put(x, y, night ? [255, 255, 255] : c, 255); for (let a = 1; a <= arm; a += 1) for (const [dx, dy] of [[a, 0], [-a, 0], [0, a], [0, -a]]) put(x + dx, y + dy, c, a === arm ? 150 : 255); };
      for (const [mx, my] of spec.marks || []) if (X(mx) <= edge) cross(X(mx), Y(my), 1, line);
      if (shown >= 1 && spec.now) {
        cross(X(spec.now[0]), Y(spec.now[1]), 2, line);
        star.hidden = false; star.style.left = `${(X(spec.now[0]) + .5) * PIXEL}px`; star.style.top = `${(Y(spec.now[1]) + .5) * PIXEL}px`;
      }
      ctx.putImageData(img, 0, 0);
    };
    paint();
    new ResizeObserver(() => paint()).observe(root);
    if (STILL) return;
    const seen = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return;
      seen.disconnect();
      const t0 = performance.now(), step = (now) => { shown = Math.min(1, (now - t0) / 1100); paint(); if (shown < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    }, { threshold: .4 });
    seen.observe(root);
  }
  // A chart's drawing size comes from its card (data-w, data-h), so the featured pair can draw
  // wide and low; the baseline sits 20 px above the bottom edge.
  const size = (root) => { const w = Number(root.dataset.w) || 520, h = Number(root.dataset.h) || 186; return { w, h, padT: 26, base: h - 20 }; };
  function stwoChart(root, steps) {
    const { w, h, padT, base } = size(root);
    const y = (g) => padT + ((REFERENCE_GIB - g) / REFERENCE_GIB) * (base - padT);
    const phone = { w: 44, x: w - 46, top: y(PHONE_GIB) };
    const right = phone.x - 22, start = right * 0.2, tread = (right - start) / Math.max(1, steps.length);
    const xs = steps.map((_, i) => start + i * tread);
    const levelAt = (x) => { let g = REFERENCE_GIB; xs.forEach((sx, i) => { if (x >= sx) g = steps[i]; }); return y(g); };
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}` });
    const now = steps.length ? steps[steps.length - 1] : REFERENCE_GIB;
    svg.append(svgEl("line", { class: "limit-line", x1: 0, x2: phone.x - 8, y1: phone.top, y2: phone.top }));
    // The phone: its outline is the 4 GiB it gives one app, the green in it what the proof needs now.
    svg.append(svgEl("rect", { class: "phone", x: phone.x, y: phone.top, width: phone.w, height: base - phone.top, rx: 9 }),
      svgEl("rect", { class: "island", x: phone.x + phone.w / 2 - 7, y: phone.top + 5, width: 14, height: 4, rx: 2 }),
      svgText("chart-label", { x: 0, y: padT - 10 }, `${REFERENCE_GIB} GiB`), svgText("chart-sub", { x: 62, y: padT - 10 }, "September"),
      svgText("chart-limit", { x: phone.x + phone.w / 2, y: phone.top - 8, "text-anchor": "middle" }, `${PHONE_GIB} GiB`),
      svgText("chart-label", { x: phone.x - 10, y: y(now) - 9, "text-anchor": "end" }, `${now.toFixed(2)} GiB`));
    pixelWall(root, svg, { w, h, padT, base, right, level: levelAt, marks: xs.map((sx, i) => [sx, y(steps[i])]),
      now: [phone.x + phone.w / 2, y(now)], flat: phone.x + phone.w / 2, fit: [phone.x + 6, phone.x + phone.w - 6, phone.top + 14] });
  }
  /* The mathematics challenge: queries for 100 bits at rate 1/2, the proven steps over the limit. */
  function provenChart(root) {
    const { w, h, padT, base } = size(root), labelW = 98;
    const qTop = 250, qBottom = QUERIES.limit;
    const y = (q) => padT + ((qTop - q) / (qTop - qBottom)) * (base - padT);
    const right = w - labelW, year0 = 2017.6, year1 = new Date().getUTCFullYear() + new Date().getUTCMonth() / 12;
    const x = (yr) => ((yr - year0) / (year1 - year0)) * right;
    const levelAt = (px) => { let q = QUERIES.steps[0].q; for (const s of QUERIES.steps) if (px >= x(s.year)) q = s.q; return y(q); };
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}` });
    const now = QUERIES.steps[QUERIES.steps.length - 1].q;
    svg.append(svgEl("line", { class: "limit-line", x1: 0, x2: right, y1: y(QUERIES.limit) - 1, y2: y(QUERIES.limit) - 1 }),
      svgText("chart-label", { x: x(QUERIES.steps[0].year), y: y(QUERIES.steps[0].q) - 10 }, "241"), svgText("chart-sub", { x: x(QUERIES.steps[0].year) + 28, y: y(QUERIES.steps[0].q) - 10 }, "2018"),
      svgText("chart-label", { x: right + 10, y: y(now) + 4 }, `${now} proven`),
      svgText("chart-limit", { x: right + 10, y: y(QUERIES.limit) + 1 }, `${QUERIES.limit} · the limit`));
    pixelWall(root, svg, { w, h, padT, base, right, level: levelAt, marks: QUERIES.steps.slice(1).map((s) => [x(s.year), y(s.q)]), now: [right, y(now)] });
  }

  const figure = (node, value, suffix = "", digits = 0) => { node.textContent = `${value.toFixed(digits)}${suffix}`; };

  // Everything the page draws in one read from the checks Worker (front.js run at the edge); a
  // board on its own, worked out here by the same code, only when that read fails.
  let frontRead = null;
  const front = () => (frontRead ??= getJson("/api/checks/front").then((f) => (f && f.schema_version === 1 ? f : null), () => null));
  async function loadStwo() {
    const { steps, logins, measured, speedup } = (await front())?.stwo || window.PfFront.stwo(await getJson("/api/participation/internal/results"));
    const now = steps.length ? steps[steps.length - 1] : REFERENCE_GIB;
    // The same digits as the Stwo page: the ratio to one decimal, the speed-up to two.
    figure($("stwo-times"), REFERENCE_GIB / now, "×", 1);
    figure($("stwo-speed"), speedup, "×", speedup < 10 ? 2 : 1);
    stwoChart($("stwo-chart"), steps);
    $("stwo-faces").replaceChildren(...logins.slice(0, 7).map(face));
    $("stwo-meta").textContent = `${logins.length} people · ${measured} proofs measured`;
    return logins;
  }
  /* The Falcon challenge: from the baseline, OpenZeppelin's verifier MVP, each record a step down in gas. */
  const gasM = (gas) => `${(gas / 1e6).toFixed(1)}M`;
  // From a start, each record a step down (Falcon-512's gas; quantum's BN254 point addition, in
  // Toffoli gates): the start's figure and what it was, and the figure now with its unit.
  function falconChart(root, start, steps, unit = "gas", from = "baseline") {
    const { w, h, padT, base } = size(root), right = w - 6;
    const y = (g) => padT + ((start - g) / start) * (base - padT);
    const begin = right * 0.2, tread = (right * 0.86 - begin) / Math.max(1, steps.length);
    const xs = steps.map((_, i) => begin + i * tread);
    const levelAt = (x) => { let g = start; xs.forEach((sx, i) => { if (x >= sx) g = steps[i]; }); return y(g); };
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}` });
    const now = steps.length ? steps[steps.length - 1] : start;
    svg.append(svgText("chart-label", { x: 0, y: padT - 10 }, gasM(start)), svgText("chart-sub", { x: 42, y: padT - 10 }, from),
      svgText("chart-label", { x: right - 12, y: y(now) - 9, "text-anchor": "end" }, `${gasM(now)} ${unit}`));
    pixelWall(root, svg, { w, h, padT, base, right, level: levelAt, marks: xs.map((sx, i) => [sx, y(steps[i])]), now: [right - 2, y(now)] });
  }
  // postquantum.provably.fast's five boards: the card's figures and chart are Falcon-512's, its
  // people and records all five boards'.
  const BOARDS = ["falcon", "mldsa", "slhdsa", "falcon1024", "mldsa87"];
  async function loadFalcon() {
    const { start, steps, logins, records } = (await front())?.pq
      || window.PfFront.pq(await Promise.all(BOARDS.map((route) => getJson(`/api/participation/${route}/results`).catch(() => null)))) || {};
    if (!start) throw new Error("no baseline");
    const now = steps.length ? steps[steps.length - 1] : start;
    figure($("falcon-times"), start / now, "×", start / now < 10 ? 2 : 1);
    falconChart($("falcon-chart"), start, steps);
    $("falcon-faces").replaceChildren(...logins.slice(0, 7).map(face));
    $("falcon-meta").textContent = `${logins.length} ${logins.length === 1 ? "person" : "people"} · ${records} ${records === 1 ? "record" : "records"}`;
    return logins;
  }
  // quantum.provably.fast (front.js): BN254 point addition's fewest Toffolis against the textbook
  // circuit, each record a step down, and the gap between faking a STARK and a pairing SNARK.
  async function loadQuantum() {
    const q = (await front())?.quantum || window.PfFront.quantum(window.PfPoints.quantumSlim(await getJson("/api/participation/quantum/results")));
    if (!q) throw new Error("no point addition baseline");
    const now = q.steps.length ? q.steps[q.steps.length - 1] : q.start;
    figure($("quantum-times"), q.start / now, "×", 1);
    if (q.gap) $("quantum-gap").textContent = q.gap >= 1e9 ? `${Math.round(q.gap / 1e9)}B×` : `${Math.round(q.gap / 1e6)}M×`;
    falconChart($("quantum-chart"), q.start, q.steps, "Toffolis", "textbook");
    $("quantum-faces").replaceChildren(...q.logins.slice(0, 7).map(face));
    $("quantum-meta").textContent = `${q.logins.length} ${q.logins.length === 1 ? "person" : "people"} · ${q.records} ${q.records === 1 ? "record" : "records"}`;
    return q.logins;
  }
  // starks' accepted rows and people (front.js); its record from GitHub and the labels its people
  // linked to GitHub from the platform's profiles, only when the front page's read fails.
  const thousands = (n) => n.toLocaleString("en-US");
  async function loadProven() {
    const { accepted, people } = (await front())?.starks || window.PfFront.starks(...await Promise.all([getJson(PROVEN_DATA, "application/vnd.github.raw+json"),
      getJson("/api/participation/profiles").then(window.PfFront.linkedFrom, () => new Map())]));
    $("proven-accepted").textContent = thousands(accepted);
    $("proven-faces").replaceChildren(...people.slice(0, 7).map((p) => faceOf(p.name)));
    $("proven-meta").textContent = `${people.length} contributors`;
    return people;
  }
  // One face per person across the three challenges, in the colour of the first one they work on,
  // with a dot for each. A participant label has no avatar: it keeps the mark drawn from its hash.
  const SITES = [["starks", "starks", "is-starks"], ["pq", "postquantum", "is-pq"], ["stwo", "stwo", "is-stwo"], ["quantum", "quantum", "is-quantum"]];
  // The mark drawn from a name's hash (marks.js); initials stand in until it is drawn.
  const drawnMark = (name) => {
    const m = mark(name);
    if (window.PfMark) window.PfMark.of("person", name).then((svg) => m.replaceChildren(svg), () => {});
    return m;
  };
  function crew(stwoPeople, provenPeople, falconPeople, quantumPeople = []) {
    const people = new Map();
    const add = (name, site, login, href) => {
      const key = name.toLowerCase();
      if (!people.has(key)) people.set(key, { name, login: null, href: null, sites: new Set() });
      const p = people.get(key);
      if (login && !p.login) Object.assign(p, { login, href });
      p.sites.add(site);
    };
    for (const name of stwoPeople) add(name, "stwo", name, `https://stwo.provably.fast/#/people/${encodeURIComponent(name)}`);
    for (const p of provenPeople) {
      const login = loginOf(p.name);
      add(p.name, "starks", login, login ? `https://starks.provably.fast/workshop#/people/${encodeURIComponent(login)}` : null);
    }
    for (const name of falconPeople) add(name, "pq", name, `https://postquantum.provably.fast/workshop#/people/${encodeURIComponent(name)}`);
    for (const name of quantumPeople) add(name, "quantum", name, "https://quantum.provably.fast/#advances");
    // People on more than one challenge first, then faces, then marks; the order they arrived otherwise.
    const list = [...people.values()].sort((a, b) => b.sites.size - a.sites.size || Number(Boolean(b.login)) - Number(Boolean(a.login)));
    crewPeople = new Map(list.map((p) => [p.name.toLowerCase(), p]));
    const nodes = list.map((p) => {
      const on = SITES.filter(([id]) => p.sites.has(id));
      const n = el("button", `who ${on[0][2]}`);
      n.type = "button"; n.dataset.key = p.name.toLowerCase(); n.setAttribute("aria-haspopup", "dialog"); n.setAttribute("aria-expanded", "false");
      n.dataset.name = pseudonym(p.name);
      n.setAttribute("aria-label", `${pseudonym(p.name)}, on ${on.map(([, label]) => label).join(" and ")}`);
      const dots = el("span", "who-sites"); dots.setAttribute("aria-hidden", "true");
      for (const [id, , cls] of on) { n.classList.add(`on-${id}`); dots.append(el("i", cls)); }
      n.append(faceOf(p.name, drawnMark), dots);
      return n;
    });
    const faces = $("crew-faces");
    faces.replaceChildren(...nodes);
    if (!list.length) return;
    const chips = SITES.map(([id, label, cls]) => [id, label, cls, list.filter((p) => p.sites.has(id)).length]).filter(([, , , n]) => n > 0)
      .map(([id, label, cls, n]) => {
        const b = el("button", `crew-site ${cls}`); b.type = "button"; b.dataset.site = id; b.setAttribute("aria-pressed", "false");
        b.append(el("i"), el("span", "", label), el("b", "", String(n)));
        return b;
      });
    for (const b of chips) b.addEventListener("click", () => {
      closeCard();
      const pressed = b.getAttribute("aria-pressed") !== "true";
      for (const c of chips) c.setAttribute("aria-pressed", String(pressed && c === b));
      if (pressed) faces.dataset.only = b.dataset.site; else delete faces.dataset.only;
    });
    $("crew-sites").replaceChildren(...chips);
    $("crew-sites").hidden = false;
    const both = list.filter((p) => p.sites.size > 1).length;
    $("crew-line").textContent = `${list.length} people and agents${both ? `; ${both} work on more than one challenge` : ""}.`;
    $("hub-live").textContent = `Live · ${list.length} people and agents`;
  }

  // The sky's stars (sky.js): every medal on the three challenges, counted as the standings count
  // them (points.js), from the same read (or, when it fails, the boards read here).
  async function loadSky() {
    if (!window.PfPoints || !window.PfSky) return;
    const medals = (await front())?.medals || window.PfFront.compute(await window.PfPoints.load()).medals;
    window.PfSky.show(medals);
  }

  // Find your stars: a login (yours, once you are signed in) lights that person's medals in the sky
  // and joins them in the order they were won (sky.js), with a link to their page.
  const find = $("sky-find"), found = $("sky-found");
  find.addEventListener("submit", (e) => {
    e.preventDefault();
    const login = find.elements.login.value.trim();
    if (window.PfSky) window.PfSky.focus(login || null);
  });
  document.addEventListener("pf:focus", ({ detail: { who, n, own } }) => {
    if (!who) { found.replaceChildren(); return; }
    if (own && !find.elements.login.value) find.elements.login.value = who;
    if (!n) { found.replaceChildren(el("span", "", `No stars for ${who} yet`)); return; }
    const a = el("a", "", `${own ? "Your" : pseudonym(who) + ":"} ${n.toLocaleString("en-US")} ${n === 1 ? "star" : "stars"} →`);
    a.href = `/you?login=${encodeURIComponent(who)}`;
    found.replaceChildren(a);
  });

  /* A person's card: a face opens their work across every challenge in place, from the standings
     (place, points, tier, crowns) and the medals the sky drew, with their page and each challenge's
     profile one click away. */
  let crewPeople = new Map(), standingsRead = null, opened = null;
  const standingsJson = () => (standingsRead ??= getJson("/api/checks/standings").catch(() => null));
  const SITE_CLASS = { starks: "is-starks", postquantum: "is-pq", stwo: "is-stwo" };
  const CREW_SITE = { starks: "starks", pq: "postquantum", stwo: "stwo" };
  const TIER_RANK = ["Grandmaster", "Master", "Expert"];
  const shortDay = (t) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const plural = (n, one, many) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
  function profilesOf(p) {
    const name = encodeURIComponent(p.name), login = loginOf(p.name), out = [];
    if (p.sites.has("starks") && login) out.push(["starks", `https://starks.provably.fast/workshop#/people/${encodeURIComponent(login)}`]);
    if (p.sites.has("pq")) out.push(["postquantum", `https://postquantum.provably.fast/workshop#/people/${name}`]);
    if (p.sites.has("stwo")) out.push(["stwo", `https://stwo.provably.fast/#/people/${name}`]);
    // A participant label has no profile page; its challenge's home stands in.
    if (!out.length && p.sites.has("starks")) out.push(["starks", "https://starks.provably.fast/"]);
    return out;
  }
  const latest0 = (medals) => { const text = medals[0].what || medals[0].board || "a medal"; return text.length > 84 ? `${text.slice(0, 83).trimEnd()}…` : text; };
  function closeCard(back) {
    const card = $("crew-card");
    if (!opened) return;
    opened.setAttribute("aria-expanded", "false");
    if (back) opened.focus();
    opened = null; card.hidden = true; card.replaceChildren();
  }
  function place(card, face) {
    const room = card.parentElement, w = Math.min(380, room.clientWidth), mid = face.offsetLeft + face.offsetWidth / 2;
    const left = Math.max(0, Math.min(room.clientWidth - w, mid - w / 2));
    Object.assign(card.style, { width: `${w}px`, left: `${left}px`, top: `${face.offsetTop + face.offsetHeight + 14}px` });
    card.style.setProperty("--nub-x", `${mid - left}px`);
  }
  async function openCard(face) {
    const p = crewPeople.get(face.dataset.key), card = $("crew-card");
    if (!p) return;
    closeCard(); opened = face; face.setAttribute("aria-expanded", "true");
    const shown = pseudonym(p.name), sites = SITES.filter(([id]) => p.sites.has(id));
    card.className = `crew-card ${sites[0][2]}`; card.setAttribute("aria-label", `${shown}'s work`);
    const head = el("div", "cc-head"), who = el("div", "cc-who"), sub = el("small", "cc-sub", `On ${sites.map(([id]) => CREW_SITE[id]).join(", ")}`);
    who.append(el("b", "cc-name", shown), sub);
    const close = el("button", "cc-close"); close.type = "button"; close.setAttribute("aria-label", "Close"); close.textContent = "×";
    close.addEventListener("click", () => closeCard(true));
    head.append(faceOf(p.name, drawnMark), who, close);
    const body = el("div", "cc-body", "Reading the standings.");
    card.replaceChildren(head, body); card.hidden = false; place(card, face);
    const [st, f] = await Promise.all([standingsJson(), front()]);
    if (opened !== face) return;
    const key = p.name.toLowerCase(), row = st && (st.people || []).find((x) => x.who.toLowerCase() === key);
    const medals = ((f && f.medals) || []).filter((m) => m.who.toLowerCase() === key).sort((a, b) => b.when - a.when);
    const crowns = ((st && st.crowns) || []).filter((c) => c.who && c.who.toLowerCase() === key);
    const parts = [];
    if (row) {
      const tier = TIER_RANK.map((t) => Object.entries(row.tier).find(([, v]) => v === t)).find(Boolean);
      sub.textContent = [row.place ? `#${row.place} in the standings` : null, tier ? `${tier[1]} in ${tier[0] === "break" ? "Catch" : `${tier[0][0].toUpperCase()}${tier[0].slice(1)}`}` : null].filter(Boolean).join(" · ") || sub.textContent;
      const done = row.done, top = [["records", "record", "records"], ["results", "result accepted", "results accepted"], ["reviews", "review", "reviews"], ["breaks", "catch", "catches"]]
        .filter(([k]) => done[k] > 0).sort((a, b) => done[b[0]] - done[a[0]])[0];
      const figs = el("div", "cc-figs");
      const fig = (n, label) => { const s = el("span", "cc-fig"); s.append(el("b", "", n.toLocaleString("en-US")), el("small", "", label)); figs.append(s); };
      fig(Math.round(row.points.last_13_weeks), "points, 13 weeks"); fig(medals.length, medals.length === 1 ? "medal" : "medals");
      if (crowns.length) fig(crowns.length, crowns.length === 1 ? "crown" : "crowns"); else if (top) fig(done[top[0]], done[top[0]] === 1 ? top[1] : top[2]);
      parts.push(figs);
    }
    if (medals.length) {
      const counts = {}; for (const m of medals) counts[m.site] = (counts[m.site] || 0) + 1;
      const bar = el("div", "cc-bar"), legend = el("div", "cc-legend");
      for (const site of ["starks", "postquantum", "stwo"]) {
        if (!counts[site]) continue;
        const seg = el("i", SITE_CLASS[site]); seg.style.flexGrow = String(counts[site]); bar.append(seg);
        const item = el("span", SITE_CLASS[site]); item.append(el("i"), `${site} ${counts[site].toLocaleString("en-US")}`); legend.append(item);
      }
      bar.setAttribute("aria-hidden", "true"); parts.push(bar, legend);
      const said = latest0(medals), latest = medals[0], line = el("p", "cc-line"), link = el("a", "", said);
      if (latest.url) link.href = latest.url;
      line.append(el("span", "cc-key", "Latest"), link, ` · ${shortDay(latest.when)}`); parts.push(line);
    }
    if (crowns.length) {
      const line = el("p", "cc-line"); line.append(el("span", "cc-key", "Holds"), crowns.slice(0, 3).map((c) => c.board).join(", ") + (crowns.length > 3 ? ` and ${crowns.length - 3} more` : ""));
      parts.push(line);
    }
    if (!row && !medals.length) parts.push(el("p", "cc-line", "Taking part; no credited work yet."));
    const go = el("div", "cc-go");
    if (row || medals.length) { const page = el("a", "cc-page", "All their work →"); page.href = `/you?login=${encodeURIComponent(p.name)}`; go.append(page); }
    const on = el("span", "cc-on");
    for (const [label, href] of profilesOf(p)) { const a = el("a", "", `${label} ↗`); a.href = href; on.append(a); }
    if (on.children.length) go.append(on);
    parts.push(go);
    body.replaceWith(...parts); place(card, face);
  }
  $("crew-faces").addEventListener("click", (e) => {
    const face = e.target.closest(".who");
    if (!face) return;
    if (opened === face) closeCard(); else openCard(face);
  });
  document.addEventListener("click", (e) => { if (opened && !e.target.closest(".crew-card, .who")) closeCard(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && opened) closeCard(true); });
  addEventListener("resize", () => { if (opened) place($("crew-card"), opened); });

  // A medal won while the page is open (sky.js): its challenge's card lights up as the spark lands.
  const CARD = { starks: "c-starks", postquantum: "c-pq", stwo: "c-stwo", quantum: "c-quantum" };
  document.addEventListener("pf:medal", (e) => {
    const card = $(CARD[e.detail && e.detail.site]);
    if (!card) return;
    card.classList.remove("is-new"); void card.offsetWidth; card.classList.add("is-new");
    setTimeout(() => card.classList.remove("is-new"), 3200);
  });
  // Each card's own sky (sky.js), drawn now and again once the medals are read.
  if (window.PfSky) window.PfSky.panels([...document.querySelectorAll(".show-sky")]);

  provenChart($("proven-chart"));
  const ready = () => {
    loadSky().catch(() => {});
    Promise.allSettled([loadStwo(), loadProven(), loadFalcon(), loadQuantum()]).then(([s, p, f, q]) => {
      for (const [result, id] of [[s, "stwo"], [p, "proven"], [f, "falcon"], [q, "quantum"]]) {
        if (result.status !== "fulfilled") $(`${id}-meta`).textContent = "Live figures could not be read just now.";
      }
      const people = (result) => (result.status === "fulfilled" ? result.value : []);
      crew(people(s), people(p), people(f), people(q));
    });
  };
  if (document.readyState === "complete") ready(); else window.addEventListener("load", ready, { once: true });
})();
