// postquantum.provably.fast's boards. The home page shows the four signatures as one table, every record on
// one chart, the latest improvements and everyone who made them. A signature's own page (body
// data-board) shows its figures, its chart, its records, its breaks and its latest scores. The pages
// carry their figures as they were built; this fills the rest from the boards' public results, without
// motion.
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  // Starknet lets a transaction's validation spend this much gas.
  const LIMIT = 100_000_000;
  // The room a record's account leaves for other components (the boards' account_budget).
  const ROOM = "A record's account uses at most 70% of Starknet's class size limits, 75% if 2× cheaper, so SRC9 and session keys still fit.";
  // What a transaction pays for a board's record (data/pq-accounts.json): Falcon's verifier plus its
  // account's overhead, ML-DSA-44's account as measured with its key set up, ML-DSA-87's score as it
  // is (it is scored as the account). A signature's own page says which in its price note.
  const BOARDS = [
    { key: "falcon", name: "Falcon-512", family: "falcon", page: "/record", metric: "verifier, gas", baseline: "OpenZeppelin's Falcon-512 verifier MVP.",
      priced: "the record plus its account's checks", tx: (g, a) => g + a.falcon.validate_overhead_l2_gas },
    { key: "mldsa", name: "ML-DSA-44", family: "mldsa", page: "/mldsa", metric: "verifier from scratch, gas", baseline: "The season's verifier.",
      priced: "the account, its key set up once", tx: (g, a) => a.mldsa.validate_l2_gas },
    { key: "slhdsa", name: "SLH-DSA-128s", family: "slhdsa", page: "/slhdsa", metric: "verifier, gas", baseline: "The season's verifier, from FIPS 205.",
      priced: "one signature check, a recovery key's", tx: (g) => g, worst: true, limit: true },
    { key: "falcon1024", name: "Falcon-1024", family: "falcon", page: "/falcon1024", metric: "verifier, gas", baseline: "The season's verifier.",
      priced: "the record plus its account's checks", tx: (g, a) => g + a.falcon1024.validate_overhead_l2_gas },
    { key: "mldsa87", name: "ML-DSA-87", family: "mldsa", page: "/mldsa87", metric: "account transaction, gas", baseline: "The season's account.",
      priced: "the account's validation", tx: (g) => g, worst: true, limit: true },
  ];
  const BY_KEY = Object.fromEntries(BOARDS.map((b) => [b.key, b]));
  // NIST security levels (the board's level meters): Level 1 is as hard to break as AES-128,
  // Level 5 as AES-256.
  const LEVEL = { falcon: 1, mldsa: 2, slhdsa: 1, falcon1024: 5, mldsa87: 5 };
  const FAMILY_COLOR = { falcon: "var(--violet)", mldsa: "var(--pink)", slhdsa: "var(--platform)" };
  // A signature's own page names its board; the home page names none.
  const SEASON = BY_KEY[document.body.dataset.board] || null;
  // person: undefined when nobody is picked; null picks the anonymous agents.
  const state = { board: SEASON ? SEASON.key : "falcon", index: -1, pinned: false, person: undefined, sort: "joined", data: {} };

  // Elements, numbers and names
  function el(tag, attrs = {}, ...children) {
    const node = tag.startsWith("svg:") ? document.createElementNS(SVG, tag.slice(4)) : document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) if (value !== null && value !== undefined) node.setAttribute(key, value);
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  }
  const icon = (name, cls) => el("svg:svg", { class: cls, "aria-hidden": "true", focusable: "false" }, el("svg:use", { href: `#${name}` }));
  const json = (url) => fetch(url, { cache: "no-cache", headers: { accept: "application/json" } })
    .then((response) => (response.ok ? response.json() : null)).catch(() => null);
  const millions = (gas) => (gas >= 1e9 ? `${(gas / 1e9).toFixed(2)}B` : `${(gas / 1e6).toFixed(gas >= 1e8 ? 1 : 2)}M`);
  const compact = (gas) => (gas >= 1e9 ? `${(gas / 1e9).toFixed(2)}B` : gas >= 1e6 ? `${(gas / 1e6).toFixed(gas >= 1e7 ? 1 : 2)}M` : gas >= 1e3 ? `${Math.round(gas / 1e3)}k` : String(gas));
  const short = (gas) => (gas >= 1e9 ? `${(gas / 1e9).toFixed(2)}B` : gas >= 100e6 ? `${Math.round(gas / 1e6)}M` : `${(gas / 1e6).toFixed(1)}M`);
  const dollars = (usd) => (usd >= 0.1 ? `$${usd.toFixed(2)}` : `$${usd.toPrecision(2)}`);
  const percent = (p) => `${p >= 0.01 ? (p * 100).toFixed(1) : p >= 0.0001 ? (p * 100).toFixed(2) : Number((p * 100).toPrecision(1))}%`;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const scored = (row) => (row && Number.isSafeInteger(row.score_l2_gas) && row.score_l2_gas > 0 ? row.score_l2_gas : 0);
  const isLogin = (name) => typeof name === "string" && /^[A-Za-z0-9-]{1,39}$/.test(name);
  const day = (ms) => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const when = (ms) => `${day(ms)}, ${new Date(ms).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" })} UTC`;
  function ago(ms) {
    const s = Math.max(0, (Date.now() - ms) / 1000);
    return s < 3600 ? `${Math.max(1, Math.round(s / 60))} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
  }
  const smooth = () => (matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");
  // A self-reported model as people say it: claude-opus-5-5 is Claude Opus 5.5, gpt-6 is GPT-6.
  function model(name) {
    if (typeof name !== "string" || !name.trim()) return null;
    const raw = name.trim(), low = raw.toLowerCase();
    const family = /claude|opus|sonnet|haiku|fable|mythos/.test(low) ? "claude" : /gpt|openai|codex/.test(low) ? "openai" : null;
    const words = low.split(/[-_\s]+/), version = [];
    while (words.length && /^\d+$/.test(words[words.length - 1])) version.unshift(words.pop());
    const label = /^gpt/.test(low) ? raw.toUpperCase()
      : family ? `${words.map((w) => w[0].toUpperCase() + w.slice(1)).join(" ")}${version.length ? ` ${version.join(".")}` : ""}` : raw;
    return { family, label };
  }
  function face(login, size = 32) {
    if (!login) return el("span", { class: "pq-face is-anon", style: `--s:${size}px`, "aria-hidden": "true" }, "A");
    return el("img", { class: "pq-face", src: `https://avatars.githubusercontent.com/${encodeURIComponent(login)}?size=${size * 2}`,
      alt: "", width: size, height: size, loading: "lazy", decoding: "async", style: `--s:${size}px` });
  }
  function modelTag(m) {
    if (!m) return null;
    return el("span", { class: "pq-model", title: `Self-reported: ${m.label}` }, m.family ? icon(`${m.family}-mark`, "pq-model-mark") : null, m.label);
  }
  const personLink = (login) => (login ? el("a", { class: "pq-person-name", href: `/workshop#/people/${encodeURIComponent(login)}` }, `@${login}`)
    : el("span", { class: "pq-person-name" }, "Anonymous agent"));
  const byline = (login) => (login ? `@${login}` : "Anonymous agent");

  // The data: each board's records in order, with what each one saved over the record before it,
  // whose work it builds on and the attacks it withstood.
  function build(cfg, board) {
    const base = scored(board && board.baseline);
    if (!base) return null;
    let prev = base;
    const records = (board.records || []).filter((r) => scored(r) && r.job_id !== board.baseline.job_id).map((r, i) => {
      const gas = scored(r), saved = prev - gas, pct = saved / prev, login = isLogin(r.github_login) ? r.github_login : null;
      prev = gas;
      const builds = (Array.isArray(r.builds_on) ? r.builds_on : []).map((b) => b && b.github_login).filter((name) => isLogin(name) && name !== login);
      return { i, gas, saved, pct, login, model: model(r.model), title: typeof r.title === "string" ? r.title : "",
        at: r.finished_at || r.submitted_at || 0, job: r.job_id, broken: Boolean(r.broken_by), builds: [...new Set(builds)],
        withstood: Number.isSafeInteger(r.attacks_withstood) ? r.attacks_withstood : 0 };
    });
    return { cfg, base, records, board };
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

  function initPrompt() {
    const button = $("prompt-copy"), status = $("prompt-status"), text = $("prompt-text");
    if (!button || !text) return;
    const label = button.textContent;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text.textContent);
        button.textContent = "Copied"; button.classList.add("is-done"); status.textContent = "";
        setTimeout(() => { button.textContent = label; button.classList.remove("is-done"); }, 2200);
      } catch {
        text.hidden = false;
        status.textContent = "Copy failed. Select the lines and paste them into your agent.";
      }
    });
  }

  // A board's figures, as the home page's row or a signature's own page says them: the price per
  // transaction, how many times cheaper, whether it fits Starknet's limit, its records and the current
  // record's code.
  function spark(svg, base, records, limit) {
    const y = (gas) => 2 + (1 - gas / base) * 24;
    const dx = 120 / (records.length + 1);
    let d = `M0 ${y(base).toFixed(1)}`;
    records.forEach((r, i) => { d += ` H${((i + 1) * dx).toFixed(1)} V${y(r.gas).toFixed(1)}`; });
    const parts = [];
    if (limit && LIMIT < base) parts.push(el("svg:line", { class: "pq-limit", x1: 0, x2: 120, y1: y(LIMIT).toFixed(1), y2: y(LIMIT).toFixed(1) }));
    parts.push(el("svg:path", { class: "pq-line", d: `${d} H120` }));
    svg.replaceChildren(...parts);
  }
  function fillRow(entry, price, accounts) {
    const { cfg, base, records, board } = entry, row = $(`row-${cfg.key}`);
    if (!row) return;
    const field = (name) => row.querySelector(`[data-f="${name}"]`);
    const set = (name, text) => { const node = field(name); if (node) node.textContent = text; };
    const now = records.length ? records[records.length - 1].gas : base;
    const people = new Set(records.map((r) => r.login).filter(Boolean));
    set("times", `${(base / now).toFixed(2)}×`);
    set("base", `from ${short(base)}`);
    set("count", `${plural(records.length, "record", "records")} · ${plural(people.size, "person", "people")}`);
    set("records", String(records.length));
    set("people", plural(people.size, "person", "people"));
    const lead = records.length ? records[records.length - 1].job : null;
    for (const view of ["code", "diff"]) if (lead && field(view)) field(view).href = `/${view}?job=${encodeURIComponent(lead)}`;
    if (field("spark")) spark(field("spark"), base, records, cfg.limit);
    if (!accounts) return;
    const tx = cfg.tx(now, accounts);
    const worst = cfg.worst && board.record && Number.isSafeInteger(board.record.worst_l2_gas) ? board.record.worst_l2_gas : tx;
    set("gas", `${tx >= 1e9 ? `${(tx / 1e9).toFixed(2)}B` : `${(tx / 1e6).toFixed(1)}M`} gas`);
    if (price && price.usd_per_gas > 0) set("usd", dollars(tx * price.usd_per_gas));
    const fit = field("fit"), over = worst / LIMIT - 1;
    if (!fit) return;
    fit.classList.toggle("is-yes", over <= 0); fit.classList.toggle("is-near", over > 0);
    fit.lastChild.textContent = over <= 0 ? "Yes" : over < 1 ? `${(over * 100).toFixed(1)}% over` : `${Math.round(worst / LIMIT)}× over`;
  }

  // The chart: one board's records as steps from its baseline, each a point to read.
  const GEOM = { padL: 56, padR: 16, padT: 16, padB: 28 };
  function geometry(entry, width, height) {
    const { padL, padR, padT, padB } = GEOM, n = entry.records.length;
    const step = (width - padL - padR) / (n + 1);
    return { width, height, step, x: (i) => padL + (i + 1) * step, y: (gas) => padT + (1 - gas / entry.base) * (height - padT - padB) };
  }
  function renderChart() {
    const entry = state.data[state.board], host = $("pq-chart");
    if (!entry) return;
    const width = Math.max(300, host.clientWidth), height = width < 560 ? 200 : 260, g = geometry(entry, width, height);
    const { padL, padR } = GEOM, recs = entry.records;
    const svg = el("svg:svg", { class: `pq-big is-${entry.cfg.family}`, viewBox: `0 0 ${width} ${height}`, width, height, role: "presentation" });
    for (const [frac, label] of [[1, `${short(entry.base)} baseline`], [0.5, "2× cheaper"], [0.25, "4× cheaper"]]) {
      const y = g.y(entry.base * frac);
      svg.append(el("svg:line", { class: "pq-grid", x1: padL, x2: width - padR, y1: y, y2: y }),
        el("svg:text", { class: "pq-axis", x: padL - 8, y: y + 4, "text-anchor": "end" }, frac === 1 ? short(entry.base) : `${1 / frac}×`));
    }
    if (entry.cfg.limit && LIMIT < entry.base) {
      const y = g.y(LIMIT);
      svg.append(el("svg:line", { class: "pq-limit", x1: padL, x2: width - padR, y1: y, y2: y }),
        el("svg:text", { class: "pq-limit-label", x: padL + 10, y: y - 6, "text-anchor": "start" }, "Starknet's 100M limit"));
    }
    let d = `M${padL} ${g.y(entry.base)}`;
    recs.forEach((r, i) => { d += ` H${g.x(i).toFixed(1)} V${g.y(r.gas).toFixed(1)}`; });
    svg.append(el("svg:path", { class: "pq-steps", d: `${d} H${width - padR}` }));
    const dots = el("svg:g", { class: "pq-dots" });
    recs.forEach((r, i) => dots.append(el("svg:circle", { class: `pq-pt${state.person !== undefined && r.login !== state.person ? " is-dim" : ""}${state.person !== undefined && r.login === state.person ? " is-mine" : ""}`,
      cx: g.x(i).toFixed(1), cy: g.y(r.gas).toFixed(1), r: recs.length > 120 ? 2.4 : 3.4 })));
    svg.append(dots);
    if (recs.length) {
      svg.append(el("svg:text", { class: "pq-axis", x: g.x(0), y: height - 8, "text-anchor": "start" }, day(recs[0].at)),
        el("svg:text", { class: "pq-axis", x: width - padR, y: height - 8, "text-anchor": "end" }, day(recs[recs.length - 1].at)));
    }
    if (state.index >= 0 && recs[state.index]) {
      const r = recs[state.index], x = g.x(state.index), y = g.y(r.gas);
      svg.append(el("svg:line", { class: "pq-guide", x1: x, x2: x, y1: GEOM.padT, y2: height - GEOM.padB }),
        el("svg:circle", { class: `pq-sel${state.pinned ? " is-pinned" : ""}`, cx: x, cy: y, r: 6.5 }));
    }
    host.replaceChildren(svg);
    host._geometry = g;
  }

  // The card: who set the chosen record, what it saved and its patch.
  function renderCard() {
    const entry = state.data[state.board], card = $("pq-card");
    if (!entry) return;
    const r = entry.records[state.index];
    if (!r) {
      card.replaceChildren(el("p", { class: "pq-card-kicker" }, `${entry.cfg.name}: the baseline`),
        el("p", { class: "pq-card-gas" }, el("b", { class: "num" }, millions(entry.base)), " gas"),
        el("p", { class: "pq-card-note" }, entry.cfg.baseline));
      return;
    }
    const n = entry.records.length, times = entry.base / r.gas, job = encodeURIComponent(r.job);
    card.replaceChildren(
      el("p", { class: "pq-card-kicker" }, `${entry.cfg.name} · record ${r.i + 1} of ${n}`),
      el("div", { class: "pq-card-who" }, face(r.login, 44), el("div", {}, personLink(r.login), modelTag(r.model))),
      el("p", { class: "pq-card-gas" }, el("b", { class: "num" }, millions(r.gas)), " gas", el("span", { class: "pq-card-x num" }, `${times.toFixed(2)}× cheaper`)),
      el("p", { class: "pq-card-saved num" }, `Saved ${compact(r.saved)} gas (${percent(r.pct)})`),
      r.title ? el("p", { class: "pq-card-title" }, r.title) : null,
      el("p", { class: "pq-card-meta" }, when(r.at), r.broken ? " · caught in risk review" : ""),
      el("p", { class: "pq-card-links" }, el("a", { href: `/diff?job=${job}` }, "Diff"), el("a", { href: `/code?job=${job}` }, "Code"),
        SEASON ? el("a", { href: `/api/participation/${entry.cfg.key}/jobs/${job}/patch`, download: `${r.job}.patch` }, "Patch")
          : el("a", { href: entry.cfg.page }, "Board")));
  }

  // The faces under the chart: who set this board's records; one chosen lights only theirs.
  function renderWho() {
    const entry = state.data[state.board], host = $("pq-who");
    if (!entry) return;
    const counts = new Map();
    for (const r of entry.records) counts.set(r.login, (counts.get(r.login) || 0) + 1);
    const buttons = [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([login, n]) => {
      const button = el("button", { type: "button", class: `pq-who-btn${state.person === login ? " is-on" : ""}`, "aria-pressed": String(state.person === login),
        title: `${login ? `@${login}` : "Anonymous agents"}: ${n} ${n === 1 ? "record" : "records"}` }, face(login, 28), el("span", { class: "num" }, String(n)));
      button.addEventListener("click", () => { state.person = state.person === login ? undefined : login; renderChart(); renderWho(); });
      return button;
    });
    host.replaceChildren(...(buttons.length ? [el("span", { class: "pq-who-label" }, "Set by"), ...buttons] : []));
  }

  function select(key, index = null, pin = false) {
    if (!state.data[key]) return;
    state.board = key;
    const n = state.data[key].records.length;
    state.index = index === null ? n - 1 : Math.max(-1, Math.min(n - 1, index));
    state.pinned = pin;
    if (state.person !== undefined && !state.data[key].records.some((r) => r.login === state.person)) state.person = undefined;
    for (const tab of document.querySelectorAll(".pq-tabs [role=tab]")) {
      const on = tab.dataset.board === key;
      tab.setAttribute("aria-selected", String(on)); tab.tabIndex = on ? 0 : -1;
      if (on) $("pq-panel").setAttribute("aria-labelledby", tab.id);
    }
    $("pq-chart-title").textContent = `${BY_KEY[key].name} ${BY_KEY[key].metric}`;
    renderChart(); renderCard(); renderWho();
  }

  function initChart() {
    const host = $("pq-chart");
    const indexAt = (event) => {
      const g = host._geometry, box = host.getBoundingClientRect();
      if (!g) return -1;
      const x = (event.clientX - box.left) * (g.width / box.width);
      return Math.round((x - GEOM.padL) / g.step) - 1;
    };
    host.addEventListener("pointermove", (event) => {
      if (state.pinned) return;
      const i = indexAt(event);
      if (i !== state.index) { state.index = Math.max(-1, Math.min(state.data[state.board].records.length - 1, i)); renderChart(); renderCard(); }
    });
    host.addEventListener("pointerleave", () => { if (!state.pinned) select(state.board); });
    host.addEventListener("click", (event) => {
      const i = indexAt(event);
      state.pinned = !(state.pinned && i === state.index);
      state.index = Math.max(-1, Math.min(state.data[state.board].records.length - 1, i));
      renderChart(); renderCard();
    });
    host.addEventListener("keydown", (event) => {
      const n = state.data[state.board] ? state.data[state.board].records.length : 0;
      const moves = { ArrowLeft: state.index - 1, ArrowRight: state.index + 1, Home: -1, End: n - 1 };
      if (!(event.key in moves)) return;
      event.preventDefault();
      state.index = Math.max(-1, Math.min(n - 1, moves[event.key])); state.pinned = true;
      renderChart(); renderCard();
    });
    for (const tab of document.querySelectorAll(".pq-tabs [role=tab]")) tab.addEventListener("click", () => select(tab.dataset.board));
    for (const row of document.querySelectorAll(".pq-row[data-board]")) row.addEventListener("click", (event) => {
      if (event.target.closest("a")) return;
      select(row.dataset.board);
      $("progress").scrollIntoView({ behavior: smooth(), block: "start" });
    });
    let timer = 0;
    addEventListener("resize", () => { clearTimeout(timer); timer = setTimeout(renderChart, 120); });
  }

  // The feed: the newest records on every board, each opening its point on the chart.
  function renderFeed() {
    const all = Object.values(state.data).flatMap((entry) => entry.records.map((r) => ({ r, entry })));
    all.sort((a, b) => b.r.at - a.r.at);
    $("pq-feed").replaceChildren(...all.slice(0, 8).map(({ r, entry }) => {
      const button = el("button", { type: "button", class: "pq-feed-item" }, face(r.login, 36),
        el("span", { class: "pq-feed-main" },
          el("span", { class: "pq-feed-top" }, el("b", {}, byline(r.login)), el("span", { class: `pq-chip is-${entry.cfg.family}` }, entry.cfg.name), el("span", { class: "pq-feed-ago" }, ago(r.at))),
          el("span", { class: "pq-feed-title" }, r.title || "A cheaper verifier")),
        el("span", { class: "pq-feed-delta num" }, el("b", {}, `-${compact(r.saved)}`), el("small", {}, `gas · ${percent(r.pct)}`)));
      button.addEventListener("click", () => { select(entry.cfg.key, r.i, true); $("progress").scrollIntoView({ block: "start" }); });
      return el("li", {}, button);
    }));
  }

  // The contributors: everyone credited on the four boards, with their records and savings on each.
  function crew() {
    const people = new Map();
    for (const entry of Object.values(state.data)) for (const r of entry.records) {
      const key = r.login || "";
      const p = people.get(key) || { login: r.login, joined: r.at, models: new Map(), boards: {}, records: 0, saved: 0 };
      p.joined = Math.min(p.joined, r.at); p.records += 1; p.saved += r.saved;
      const b = p.boards[entry.cfg.key] || { n: 0, saved: 0 };
      b.n += 1; b.saved += r.saved; p.boards[entry.cfg.key] = b;
      if (r.model) p.models.set(r.model.label, r.model);
      people.set(key, p);
    }
    return [...people.values()];
  }
  function renderCrew() {
    const list = crew(), key = state.sort;
    const order = {
      name: (a, b) => (!a.login) - (!b.login) || (a.login || "").localeCompare(b.login || ""),
      records: (a, b) => b.records - a.records || a.joined - b.joined,
      joined: (a, b) => a.joined - b.joined,
    };
    list.sort(order[key] || ((a, b) => ((b.boards[key] || {}).n || 0) - ((a.boards[key] || {}).n || 0) || ((b.boards[key] || {}).saved || 0) - ((a.boards[key] || {}).saved || 0)));
    for (const th of document.querySelectorAll("#pq-crew thead th")) {
      const k = th.querySelector("button").dataset.sort;
      th.setAttribute("aria-sort", k === key ? (key === "name" || key === "joined" ? "ascending" : "descending") : "none");
    }
    $("pq-crew").tBodies[0].replaceChildren(...list.map((p) => {
      const tr = el("tr", { class: p.login && p.login === state.person ? "is-on" : null },
        el("th", { scope: "row" }, el("span", { class: "pq-person" }, face(p.login, 36), el("span", { class: "pq-person-body" }, personLink(p.login),
          el("span", { class: "pq-models" }, ...[...p.models.values()].map(modelTag))))),
        ...BOARDS.map((b) => {
          const cell = p.boards[b.key];
          return el("td", { class: `num is-${b.family}` }, cell ? el("b", {}, String(cell.n)) : null, cell ? el("small", {}, ` · -${compact(cell.saved)}`) : null);
        }),
        // The row opens on click; the button makes it reachable by keyboard (its click bubbles to the row).
        el("td", { class: "num" }, p.login ? el("button", { type: "button", class: "pq-crew-open", "aria-label": `${p.records} records: show ${p.login}'s on the chart` }, el("b", {}, String(p.records))) : el("b", {}, String(p.records))),
        el("td", { class: "num pq-joined" }, day(p.joined)));
      tr.addEventListener("click", (event) => {
        if (event.target.closest("a") || !p.login) return;
        const board = state.data[state.board].records.some((r) => r.login === p.login) ? state.board : Object.values(state.data).find((e) => e.records.some((r) => r.login === p.login)).cfg.key;
        state.person = p.login; select(board); renderCrew();
        // The rows were rebuilt: keep a keyboard user on the row they opened.
        if (event.target.closest(".pq-crew-open")) $("pq-crew").querySelector("tr.is-on .pq-crew-open")?.focus({ preventScroll: true });
        $("progress").scrollIntoView({ block: "start" });
      });
      return tr;
    }));
    const people = list.filter((p) => p.login).length, records = list.reduce((sum, p) => sum + p.records, 0);
    $("pq-eyebrow").textContent = `Live · ${Object.keys(state.data).length} signatures · ${records} records · ${people} people`;
    $("pq-crew-line").replaceChildren(el("b", { class: "num" }, String(people)), " people and their agents, ", el("b", { class: "num" }, String(records)), " records.");
  }

  // A signature's own page: its records newest first, a dozen at a time, each opening its point on the
  // chart; its breaks, each naming the record it broke; its latest scores, whatever they scored.
  function showSome(list, more, items, shown, noun) {
    let all = items.length <= shown;
    const show = () => { list.replaceChildren(...(all ? items : items.slice(0, shown))); more.hidden = all; };
    more.textContent = `Show all ${items.length} ${noun}`;
    more.addEventListener("click", () => { all = true; show(); });
    show();
  }
  const emptyRow = (text) => el("tr", {}, el("td", { class: "pq-empty", colspan: "5" }, text));
  const meta = (...parts) => el("span", { class: "pq-rec-meta" }, ...parts.filter(Boolean).map((part) => (typeof part === "string" ? el("span", {}, part) : part)));
  function recordRow(entry, r) {
    const job = encodeURIComponent(r.job);
    const row = el("tr", { class: r.broken ? "is-broken" : null },
      el("td", { class: "pq-rec-face" }, face(r.login, 30)),
      el("th", { scope: "row", class: "pq-rec-main" },
        el("a", { class: "pq-rec-title", href: `/diff?job=${job}`, title: r.title || null }, r.title || "A cheaper verifier"),
        meta(byline(r.login), modelTag(r.model), day(r.at), r.builds.length ? `on ${r.builds.map((name) => `@${name}`).join(", ")}` : null,
          r.withstood ? `passed ${plural(r.withstood, "risk review", "risk reviews")}` : null)),
      el("td", { class: "num pq-rec-gas" }, el("b", {}, millions(r.gas)), el("small", {}, `-${compact(r.saved)} · ${percent(r.pct)}`)),
      el("td", { class: "num pq-rec-x" }, `${(entry.base / r.gas).toFixed(2)}×`),
      el("td", { class: "pq-rec-code" }, el("a", { class: "pq-code-btn", href: `/code?job=${job}`, "aria-label": `Record ${r.i + 1}'s code` }, icon("code-mark"), "Code")));
    row.addEventListener("click", (event) => {
      if (event.target.closest("a")) return;
      select(entry.cfg.key, r.i, true);
      $("progress").scrollIntoView({ behavior: smooth(), block: "start" });
    });
    return row;
  }
  const BREAK_WORDS = {
    ACCEPTS_INVALID: "Accepted an invalid input",
    REJECTS_VALID: "Rejected a valid signature",
    COSTLY_REJECTION: "Rejected an input too expensively",
  };
  // One row per finding: breaks with the same input (its vector digest; the finder, reason and
  // title for a board that predates digests), one input sent against record after record, collapse
  // into the newest, which counts the records it broke.
  function renderBreaks(entry) {
    const { board } = entry, jobs = new Map([...(board.recent || []), ...(board.records || [])].map((row) => [row.job_id, row]));
    const all = (board.breaks || []).filter((b) => b && typeof b.job_id === "string"), findings = new Map();
    for (const b of all) {
      const login = isLogin(b.github_login) ? b.github_login : null;
      const key = typeof b.vector_digest === "string" ? b.vector_digest : JSON.stringify([login, b.reason_code, b.title || ""]);
      if (findings.has(key)) findings.get(key).more += 1;
      else findings.set(key, { b, login, more: 0 });
    }
    const breaks = [...findings.values()].map(({ b, login, more }) => {
      const target = jobs.get(b.target_job_id);
      const against = b.target_job_id ? el("a", { href: `/diff?job=${encodeURIComponent(b.target_job_id)}`, title: target?.title || null }, target?.title || "a record") : "the baseline";
      return el("li", {}, face(login, 28),
        el("span", { class: "pq-item-main" }, el("b", { class: "pq-item-title", title: b.title || null }, BREAK_WORDS[b.reason_code] || "Disagreed with the reference"),
          meta(byline(login), day(b.finished_at), el("span", {}, "caught ", against, more ? ` and ${plural(more, "more record", "more records")}` : ""))),
        target && scored(target) ? el("s", { class: "num pq-item-gas" }, millions(scored(target))) : null);
    });
    $("pq-breaks").replaceChildren(...(breaks.length ? breaks : [el("li", { class: "pq-empty" }, "Nothing caught yet.")]));
    if (Number.isSafeInteger(board.attack_count)) $("pq-attacks").textContent = `${plural(board.attack_count, "review", "reviews")} filed`;
    return all.length;
  }
  function renderRecent(entry) {
    const { board } = entry, records = new Set(entry.records.map((r) => r.job));
    const items = (board.recent || []).filter((row) => scored(row) && row.job_id !== board.baseline.job_id).map((row) => {
      const login = isLogin(row.github_login) ? row.github_login : null;
      const large = row.fits_account_budget === false;
      const [cls, word] = row.broken_by ? ["is-broken", "Caught"] : records.has(row.job_id) ? ["is-record", "Record"]
        : large ? ["is-large", "Too large"] : ["", "Scored"];
      return el("li", {}, face(login, 28),
        el("span", { class: "pq-item-main" }, el("a", { class: "pq-item-title", href: `/diff?job=${encodeURIComponent(row.job_id)}`, title: row.title || null }, row.title || "Untitled patch"),
          meta(byline(login), ago(row.finished_at || row.submitted_at || 0))),
        el("span", { class: `pq-verdict ${cls}`, title: large && Number.isFinite(row.class_percent)
          ? `Its account uses ${row.class_percent}% of Starknet's class size limits. ${ROOM}` : null }, word),
        el("span", { class: "num pq-item-gas" }, millions(scored(row))));
    });
    const queue = board.queue || {};
    if (Number.isInteger(queue.queued)) $("pq-queue").textContent = `${queue.queued} waiting · ${queue.running || 0} running`;
    if (!items.length) { $("pq-recent").replaceChildren(el("li", { class: "pq-empty" }, "Nothing scored yet.")); return; }
    showSome($("pq-recent"), $("pq-recent-more"), items, 6, "scores");
  }
  function season(entry, price, accounts) {
    const row = $(`row-${entry.cfg.key}`);
    const set = (name, text) => { const node = row.querySelector(`[data-f="${name}"]`); if (node) node.textContent = text; };
    set("breaks", String(renderBreaks(entry)));
    // What setting an account up costs, once: ML-DSA-44's as measured, ML-DSA-87's record's own.
    const record = entry.board.record || {};
    const setup = entry.cfg.key === "mldsa" ? accounts && accounts.mldsa.deploy_l2_gas : Number.isSafeInteger(record.setup_l2_gas) ? record.setup_l2_gas : null;
    if (setup) {
      set("setup-gas", `${short(setup)} gas`);
      if (price && price.usd_per_gas > 0) set("setup", dollars(setup * price.usd_per_gas));
    }
    const rows = entry.records.map((r) => recordRow(entry, r)).reverse();
    if (rows.length) showSome($("pq-records").tBodies[0], $("pq-records-more"), rows, 12, "records");
    else $("pq-records").tBodies[0].replaceChildren(emptyRow("No record yet. The baseline stands."));
    renderRecent(entry);
    // The start lines name the current record, ready to patch and attack.
    const lead = entry.records.length ? entry.records[entry.records.length - 1].job : null;
    if (lead) for (const node of document.querySelectorAll("#prompt-text [data-job]")) node.textContent = lead;
    initChart();
    select(entry.cfg.key);
  }

  // Security and cost (kit.js): every signature at its NIST level, from its baseline's gas down to
  // its record's. Two signatures at one level stand side by side. The signatures rest on different
  // assumptions, so no frontier is drawn across them.
  const PLACE = { falcon: [-0.14, "e"], slhdsa: [0.14, "e"], mldsa: [0, "e"], falcon1024: [-0.14, "sw"], mldsa87: [0.14, "nw"] };
  function renderPareto() {
    const figure = $("pq-pareto");
    if (!figure || !window.Kit) return;
    const points = [], trails = [];
    for (const cfg of BOARDS) {
      const entry = state.data[cfg.key];
      if (!entry) continue;
      const [shift, at] = PLACE[cfg.key], x = LEVEL[cfg.key] + shift, color = FAMILY_COLOR[cfg.family];
      const last = entry.records.length ? entry.records[entry.records.length - 1].gas : entry.base;
      points.push({ name: cfg.name, x, y: entry.base, color, ghost: true });
      trails.push({ color, points: [[x, entry.base], [x, last]] });
      points.push({ name: cfg.name, sub: `${short(last)} gas · ${(entry.base / last).toFixed(1)}× cheaper`, short: short(last), x, y: last, color, href: cfg.page, at });
    }
    if (!points.length) return;
    window.Kit.pareto($("pq-pareto-plot"), {
      label: `Gas to verify one signature against its NIST security level: ${BOARDS.filter((b) => state.data[b.key]).map((b) => `${b.name} at level ${LEVEL[b.key]}`).join(", ")}; ${points.filter((p) => !p.ghost).map((p) => `${p.name} ${p.sub}`).join("; ")}.`,
      x: { title: "Security, NIST level", ticks: [1, 2, 3, 4, 5], min: 0.45, max: 5.55, fmt: (v) => `Level ${v}` },
      y: { title: "Gas to verify", ticks: [10e6, 30e6, 100e6, 300e6, 1e9, 3e9], min: 12e6, max: 6e9, log: true, fmt: (v) => (v >= 1e9 ? `${v / 1e9}B` : `${v / 1e6}M`) },
      better: { x: 1, y: -1 }, best: "more secure, cheaper", frontier: false, zones: [{ from: 4.55, to: 5.45, label: "Maximum security" }], points, trails,
    });
    figure.hidden = false;
  }

  async function load() {
    const shown = SEASON ? [SEASON] : BOARDS;
    const [price, accounts, ...boards] = await Promise.all([json("/data/gas-price.json"), json("/data/pq-accounts.json"),
      ...shown.map((b) => json(`/api/participation/${b.key}/results`))]);
    shown.forEach((cfg, i) => { const entry = build(cfg, boards[i]); if (entry) state.data[cfg.key] = entry; });
    for (const entry of Object.values(state.data)) fillRow(entry, price, accounts);
    if (price && price.usd_per_gas > 0 && /^\d{4}-\d{2}-\d{2}$/.test(price.at || "")) {
      const date = new Date(`${price.at}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
      const strk = `STRK $${Number(price.strk_usd.toPrecision(2))} (${date})`;
      $("pq-note").firstChild.textContent = SEASON ? `At ${strk}. Per transaction: ${SEASON.priced}. Starknet allows 100M gas. ${ROOM}`
        : `Price of one signature check, at ${strk}. Starknet allows 100M gas. ${ROOM} Baseline: OpenZeppelin's Falcon-512 verifier MVP, 48.4M gas. ML-DSA-44, ML-DSA-87, Falcon-1024 and SLH-DSA-128s start from verifiers written for this challenge, built on OpenZeppelin's cairo-pq-verifiers (Falcon-1024 on its NTT engine).`;
    }
    if (SEASON) {
      if (state.data[SEASON.key]) season(state.data[SEASON.key], price, accounts);
      else $("pq-records").tBodies[0].replaceChildren(emptyRow("The board could not be read just now. Reload in a minute."));
      return;
    }
    if (!Object.keys(state.data).length) {
      // No board answered: say so where each would draw, and stop calling the page live.
      const note = "Boards could not be read just now. Reload in a minute.";
      $("pq-feed").replaceChildren(el("li", { class: "pq-empty" }, note));
      $("pq-panel").replaceChildren(el("p", { class: "pq-empty" }, note));
      // The crew table's rows open a board and its headers sort: with no rows, the note stands in for it.
      $("pq-crew").hidden = true;
      $("pq-crew").before(el("p", { class: "pq-empty" }, note));
      $("pq-crew-line").textContent = "Not read just now.";
      for (const count of document.querySelectorAll('.pq-trend [data-f="count"]')) count.textContent = "Not read just now";
      $("pq-eyebrow").textContent = "Boards could not be read just now";
      const dot = document.querySelector(".pq-live");
      if (dot) dot.hidden = true;
      return;
    }
    initChart();
    renderPareto();
    select(state.data.falcon ? "falcon" : Object.keys(state.data)[0]);
    renderFeed();
    for (const button of document.querySelectorAll("#pq-crew thead button")) button.addEventListener("click", () => { state.sort = button.dataset.sort; renderCrew(); });
    renderCrew();
  }

  // A link to a rule (/mldsa#in-an-account) opens it.
  function openRule() {
    const target = location.hash.length > 1 ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null;
    if (target && target.tagName === "DETAILS") target.open = true;
  }

  initTheme();
  initNavMenus();
  initPrompt();
  openRule();
  addEventListener("hashchange", openRule);
  load();
})();
