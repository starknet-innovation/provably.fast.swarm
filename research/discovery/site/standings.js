// Standings, Updates and Your work: three views of the same points (points.js), each drawn once
// from public data. body[data-page] names the view.
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const P = window.PfPoints;
  const page = document.body.dataset.page;

  /* Theme */
  const current = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  $("theme-toggle").addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
  });

  /* Elements, names and faces */
  function el(tag, attrs = {}, ...children) {
    const node = tag.startsWith("svg:") ? document.createElementNS("http://www.w3.org/2000/svg", tag.slice(4)) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  }
  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  const day = (ms) => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  const hueOf = (text) => { let h = 0; for (const ch of text) h = (h * 31 + ch.charCodeAt(0)) % 360; return h; };
  const display = P.displayName;
  const TIER = { Grandmaster: "is-gm", Master: "is-master", Expert: "is-expert" };
  const SITE = { starks: "is-starks", postquantum: "is-pq", stwo: "is-stwo", quantum: "is-quantum" };
  // The medal tracks as people read them: the "Break" track is the risk review's catches.
  const TRACK = { Build: "Build", Break: "Catch", Review: "Review" };
  function face(p, size = 36, crowned = false) {
    const box = el("span", { class: `st-face ${TIER[p.rank && p.rank.top] || ""}`, style: `--s:${size}px` });
    if (p.login) {
      box.append(el("img", { src: `https://avatars.githubusercontent.com/${encodeURIComponent(p.login)}?size=${size * 2}`, alt: "", width: size, height: size, loading: "lazy", referrerpolicy: "no-referrer" }));
    } else {
      // Without a login a person keeps the mark drawn from their name's hash (marks.js), in the
      // colour of their first challenge; initials stand in until it is drawn.
      const tag = (/^participant_([0-9a-f]{12})$/.exec(p.name) || [])[1];
      const m = el("span", { class: `mark ${SITE[[...(p.sites || [])][0]] || ""}`, style: `--hue:${hueOf(p.name)}` }, tag ? tag.slice(0, 2).toUpperCase() : p.name.replace(/[^a-z0-9]/gi, "").slice(0, 2).toUpperCase());
      box.append(m);
      if (window.PfMark) window.PfMark.of("person", p.name).then((svg) => { m.classList.add("is-drawn"); m.replaceChildren(svg); }, () => {});
    }
    if (crowned) box.append(el("svg:svg", { class: "crown", "aria-hidden": "true", viewBox: "0 0 24 16" }, el("svg:use", { href: "#crown" })));
    return box;
  }
  const profile = (p) => `/you?login=${encodeURIComponent(p.name)}`;
  function medalCounts(p) {
    const n = p.medalCount ? { ...p.medalCount } : { gold: 0, silver: 0, bronze: 0 };
    for (const m of p.medals) n[m.level] += 1;
    return el("span", { class: "st-medals", "aria-label": `${n.gold} gold, ${n.silver} silver, ${n.bronze} bronze medals` },
      ...["gold", "silver", "bronze"].filter((k) => n[k]).map((k) => el("span", { class: `st-medal is-${k}` }, String(n[k]))));
  }
  function tierChip(p) {
    const top = p.rank.top;
    if (!top) return el("span");
    const track = Object.entries(p.rank.tier).find(([, t]) => t === top)[0];
    return el("span", { class: `st-tier ${TIER[top]}`, title: `${top} in ${track}` }, `${top} · ${track}`);
  }
  // A receipt: the checks Worker signs what a piece of work's public record holds about it, and
  // this page checks the signature against the published key before it offers the file.
  const CHECK_KEYS = { ck1: "taqkrl-7GdU3nf_2s95m3H5YTSACoBOevVGrJIVUDK0" };
  const CHECK = "python3 -c 'import json,sys,base64; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as K; "
    + "r=json.load(open(sys.argv[1])); d=lambda s: base64.urlsafe_b64decode(s+\"=\"*(-len(s)%4)); "
    + "K.from_public_bytes(d(r[\"public_key\"])).verify(d(r[\"signature\"]), r[\"attestation\"].encode()); print(\"valid\")' receipt.json";
  const bytes = (b64) => Uint8Array.from(atob(b64.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
  async function signedReceipt(ask) {
    const r = await fetch(`/api/checks/receipt?${new URLSearchParams(ask)}`, { headers: { accept: "application/json" } });
    const body = await r.json();
    if (r.status === 404 && body.error && body.error.code === "RECEIPT_NOT_FOUND") return null;
    if (!r.ok) throw new Error(String(r.status));
    const said = JSON.parse(body.attestation);
    if (CHECK_KEYS[said.key] !== body.public_key) throw new Error("unknown key");
    const key = await crypto.subtle.importKey("raw", bytes(body.public_key), { name: "Ed25519" }, false, ["verify"]);
    if (!await crypto.subtle.verify({ name: "Ed25519" }, key, bytes(body.signature), new TextEncoder().encode(body.attestation))) throw new Error("bad signature");
    return { body, said };
  }
  function receiptButton(ask) {
    const button = el("button", { type: "button", class: "st-receipt" }, "Receipt");
    button.addEventListener("click", async () => {
      button.disabled = true; button.textContent = "Signing";
      try {
        const got = await signedReceipt(ask);
        if (!got) { button.replaceWith(el("span", { class: "st-receipt is-none", title: "Its public record holds no entry for this work under this name." }, "No receipt")); return; }
        const file = { receipt: "provably.fast work receipt 1", attestation: got.body.attestation, signature: got.body.signature,
          public_key: got.body.public_key, published_key: "https://provably.fast/api/checks/key", check: CHECK,
          check_needs: "Python 3 and the cryptography package (pip install cryptography)" };
        const link = el("a", { class: "st-receipt is-signed", download: `receipt-${got.said.site}-${got.said.id}.json`,
          href: URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: "application/json" })),
          title: `Signed ${day(got.said.at)} with key ${got.said.key}; the signature checks out. Save it, and check it offline with the line inside.` }, "Signed · save");
        button.replaceWith(link);
      } catch { button.disabled = false; button.textContent = "Try again"; }
    });
    return button;
  }
  // Sharing: one piece of work, or a person's whole page, as a short post with a link to the
  // evidence. A phone gets its own share sheet; elsewhere a small menu offers X, LinkedIn, Telegram
  // and the link itself.
  const HOST = { starks: "starks.provably.fast", postquantum: "postquantum.provably.fast", stwo: "stwo.provably.fast", quantum: "quantum.provably.fast" };
  const clip = (text, n) => (text.length > n ? `${text.slice(0, n - 1).trimEnd()}…` : text);
  function shareButton(text, url, label = "Share") {
    const wrap = el("span", { class: "st-share" });
    const button = el("button", { type: "button", class: "st-receipt", "aria-haspopup": "true", "aria-expanded": "false" }, label);
    const copy = el("button", { type: "button" }, "Copy link");
    const menu = el("span", { class: "st-share-menu", role: "menu", hidden: "" },
      el("a", { role: "menuitem", href: `https://x.com/intent/post?${new URLSearchParams({ text, url })}`, target: "_blank", rel: "noopener" }, "Post on X"),
      el("a", { role: "menuitem", href: `https://www.linkedin.com/sharing/share-offsite/?${new URLSearchParams({ url })}`, target: "_blank", rel: "noopener" }, "LinkedIn"),
      el("a", { role: "menuitem", href: `https://t.me/share/url?${new URLSearchParams({ url, text })}`, target: "_blank", rel: "noopener" }, "Telegram"),
      copy);
    button.addEventListener("click", async () => {
      if (navigator.share && matchMedia("(pointer: coarse)").matches) { try { await navigator.share({ text, url }); } catch { /* dismissed */ } return; }
      const open = menu.hidden;
      closeShares();
      menu.hidden = !open; button.setAttribute("aria-expanded", String(open));
    });
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(url); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
      setTimeout(() => { copy.textContent = "Copy link"; closeShares(); }, 1200);
    });
    menu.addEventListener("click", (e) => { if (e.target.closest("a")) closeShares(); });
    wrap.append(button, menu);
    return wrap;
  }
  function closeShares(except = null) {
    for (const menu of document.querySelectorAll(".st-share-menu:not([hidden])")) {
      if (except && menu.parentElement.contains(except)) continue;
      menu.hidden = true; menu.previousElementSibling.setAttribute("aria-expanded", "false");
    }
  }
  document.addEventListener("click", (e) => closeShares(e.target));
  document.addEventListener("keydown", (e) => {
    const open = document.querySelector(".st-share-menu:not([hidden])");
    if (e.key === "Escape" && open) { closeShares(); open.previousElementSibling.focus(); }
  });
  const medalPost = (m) => `${clip(m.what || m.title, 150)}, on ${HOST[m.site] || "provably.fast"}.`;

  // A piece of work's own mark (marks.js), drawn from the same name its receipt signs.
  function workMark(ask) {
    const box = el("span", { class: `st-work-mark ${SITE[ask.site] || ""}`, "aria-hidden": "true" });
    if (window.PfMark) window.PfMark.of("work", `${ask.site}|${ask.board}|${ask.id}|${ask.who}`).then((svg) => box.append(svg), () => {});
    return box;
  }
  // The work behind a person's points: crowns, awards, then medals, gold first; on Your work each
  // medal also has its mark and its receipt.
  function work(p, limit = 12, receipts = false) {
    const parts = [];
    if (p.crowns.length || p.awards.length || p.foundations.length) {
      parts.push(el("h3", {}, "Holds"), el("ul", {},
        ...p.crowns.map((c) => el("li", {}, el("span", { class: "dot", style: "--c:var(--gold)" }), el("a", { href: c.url }, `Crown: ${c.board}`), el("small", {}, `since ${day(c.since)}`))),
        ...p.awards.map((a) => el("li", {}, el("span", { class: "dot", style: "--c:var(--violet)" }), el("a", { href: a.url }, a.title), el("small", {}, day(Date.parse(a.date))))),
        ...p.foundations.map((c) => el("li", {}, el("span", { class: "dot", style: "--c:var(--teal)" }), el("a", { href: c.url }, `Foundation of the ${c.board} record`), el("small", {}, day(c.since))))));
    }
    const order = { gold: 0, silver: 1, bronze: 2 };
    const medals = [...p.medals].sort((a, b) => order[a.level] - order[b.level] || b.when - a.when).slice(0, limit);
    if (medals.length) parts.push(el("h3", {}, `Medals (${p.medals.length})`), el("ul", {}, ...medals.map((m) =>
      el("li", { class: receipts && m.receipt ? "has-receipt" : null }, el("span", { class: `st-medal is-${m.level}`, title: m.level }),
        receipts && m.receipt ? workMark(m.receipt) : null,
        el("a", { href: m.url, title: m.title }, m.what || `${TRACK[m.track] || m.track}: ${m.title}`), el("small", {}, `${TRACK[m.track] || m.track} · ${day(m.when)}`),
        receipts && m.receipt ? el("span", { class: "st-acts" }, receiptButton(m.receipt), shareButton(medalPost(m), m.url)) : null))));
    return parts;
  }

  // What a person did, in words: records, starks results, breaks, reviews and crowns.
  function achieved(p) {
    return Object.entries(p.done || P.counts(p)).filter(([, v]) => v > 0).map(([w, v]) => `${v} ${v === 1 ? w.slice(0, -1) : w}`).join(" · ");
  }

  /* Standings */
  // The page draws twice: at once from the checks Worker's summary (GET /api/checks/standings, about
  // 4 KB over the wire), then from every board (points.js over /api/checks/sources, about 475 KB),
  // which adds each person's work, the models and the sky. Both draws give the same first screen.
  const RANKS = ["Grandmaster", "Master", "Expert"];
  const isoDay = (text) => Date.parse(`${text}T00:00:00Z`);
  // A person as the summary names them, shaped as the helpers read one: their counts, not yet their
  // medals and crowns.
  function summaryPerson(s) {
    const tier = { Build: s.tier.build, Break: s.tier.break, Review: s.tier.review };
    return { name: s.who, login: s.github_login, sites: new Set(s.sites), rank: { tier, top: RANKS.find((t) => Object.values(tier).includes(t)) || null },
      recent: s.points.last_13_weeks, week: s.points.this_week, lifetime: s.points.all_time, move: s.move, summaryPlace: s.place,
      done: s.done, medalCount: s.medals, crowns: [], medals: [], awards: [], foundations: [] };
  }
  function summaryView(sum) {
    const people = sum.people.map(summaryPerson);
    const byName = new Map(people.map((p) => [p.name, p]));
    const person = (name) => byName.get(name) || summaryPerson({ who: name, github_login: null, sites: [], tier: {}, points: {}, done: {}, medals: {} });
    return { summary: true, thisWeek: isoDay(sum.week_of), totals: sum.totals, people,
      latest: sum.latest.map((m) => ({ p: person(m.who), m: { ...m, when: isoDay(m.date), title: m.what } })),
      crowns: sum.crowns.map((c) => ({ ...c, who: person(c.who), since: isoDay(c.since), from: c.from && { who: person(c.from.who), figure: c.from.figure } })),
      waiting: (sum.waiting || []).map((b) => ({ name: b.board, waiting: b.points })), models: [] };
  }
  let tableBy = "recent", tableAll = false, drawTable = null;
  function renderStandings(out) {
    $("st-live").textContent = `Live · week of ${day(out.thisWeek)}`;
    const t = out.totals;
    $("st-totals").replaceChildren(...[[t.records, "records set"], [t.accepted, "results accepted"], [t.breaks, "faulty results caught"],
      [t.reviews, "outside reviews"], [t.people, "people credited"]].map(([v, k]) => el("span", { class: "kit-fig" }, el("b", {}, fmt(v)), el("small", {}, k))));
    const latest = out.latest || out.people.flatMap((p) => p.medals.map((m) => ({ p, m }))).filter(({ m }) => m.what).sort((a, b) => b.m.when - a.m.when).slice(0, 10);
    $("st-latest").replaceChildren(...(latest.length ? latest.map(({ p, m }) => el("li", { class: SITE[m.site] },
      el("a", { href: m.url, title: m.title }, face(p, 28), el("b", {}, display(p)), el("span", { class: "st-latest-what" }, m.what), el("small", {}, day(m.when)))))
      : [el("li", { class: "st-empty" }, "The boards could not be read just now.")]));
    const crowned = out.crowns.filter((c) => c.who);
    $("st-crowns").replaceChildren(...crowned.map((c) => el("li", {}, el("a", { class: `st-crown ${SITE[c.site]}`, href: c.url },
      face(c.who, 40, true), el("span", { class: "st-crown-body" }, el("span", { class: "st-crown-board", title: c.board }, c.board.split(":")[0]),
        c.figure ? el("span", { class: "st-crown-figure" }, c.figure) : null,
        el("span", { class: "st-crown-who" }, display(c.who)),
        // The race: whom the crown was taken from, and what they had (the last record before it by someone else).
        c.from ? el("span", { class: "st-crown-from", title: `${display(c.from.who)} had ${c.from.figure}` }, `took it from ${display(c.from.who)}`) : null,
        el("span", { class: "st-crown-since" }, `since ${day(c.since)}`))))));
    if (!crowned.length) $("st-crowns").replaceChildren(el("li", { class: "st-empty" }, "No record holder could be read just now."));
    const waiting = out.waiting || out.boards.filter((b) => b.closed === null && b.waiting >= 1).sort((a, b) => b.waiting - a.waiting);
    $("st-waiting").hidden = !waiting.length;
    if (waiting.length) $("st-waiting").replaceChildren("Waiting for the next step: ", ...waiting.flatMap((b, i) => [i ? ", " : "", `${b.name} `, el("b", {}, fmt(b.waiting)), " points"]), ".");
    // The summary ranks the last 13 weeks itself; the other tabs rank its people here.
    const ranked = (by) => {
      if (!out.summary) return P.standings(out.people, by);
      if (by !== "recent") return P.standings(out.people, by);
      return out.people.filter((p) => p.summaryPlace).map((p) => Object.assign(p, { place: p.summaryPlace }));
    };
    drawTable = () => {
      const by = tableBy, list = ranked(by);
      const shown = tableAll ? list : list.slice(0, 25);
      $("st-table").replaceChildren(...(shown.length ? shown.map((p) => {
        const move = by !== "recent" ? null : p.move === null || p.move === undefined ? el("span", { class: "st-move is-new" }, "new")
          : p.move > 0 ? el("span", { class: "st-move is-up", title: `Up ${p.move} since last week` }, `▲${p.move}`)
            : p.move < 0 ? el("span", { class: "st-move is-down", title: `Down ${-p.move} since last week` }, `▼${-p.move}`) : el("span", { class: "st-move is-down" }, "–");
        const details = el("details", { class: "st-row", role: "listitem" },
          el("summary", {}, el("span", { class: "st-place" }, String(p.place)), move || el("span"),
            el("span", { class: "st-who" }, face(p, 36, (p.done ? p.done.crowns : p.crowns.length) > 0), el("span", { class: "st-name" }, el("b", {}, display(p)),
              el("small", {}, achieved(p) || [...p.sites].join(" · ")))),
            medalCounts(p), tierChip(p), el("span", { class: "st-points" }, fmt(p[by]))),
          el("div", { class: "st-work" }, ...(out.summary ? [el("p", { class: "kit-note" }, "Reading their work.")] : work(p)),
            el("p", { class: "kit-note" }, el("a", { href: profile(p) }, `Everything ${display(p)} did`))));
        return details;
      }) : [el("p", { class: "st-empty" }, by === "week" ? "No verified work yet this week. The points wait for it." : "The boards could not be read just now. Reload in a minute.")]));
      $("st-more").hidden = tableAll || list.length <= 25;
    };
    drawTable();
    const top = out.models.slice(0, 8), most = top.length ? top[0].records : 1;
    $("st-models").replaceChildren(...top.map((m) => el("li", {}, el("b", {}, m.label), el("span", {}, String(m.records)),
      el("span", { class: "st-bar", style: `width:${Math.max(4, (100 * m.records) / most)}%` }), el("small", {}, `${m.records === 1 ? "record" : "records"} on ${[...m.sites].join(" and ")}`))));
  }
  // The tabs and "Show everyone" redraw whichever draw came last.
  if (page === "standings") {
    for (const tab of document.querySelectorAll(".kit-tabs [role=tab]")) tab.addEventListener("click", () => {
      tableBy = tab.dataset.by;
      for (const t of document.querySelectorAll(".kit-tabs [role=tab]")) t.setAttribute("aria-selected", String(t === tab));
      if (drawTable) drawTable();
    });
    $("st-more").addEventListener("click", () => { tableAll = true; if (drawTable) drawTable(); });
  }
  /* Updates: one block a week, sealed with the hash of what it holds. */
  // Rule changes come from the RSS feed (updates.xml): one list for this page and for feed readers.
  async function changes() {
    try {
      const r = await fetch("/updates.xml", { headers: { accept: "application/rss+xml, application/xml" } });
      if (!r.ok) return [];
      const doc = new DOMParser().parseFromString(await r.text(), "application/xml");
      const text = (item, tag) => (item.getElementsByTagName(tag)[0] || {}).textContent || "";
      return [...doc.getElementsByTagName("item")].map((item) => ({ date: Date.parse(text(item, "pubDate")), text: text(item, "title"), url: text(item, "link") }))
        .filter((c) => Number.isFinite(c.date) && c.text && /^https:\/\//.test(c.url));
    } catch { return []; }
  }
  async function seal(week) {
    const text = week.items.map((x) => `${x.who.name}|${x.board.id}|${x.kind}|${Math.round(x.points)}|${x.ref.url}`).sort().join("\n");
    try {
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${week.start}\n${text}`));
      return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch { return null; }
  }
  async function renderUpdates(out) {
    const listed = await changes();
    // Each week's facts (points.js, the same the weekly feed reads), its rule changes, its people and records.
    const blocks = await Promise.all(P.weekly(out).map(async (w) => {
      const hash = await seal(w);
      const { records, breaks, people: ranked, newcomers } = w;
      const rules = listed.filter((r) => P.weekOf(r.date) === w.start);
      const facts = [records.length && `${records.length} ${records.length === 1 ? "record" : "records"}`, breaks.length && `${breaks.length} ${breaks.length === 1 ? "catch" : "catches"}`,
        w.rows && `${w.rows} starks rows paid`, w.medals && `${fmt(w.medals)} ${w.medals === 1 ? "medal" : "medals"}, one every ${P.cadence(w.every)}`,
        `${ranked.length} ${ranked.length === 1 ? "person" : "people"}`, `${fmt(w.minted)} points`].filter(Boolean).join(" · ");
      return el("article", { class: "up-block", id: `week-${new Date(w.start).toISOString().slice(0, 10)}` },
        el("header", { class: "up-head" }, el("h2", {}, `Week of ${day(w.start)}`),
          hash ? el("span", { class: "up-sealed" }, window.PfMark ? el("span", { class: "up-seal-mark" }, window.PfMark.draw(hash)) : null,
            el("code", { class: "up-seal", title: `SHA-256 of the week's credits: ${hash}` }, `block ${hash.slice(0, 12)}`)) : null),
        el("p", { class: "up-facts" }, facts),
        newcomers.length ? el("p", { class: "up-new" }, "First credit: ", ...newcomers.flatMap((p, i) => [i ? ", " : "", el("a", { href: profile(p) }, display(p))])) : null,
        rules.length ? el("ul", { class: "up-rules" }, ...rules.map((r) => el("li", {}, el("a", { href: r.url }, r.text)))) : null,
        el("ol", { class: "up-people" }, ...ranked.slice(0, 12).map(([p, pts]) => el("li", {}, el("a", { href: profile(p) }, face(p, 28, p.crowns.length > 0), el("span", {}, display(p)), el("b", {}, fmt(pts)))))),
        records.length ? el("ul", { class: "up-records" }, ...records.slice(0, 8).map((x) => el("li", { class: SITE[x.board.site] }, el("span", { class: "up-board" }, x.board.name),
          el("a", { href: x.ref.url, title: x.ref.title }, x.ref.title), el("small", {}, display(x.who))))) : null);
    }));
    $("up-blocks").replaceChildren(...(blocks.length ? blocks : [el("p", { class: "st-empty" }, "The boards could not be read just now. Reload in a minute.")]));
  }

  /* Your work: the signed-in person, or anyone named in ?login= */
  async function signedIn() {
    try {
      const read = { credentials: "same-origin", cache: "no-store" };
      // Without a session cookie the status says signed_in: false, and no identity read follows.
      const status = await fetch("/api/auth/status", read).then((r) => (r.ok ? r.json() : null));
      if (status && status.signed_in === false) return null;
      const r = await fetch("/api/auth/identity", read);
      if (!r.ok) return null;
      const id = await r.json();
      return id && id.account && typeof id.account.github_login === "string" ? id.account.github_login : null;
    } catch { return null; }
  }
  // Signed out, the page's own sign-in link uses the bar's GitHub button, which comes back here;
  // without script it opens the account page.
  function wireSignIn() {
    const link = $("you-signin"), bar = $("github-auth");
    if (link && bar) link.addEventListener("click", (e) => { if (!bar.disabled) { e.preventDefault(); bar.click(); } });
  }
  async function renderYou(out) {
    const query = new URLSearchParams(location.search);
    const asked = query.get("login");
    const me = await signedIn();
    const name = asked || me;
    if (!name) {
      $("you-sub").textContent = query.get("signin") === "failed" ? "Sign-in did not finish. Try again, or type a login below."
        : "Points, medals, tiers and crowns across every challenge.";
      $("you-anon").hidden = false; $("you-main").hidden = true; wireSignIn(); return;
    }
    const p = out.people.find((x) => x.name.toLowerCase() === name.toLowerCase());
    $("you-title").textContent = asked ? display(p || { name }) : "Your work";
    if (!p) { $("you-sub").textContent = `No verified work for ${name} yet. Start with a challenge below.`; $("you-next").replaceChildren(...nextSteps(null, out)); return; }
    // Their stars lit and joined in the sky over the page (sky.js), everyone else's dimmed.
    if (window.PfSky) window.PfSky.focus(p.name);
    const place = P.standings(out.people, "recent").find((x) => x === p);
    $("you-face").replaceChildren(face(p, 72, p.crowns.length > 0));
    const own = me && me.toLowerCase() === p.name.toLowerCase();
    const words = P.inWords(p);
    if (words) {
      $("you-share").replaceChildren(shareButton(own ? `My work on provably.fast: ${words}. Checked and credited by name.` : `${display(p)} on provably.fast: ${words}.`,
        `https://provably.fast/you?login=${encodeURIComponent(p.name)}`, own ? "Share your work" : "Share"));
    }
    $("you-sub").textContent = [p.rank.top ? `${p.rank.top} in ${Object.entries(p.rank.tier).find(([, t]) => t === p.rank.top)[0]}` : null, [...p.sites].join(" · ")].filter(Boolean).join(" · ");
    $("you-figs").replaceChildren(
      ...[[fmt(p.recent), "points in 13 weeks"], [place ? `#${place.place}` : "–", "in the standings"], [fmt(p.lifetime), "points all time"],
        [String(p.medals.length), "medals"], [String(p.crowns.length), p.crowns.length === 1 ? "crown" : "crowns"],
        ...(p.pending > 0 ? [[fmt(p.pending), "starks points pending review"]] : [])].map(([v, k]) => el("span", { class: "kit-fig" }, el("b", {}, v), el("small", {}, k))));
    const value = p.rank.value;
    $("you-tracks").replaceChildren(...["Build", "Break", "Review"].map((t) => {
      const tier = p.rank.tier[t], next = [...P.TIERS].reverse().find(([, at]) => at > value[t]);
      return el("li", { class: TIER[tier] || "" }, el("b", {}, TRACK[t]), el("span", {}, tier || "No tier yet"),
        el("small", {}, next ? `${value[t]} of ${next[1]} toward ${next[0]}` : `${value[t]} medal points`),
        el("span", { class: "you-meter" }, el("i", { style: `width:${Math.min(100, (100 * value[t]) / (next ? next[1] : value[t] || 1))}%` })));
    }));
    $("you-next").replaceChildren(...nextSteps(p, out));
    $("you-work").replaceChildren(...work(p, 40, true));
    calendar(p);
  }
  // A person's days (after a teammate's profile calendar): the weeks since their first
  // medal, eight at least, a square a day in the pixels of the front page's charts, lit in the colour
  // of the challenge most of that day's medals came from, brighter for more of them.
  const SITE_CLASS = { starks: "is-starks", postquantum: "is-pq", stwo: "is-stwo", quantum: "is-quantum" };
  function calendar(p) {
    const DAY = 864e5, WEEK = 7 * DAY, today = Math.floor(Date.now() / DAY) * DAY, byDay = new Map();
    for (const m of p.medals) {
      if (!Number.isFinite(m.when)) continue;
      const d = Math.floor(m.when / DAY) * DAY, e = byDay.get(d) || { n: 0, sites: {} };
      e.n += 1; e.sites[m.site] = (e.sites[m.site] || 0) + 1; byDay.set(d, e);
    }
    if (!byDay.size) return;
    const monday = (t) => t - ((new Date(t).getUTCDay() + 6) % 7) * DAY, first = Math.min(...byDay.keys());
    const end = monday(today), weeks = Math.min(53, Math.max(8, Math.round((end - monday(first)) / WEEK) + 1)), from = end - (weeks - 1) * WEEK;
    const S = 16, left = 32, top = 20, NS = "http://www.w3.org/2000/svg";
    const svg = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); if (text != null) n.textContent = text; return n; };
    const grid = svg("svg", { viewBox: `0 0 ${left + weeks * S} ${top + 7 * S}`, width: left + weeks * S, height: top + 7 * S, "aria-hidden": "true" });
    for (const [row, name] of [[0, "Mon"], [2, "Wed"], [4, "Fri"]]) grid.append(svg("text", { class: "day-label", x: 0, y: top + row * S + 11 }, name));
    // A month's name over its first week, unless the next month starts within three weeks.
    const months = [];
    for (let w = 0; w < weeks; w += 1) {
      const m = new Date(from + w * WEEK).toLocaleDateString("en-US", { month: "short", timeZone: "UTC" });
      if (!months.length || months[months.length - 1][1] !== m) months.push([w, m]);
    }
    months.forEach(([w, m], i) => { if (!months[i + 1] || months[i + 1][0] - w >= 3) grid.append(svg("text", { class: "day-label", x: left + w * S, y: 12 }, m)); });
    for (let w = 0; w < weeks; w += 1) {
      const at = from + w * WEEK;
      for (let d = 0; d < 7; d += 1) {
        const t = at + d * DAY, e = byDay.get(t);
        if (t > today) continue;
        const level = !e ? 0 : e.n >= 8 ? 4 : e.n >= 4 ? 3 : e.n >= 2 ? 2 : 1;
        const site = e ? Object.entries(e.sites).sort((a, b) => b[1] - a[1])[0][0] : null;
        const cell = svg("rect", { class: `day l${level} ${SITE_CLASS[site] || ""}`.trim(), x: left + w * S, y: top + d * S, width: S - 3, height: S - 3 });
        cell.append(svg("title", {}, `${day(t)}: ${e ? `${e.n} ${e.n === 1 ? "medal" : "medals"}` : "no medals"}`));
        grid.append(cell);
      }
    }
    const total = [...byDay.values()].reduce((n, e) => n + e.n, 0);
    $("you-days-line").textContent = `${fmt(total)} ${total === 1 ? "medal" : "medals"} on ${fmt(byDay.size)} ${byDay.size === 1 ? "day" : "days"} since ${day(first)}.`;
    $("you-days").replaceChildren(grid);
  }
  // One next step, by rule: a waiting board, a record built on yours, or a first task.
  function nextSteps(p, out) {
    const steps = [];
    const waiting = out.boards.filter((b) => b.closed === null && b.waiting >= 1).sort((a, b) => b.waiting - a.waiting)[0];
    if (p && p.foundations.length) steps.push(["A record builds on your work. Attack it, or build on it again.", p.foundations[0].url]);
    if (waiting) steps.push([`${waiting.name} has ${fmt(waiting.waiting)} points waiting for the next step.`, waiting.site === "stwo" ? "https://stwo.provably.fast/#/join" : waiting.site === "starks" ? "https://starks.provably.fast/#agents" : waiting.site === "quantum" ? "https://quantum.provably.fast/#start" : "https://postquantum.provably.fast/#agents"]);
    steps.push(["Review a waiting result on starks: rows one review short pay for a review that holds.", "https://starks.provably.fast/record"]);
    if (!p) steps.unshift(["Run a baseline locally, then send your first result.", "/#challenges"]);
    return steps.slice(0, 3).map(([text, href]) => el("li", {}, el("a", { href }, text)));
  }

  // The boards could not be read: each page says so where it would have shown them, instead of
  // "Reading the boards." for good.
  function readFailed() {
    const say = "The boards could not be read just now. Reload in a minute.";
    if (page === "you") $("you-sub").textContent = say;
    for (const id of ["st-crowns", "st-latest", "st-table", "up-blocks"]) {
      const box = $(id);
      if (box) box.replaceChildren(el(box.tagName === "UL" || box.tagName === "OL" ? "li" : "p", { class: "st-empty" }, say));
    }
  }
  (async () => {
    // Standings draws first from the summary, unless every board is read first; a failed read of the
    // boards then leaves the summary's draw in place. A summary that does not name the waiting boards
    // (a checks Worker older than this page) is not drawn: the boards' draw would change its first screen.
    let full = false, summarized = false;
    if (page === "standings") {
      fetch("/api/checks/standings", { headers: { accept: "application/json" } }).then((r) => (r.ok ? r.json() : null))
        .then((sum) => { if (!full && sum && sum.schema_version === 1 && Array.isArray(sum.people) && Array.isArray(sum.waiting)) { renderStandings(summaryView(sum)); summarized = true; } })
        .catch(() => {});
    }
    let out;
    try { out = P.compute(await P.load()); } catch { out = null; }
    full = true;
    if (!out) { if (!summarized) readFailed(); return; }
    // The night sky over the page's head (sky.js), its stars the same medals as the front page's.
    if (window.PfSky) window.PfSky.show(out.people.flatMap((p) => p.medals.map((m) => ({ ...m, who: p.name }))));
    if (page === "standings") renderStandings(out);
    else if (page === "updates") await renderUpdates(out);
    else if (page === "you") await renderYou(out);
  })().finally(() => { const main = $("you-main"); if (main) main.classList.remove("is-reading"); });
})();
