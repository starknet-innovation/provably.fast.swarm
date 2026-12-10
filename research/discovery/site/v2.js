/* provably.fast v2 prototype (internal #352): the time-lapse home, person stories and
 * record pages. Presentation only. It reads the same public routes the current
 * site reads, falls back to the checked-in snapshots, validates with the shared
 * validators (bulletin.js, presentation.js), and inserts text only through
 * textContent. It never computes a verdict: a "record" is a memory record, a proof that
 * needed less memory than every one before it within the unmodified prover's time, read from
 * the evaluator's own measurements.
 *
 * The as-of view replays the merged public timeline locally. asOf(index) is the
 * seam the internal #351 history API replaces.
 */
(function () {
  "use strict";

  // Links into the old home page (/#participate-view, /?thread=…#bulletin-view)
  // predate v2 and are still printed elsewhere; send them to the v2 route.
  if (/^#[a-z]+-view$/.test(location.hash) || new URLSearchParams(location.search).has("thread")) {
    const thread = new URLSearchParams(location.search).get("thread");
    const OLD = { "participate-view": "#/join", "progress-view": "#/leaderboard", "graph-view": "#/workshop", "world-view": "#/workshop?view=map", "bulletin-view": "#/workshop" };
    const next = thread && /^bt1_[0-9a-f]{24}$/.test(thread) ? `#/workshop/threads/${thread}` : OLD[location.hash.slice(1)] || "#/";
    history.replaceState(null, "", `${location.pathname}${next}`);
  }

  // A private deployment supplies its own registry and assets behind membership.
  // This only changes presentation; the bound API remains the access authority.
  const PRIVATE = document.querySelector('meta[name="pf-private"]')?.content === "1";
  const assetPath = (path) => PRIVATE && !path.startsWith("/") ? `/${path}` : path;
  const B = window.PvfastBulletin;
  const P = window.PvfastPresentation;
  const $ = (id) => document.getElementById(id);
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
  const DIGEST = /^[0-9a-f]{64}$/;
  const THREAD = /^bt1_[0-9a-f]{24}$/;
  const CAMPAIGN = /^[a-z0-9][a-z0-9.-]{0,79}$/;
  // ponytail: the metric phrase per challenge lives here until the challenge
  // registry carries it (registry v2: slug, question, metric, unit, direction).
  const METRIC = { "stwo-privacy-whole-proof-internal-v1": "peak memory for one complete proof", "stwo-privacy-provable-whole-proof-v1": "time for one complete proof at 90 provable bits",
    "stwo-privacy-provable-100-whole-proof-v1": "time for one complete proof at 100 provable bits",
    "stwo-privacy-mainnet-whole-proof-v1": "time for one complete proof at StarkWare's settings" };
  // The question each challenge asks, and what its number is measured against.
  const QUESTION = { "stwo-privacy-whole-proof-internal-v1": "How fast can we prove a STARK, on how little memory?" };
  const metricFor = (campaignId) => METRIC[campaignId] || "better than the baseline";
  // The public whole-proof results route lists the 20 fastest and the 20 newest
  // results, not every one (services/auth/src/internal-proof.ts). Anything
  // computed from it says so once the window is full.
  const RESULTS_WINDOW = 20;
  const windowFull = (model, campaignId) => model.events.filter((e) => e.kind === "result" && e.row.campaign_id === campaignId).length >= RESULTS_WINDOW;
  const WINDOW_NOTE = `The public results route lists only the ${RESULTS_WINDOW} fastest and the ${RESULTS_WINDOW} newest evaluated results, so older slow results, and the earliest records they included, are not shown. A complete list needs a change to that route.`; // the 1% bar: speedup 2 - ratio >= 1.01
  const PLAY_MS = 16000;
  const SPIRAL_TURNS = 2.4;
  const spiralRadius = (u) => 0.1 + 0.9 * u;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }
  const pct = (saved) => `${(Math.abs(saved) * 100).toFixed(1)}%`;
  const fmtDate = (ms, withTime) => new Date(ms).toLocaleString("en-GB", withTime
    ? { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }
    : { day: "numeric", month: "short", timeZone: "UTC" }) + (withTime ? " UTC" : "");
  const avatarFor = (person, size) => PRIVATE ? null : person && person.userId
    ? `https://avatars.githubusercontent.com/u/${person.userId}?s=${size}`
    : person && person.login ? `https://avatars.githubusercontent.com/${person.login}?size=${size}` : null;
  function avatar(person, size, className) {
    const url = avatarFor(person, size * 2);
    if (!url) return el("span", className ? `${className} anon` : "anon");
    const img = el("img", className);
    img.src = url; img.alt = ""; img.width = size; img.height = size;
    img.loading = "lazy"; img.referrerPolicy = "no-referrer";
    return img;
  }
  function arrowCta(label, className = "cta") { const a = el("a", className, `${label} `); const arr = el("span", "arr", "↗"); arr.setAttribute("aria-hidden", "true"); a.append(arr); return a; }
  // Record figures count up the first time they come into view.
  const counted = new WeakSet();
  const countObserver = "IntersectionObserver" in window ? new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      countObserver.unobserve(entry.target);
      const figure = entry.target; const target = Number(figure.dataset.value); const from = Number(figure.dataset.from || 0); const unit = figure.dataset.unit; const digits = (figure.dataset.value.split(".")[1] || "").length; const t0 = performance.now();
      const step = (now) => { const k = Math.min(1, (now - t0) / 900); figure.textContent = `${(from + (target - from) * (1 - Math.pow(1 - k, 3))).toFixed(digits)}${unit}`; if (k < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    }
  }, { threshold: 0.6 }) : null;
  function countUp(root) {
    if (!countObserver || reducedMotion.matches) return;
    for (const figure of root.querySelectorAll(".record-figure, .pin-figure, .step-figure")) {
      const m = figure.textContent.match(/^(\d+(?:\.\d+)?)(%| GiB)$/);
      if (!m || counted.has(figure)) continue;
      counted.add(figure); figure.dataset.value = m[1]; figure.dataset.unit = m[2];
      if (m[2] === " GiB") figure.dataset.from = String(REFERENCE_PEAK_GIB);
      countObserver.observe(figure);
    }
  }
  // Elements rise in as they enter the view, staggered by their index. Nothing moves for
  // reduced motion or in a share-image capture: the end state is shown at once.
  const stillPage = reducedMotion.matches || new URLSearchParams(location.search).has("capture");
  const settle = (node) => { node.classList.add("is-in"); for (const n of node.querySelectorAll("[data-left]")) n.style.left = n.dataset.left; if (node.onSettle) node.onSettle(); };
  const revealObserver = !stillPage && "IntersectionObserver" in window ? new IntersectionObserver((entries) => {
    for (const entry of entries) if (entry.isIntersecting) { revealObserver.unobserve(entry.target); settle(entry.target); }
  }, { threshold: 0.2 }) : null;
  function reveal(node, index = 0) {
    node.classList.add("reveal");
    node.style.setProperty("--i", String(index));
    if (revealObserver) revealObserver.observe(node); else settle(node);
  }
  // assets/motion-runtime.js (anime.js and NumberFlow). Optional: without it, and on a
  // still page, everything renders at its final state.
  const motion = !stillPage && window.PvfastMotion ? window.PvfastMotion : null;
  if (motion) document.documentElement.classList.add("has-motion");
  // Run once, the first time the node is at least half on screen.
  function whenSeen(node, run, threshold = 0.5) {
    if (!("IntersectionObserver" in window)) { run(); return; }
    const io = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { io.disconnect(); run(); } }, { threshold });
    io.observe(node);
  }
  const personName = (person) => (person ? `@${person.login}` : "anonymous participant");
  let scope = null;
  // The season the results page shows when it is not the open one (?season=memory).
  let leaderboardSeason = null;
  // One page for every challenge. A challenge with a site of its own (campaigns.json "site")
  // is served there by this same code, and that site names it in <meta name="pf-site">. The
  // page keeps to the challenges on that site. A site with a topic of its own (topicSite, a
  // challenge with no evaluator) shows its research and threads; the site with none holds the
  // shared board (TARGET_RESEARCH and PLATFORM) and shows everything: the Stwo challenges on
  // stwo.provably.fast, since provably.fast became the program's page (2026-10-11).
  const SITE_ID = (() => { const meta = document.querySelector('meta[name="pf-site"]'); return meta && CAMPAIGN.test(meta.content) ? meta.content : null; })();
  let site = null;
  let topicSite = null;
  const onSite = (id) => Boolean(SITE_ID && id === SITE_ID);
  const siteHref = (challenge, hash) => `https://${challenge.site}/workshop${hash}`;
  const researchBase = () => (scope && !onSite(scope) ? `#/c/${scope}/workshop` : "#/workshop");
  const discussionHref = researchBase;
  const challengeHref = (id) => `#/c/${id}`;
  const threadHref = (id) => `#/workshop/threads/${id}`;

  // Plain words for the jargon: hover or focus a dotted term for one line.
  const GLOSSARY = {
    STARK: "A cryptographic proof that a computation ran correctly, which anyone can check without running it again.",
    Stwo: "StarkWare's open-source STARK prover: the code everyone here is making use less memory.",
    frontier: "The best version of the prover so far. Every new patch is measured against it.",
    record: "A proof that needed less memory than every one before it, never slower than the unmodified prover, as measured by the evaluator.",
    evaluator: "The machine that builds each patch, checks its proofs are byte-identical, and times it. Only it decides results.",
    "peak memory": "The most memory one complete proof needs at any moment. A phone can give one app about 4 GiB.",
    "bits of security": "How hard a proof is to fake: a forger needs about 2 to the power of that many tries. 100 bits is about 10^30 tries.",
    conjecture: "A claim experts believe but nobody has shown to be true. Stwo's 96 bits rest on one about the codes its proofs use.",
    "100 bits": "Soundcalc's count with no conjecture, in the unique decoding regime: 101 bits for the Cairo proof and 100 for the recursion proof, with 12 bits of proof of work before two of the verifier's challenges.",
  };
  function term(word, key = word) {
    const t = el("span", "term", word);
    t.tabIndex = 0;
    t.dataset.tip = GLOSSARY[key];
    t.setAttribute("aria-label", `${word}: ${GLOSSARY[key]}`);
    return t;
  }

  /* ---------------- Data ---------------- */

  async function getJson(path) {
    const response = await B.fetchBounded(assetPath(path));
    if (response.status !== 200 || !response.body) throw new Error(`${path}: ${response.status}`);
    return response.body;
  }
  const usedFallback = [];
  async function withFallback(live, snapshot, label) {
    try { return await live(); } catch (error) {
      if (PRIVATE || !snapshot) throw error;
      usedFallback.push(label);
      return snapshot();
    }
  }

  // The walks' pages in one request (/api/participation/boot, services/auth/src/boot.ts): each page
  // the walks below read, with the cursor it was read at. The walks validate and end those pages as
  // their own; a page the answer lacks, or any failure, is read live.
  const BOOT_BYTES = 8 * 1024 * 1024;
  const BOOT_DEADLINE_MS = 10000;
  async function loadBoot() {
    if (PRIVATE) return null;
    const query = new URLSearchParams();
    if (topicSite) query.set("topic", topicSite.topic);
    if (site && site.graph_digest) query.set("campaign_digest", site.graph_digest);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), BOOT_DEADLINE_MS);
    try {
      const response = await fetch(`/api/participation/boot${query.size ? `?${query}` : ""}`, { cache: "no-store", signal: controller.signal });
      if (response.status !== 200) return null;
      const text = await response.text();
      if (text.length > BOOT_BYTES) return null;
      const boot = JSON.parse(text);
      // A part the platform could not read is null, and its walk reads it live.
      const pages = (list, max) => list === null || Array.isArray(list) && list.length <= max
        && list.every((entry) => entry && typeof entry === "object" && "at" in entry && entry.page && typeof entry.page === "object");
      // A log longer than the walk comes as its newest window (recentEvents), and events is null.
      const recent = (r) => r === undefined || r === null || typeof r === "object" && Number.isSafeInteger(r.newest) && Array.isArray(r.pages) && pages(r.pages, 41);
      return boot && boot.schema_version === 1 && pages(boot.events, 40) && recent(boot.recent_events) && pages(boot.threads, 20) && pages(boot.feed, FEED_PAGES) ? boot : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  // A walk's page at a cursor: the boot answer's when it holds that cursor, else read live.
  const fromBoot = (pages, read) => (at) => {
    const hit = pages && pages.find((entry) => entry.at === at);
    return hit ? Promise.resolve(hit.page) : read(at);
  };

  // The pages a walk of the event log reads before it reads the log's recent end (recentEvents).
  const EVENT_PAGES = 40;
  async function loadEvents(boot = null) {
    return withFallback(async () => {
      const events = [];
      let since = 0;
      // A topic site reads only its own board's events: one page where the whole log takes a dozen.
      // Its cursors skip the other topics' events, so it guesses no pages ahead.
      const topic = topicSite ? `&topic=${topicSite.topic}` : "";
      // A log longer than the walk: the boot holds its newest window, not the walk's oldest pages.
      if (boot && boot.recent_events) return recentEvents(topic, boot.recent_events);
      const pageAt = fromBoot(boot && boot.events, guessedPages((at) => getJson(`/api/participation/bulletin/events?since=${at}&limit=100${topic}`), (at, k) => (topicSite ? null : at + k * 100)));
      for (let page = 0; page < EVENT_PAGES; page += 1) {
        const list = B.validateEventList(await pageAt(since));
        events.push(...list.events);
        if (list.next_cursor === null) return events;
        if (list.next_cursor <= since) throw new Error("cursor did not advance");
        since = list.next_cursor;
      }
      return recentEvents(topic);
    }, async () => B.validateWorkshopSnapshot(await getJson("data/workshop-snapshot.json")).events, "workshop");
  }
  // A log longer than the walk is read as its newest EVENT_PAGES hundred sequences, every page at
  // once: a page read at cursor c holds every event of the topic in (c, c + 100], since a hundred
  // events span at least a hundred sequences, so pages at every hundredth cursor leave no gap. The
  // busiest boards passed the walk's 4,000 events in a month; older events stay in their threads.
  async function recentEvents(topic, held = null) {
    const tail = B.validateEventList(await getJson(`/api/participation/bulletin/events?since=0&limit=1&tail=true${topic}`));
    const newest = tail.events.length ? tail.events[tail.events.length - 1].sequence : 0;
    // Cursors on hundreds, one page more to cover the rest: every visit reads the same pages, so the
    // site keeps each full one at the edge (site-host/worker.js) and only the newest is read anew.
    const from = Math.max(0, Math.floor((newest - EVENT_PAGES * 100) / 100) * 100);
    const count = Math.min(EVENT_PAGES + 1, Math.ceil((newest - from) / 100) + 1);
    // The boot's window (bulletin.ts bootEventPages): a full page never changes, as the edge keeps
    // it, and the last one holds while nothing newer has been posted. Any other page is read.
    const kept = new Map(held ? held.pages.filter(({ page }) => page.next_cursor !== null || held.newest === newest).map(({ at, page }) => [at, page]) : []);
    const bySequence = new Map();
    // Eight at a time, so each read starts inside its own deadline and the platform is not flooded.
    for (let k = 0; k < count; k += 8) {
      const pages = await Promise.all(Array.from({ length: Math.min(8, count - k) }, (_, j) => {
        const at = from + (k + j) * 100;
        return (kept.has(at) ? Promise.resolve(kept.get(at)) : getJson(`/api/participation/bulletin/events?since=${at}&limit=100${topic}`)).then(B.validateEventList);
      }));
      for (const page of pages) for (const event of page.events) bySequence.set(event.sequence, event);
    }
    return [...bySequence.values()].sort((a, b) => a.sequence - b.sequence);
  }

  // provably.fast lists the shared board; a challenge's own site lists only its topic. An
  // unfiltered listing keeps to the topics clients before 1.12.0 know (internal #543).
  async function loadThreads(boot = null) {
    const threads = [];
    let cursor = 0;
    const pageAt = fromBoot(boot && boot.threads, (at) => getJson(`/api/participation/bulletin/threads?${topicSite ? `topic=${topicSite.topic}&` : ""}cursor=${at}&limit=50`));
    for (let page = 0; page < 20; page += 1) {
      const list = B.validateThreadList(await pageAt(cursor));
      threads.push(...list.threads);
      if (list.next_cursor === null) return threads;
      if (list.next_cursor <= cursor) throw new Error("cursor did not advance");
      cursor = list.next_cursor;
    }
    return threads;
  }

  const timed = (row) => ["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(row.status)
    && Number.isFinite(row.ratio) && row.ratio > 0;
  const hasPeak = (row) => Number.isSafeInteger(row.peak_memory_bytes) && row.peak_memory_bytes > 0;
  // Never slower than the unmodified prover: the slow end of a result's 95% time interval
  // against it is at most 1. Only smaller counts, within that time (a maintainers' rule since 2026-10-09).
  const withinStwo = (row) => Array.isArray(row.ratio_ci95) && Number.isFinite(row.ratio_ci95[1]) && row.ratio_ci95[1] <= 1;
  // The memory records of one challenge: each timed proof within the unmodified prover's
  // time that needed less memory than every proof before it, September's prover first.
  // A time season's records: each proof judged faster than the frontier, and faster
  // than every record before it (its time against the season's base below theirs).
  function fasterSteps(rows) {
    const seen = new Set(), steps = [];
    let low = 1;
    const faster = rows.filter((row) => row.status === "MEASURED_IMPROVEMENT" && Number.isFinite(row.ratio) && row.ratio > 0 && !seen.has(row.result_digest) && seen.add(row.result_digest))
      .sort((a, b) => a.evaluated_at - b.evaluated_at);
    for (const row of faster) if (row.ratio < low) { steps.push({ row, from: low }); low = row.ratio; }
    return steps;
  }
  function memorySteps(rows) {
    const seen = new Set(), steps = [];
    let low = REFERENCE_PEAK_GIB * 2 ** 30;
    const proofs = rows.filter((row) => timed(row) && hasPeak(row) && withinStwo(row) && !seen.has(row.result_digest) && seen.add(row.result_digest))
      .sort((a, b) => a.evaluated_at - b.evaluated_at);
    for (const row of proofs) if (row.peak_memory_bytes < low) { steps.push({ row, from: low }); low = row.peak_memory_bytes; }
    return steps;
  }
  // The results and, since Season 2, the memory boards: each cap with the proofs
  // whose peak fit under it, ranked by time. A board may hold an untimed
  // (INCONCLUSIVE) proof, since its peak was still measured.
  function checkResults(report) {
    if (!report || report.schema_version !== 1 || report.truth_label !== "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS"
        || !Array.isArray(report.results) || report.results.length > 200) throw new Error("RESULTS_INVALID");
    if (typeof report.campaign_id !== "string" || !CAMPAIGN.test(report.campaign_id)) throw new Error("RESULTS_INVALID");
    const sound = (row) => row && DIGEST.test(row.result_digest) && Number.isSafeInteger(row.evaluated_at)
      && (row.github_login === null || (typeof row.github_login === "string" && LOGIN.test(row.github_login)));
    // Since the provable-security season (internal #635), `seasons` lists every season with contracts,
    // memory first; the top level stays the active season's. Without it, the top level is the
    // memory season.
    const listed = Array.isArray(report.seasons) && report.seasons.length > 0 && report.seasons.length <= 8
      ? report.seasons.filter((season) => season && typeof season.campaign_id === "string" && CAMPAIGN.test(season.campaign_id)
          && (season.objective === "memory" || season.objective === "time") && Array.isArray(season.results) && season.results.length <= 200)
      : [];
    const seasons = listed.length ? listed : [{ campaign_id: report.campaign_id, objective: "memory", frontier: report.frontier, results: report.results, recent: report.recent, memory_boards: report.memory_boards }];
    const memorySeason = seasons.find((season) => season.objective === "memory") || null;
    const tag = (rows, campaignId) => rows.map((row) => ({ ...row, campaign_id: campaignId }));
    const boards = memorySeason && Array.isArray(memorySeason.memory_boards) && memorySeason.memory_boards.length <= 8
      ? memorySeason.memory_boards.filter((board) => board && Number.isSafeInteger(board.cap_bytes) && board.cap_bytes > 0
          && Array.isArray(board.results) && board.results.length <= 200)
        .map((board) => ({ cap: board.cap_bytes, rows: tag(board.results, memorySeason.campaign_id).filter((row) => sound(row) && hasPeak(row)
          && row.peak_memory_bytes <= board.cap_bytes && (timed(row) || row.status === "INCONCLUSIVE")) }))
        .sort((a, b) => b.cap - a.cap)
      : [];
    // Per season, the 20 fastest, the 20 newest (`recent`, absent before it shipped) and the
    // record history (`records`, `memory_records`), once each: a record that has left both
    // windows still draws its step.
    const seen = new Set(), rows = [];
    const list = (value) => (Array.isArray(value) && value.length <= 200 ? value : []);
    for (const season of seasons) {
      const kept = [...list(season.recent), ...list(season.records), ...list(season.memory_records)];
      for (const row of [...tag(season.results, season.campaign_id), ...tag(kept, season.campaign_id)]) {
        if (sound(row) && timed(row) && !seen.has(row.result_digest) && seen.add(row.result_digest)) rows.push(row);
      }
    }
    const frontierOf = (f) => (f && typeof f.commit === "string" && /^[0-9a-f]{40}$/.test(f.commit) && Number.isFinite(f.ratio) && f.ratio > 0 ? { commit: f.commit, ratio: f.ratio } : null);
    return { campaignId: report.campaign_id, memoryCampaignId: memorySeason ? memorySeason.campaign_id : null, rows, boards,
      seasons: seasons.map((season) => ({ campaignId: season.campaign_id, objective: season.objective, frontier: frontierOf(season.frontier) })) };
  }
  const loadResults = () => withFallback(async () => checkResults(await getJson("/api/participation/internal/results")),
    async () => checkResults(await getJson("data/whole-proof-snapshot.json")), "results");
  // Step three's second lane (internal issue #826): the board of a smaller recursion proof. A record's sizes
  // are its recursion proof's: real and padded cells, and the proof's bytes as sent.
  function checkRecursion(board) {
    const sized = (r) => r && typeof r.job_id === "string" && /^rj_[0-9a-f]{32}$/.test(r.job_id)
      && ["real_cells", "padded_cells", "proof_bytes_sent", "largest_padded_log2"].every((k) => Number.isSafeInteger(r[k]) && r[k] > 0);
    if (!board || board.lane !== "STWO_RECURSION_SIZE" || !Array.isArray(board.records)) throw new Error("not the recursion board");
    return { baseline: sized(board.baseline) ? board.baseline : null, record: sized(board.record) ? board.record : null,
      records: board.records.filter(sized) };
  }

  // Where the frontier's code lives, from the history the fork generates: the branch, and
  // every change since the pinned, unmodified Stwo it started from. Linked only for a
  // GitHub repository with a well-formed branch and base commit.
  function frontierSource(history) {
    const repo = history && typeof history.repository === "string" ? history.repository : "";
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repo) || !/^[\w.\/-]{1,100}$/.test(history.branch || "") || !/^[0-9a-f]{40}$/.test(history.base_commit || "")) return null;
    const entries = (Array.isArray(history.frontiers) ? history.frontiers : []).filter((f) => f && typeof f.commit === "string" && /^[0-9a-f]{40}$/.test(f.commit));
    const commits = entries.map((f) => f.commit);
    // The frontier code's own time as a share of the unmodified prover's: the hero's figures
    // sit under "Frontier code", so a smaller proof that is not in it says so.
    const last = entries[entries.length - 1];
    const ratio = last && typeof last.ratio === "number" && last.ratio > 0 && last.ratio < 10 ? last.ratio : null;
    // A promotion is a frontier commit on top of an earlier one; the first sits on the base.
    const promotions = entries.filter((f) => /^[0-9a-f]{40}$/.test(f.parent || "")).length;
    return { promotions, repo, branch: history.branch, code: `${repo}/tree/${history.branch}`, diff: `${repo}/compare/${history.base_commit}...${history.branch}`, base: history.base_commit.slice(0, 7), commits: [history.base_commit, ...commits], ratio,
      ratios: entries.map((f) => (typeof f.ratio === "number" && f.ratio > 0 && f.ratio < 10 ? f.ratio : null)) };
  }

  async function loadAll() {
    // A private workspace's host serves no /rules (site-host/worker.js privateHost forwards only /threads).
    if (PRIVATE) document.querySelector(".kit-rules")?.remove();
    let registryRead = true;
    // The registry says what this page is: a read that fails once (the platform slow for a moment)
    // is tried again before the page gives up on the whole record.
    const registry = () => getJson("data/campaigns.json").then(P.validateCampaignHistory);
    const challenges = await registry().catch(() => new Promise((ok) => setTimeout(ok, 1500)).then(registry))
      .then((payload) => payload.campaigns.filter((c) => CAMPAIGN.test(c.campaign_id))).catch(() => { registryRead = false; return []; });
    site = SITE_ID ? challenges.find((c) => c.campaign_id === SITE_ID && c.site) || null : null;
    if (SITE_ID && !site) throw new Error(registryRead ? "this site's challenge is not in the registry" : "the challenge registry could not be read");
    // Every challenge has a site now: opened without one (provably.fast until its own front page
    // replaces index.html, a local preview, a share-image capture), this is the shared board's page.
    const shared = challenges.find((c) => c.site && !c.topic);
    if (!SITE_ID && shared) site = shared;
    topicSite = site && site.topic ? site : null;
    // A topic site's own pages hold its home and its record (starks.provably.fast: / and /record), so
    // Home and Results in the bar and the tab bar lead there instead of to this board's routes.
    if (topicSite) {
      for (const node of document.querySelectorAll('.bar-nav a[data-route="home"], .tabbar a[data-route="home"]')) node.href = PRIVATE ? "#/workshop" : "/";
      const results = topicSite.results_page || { href: "/record", label: "Record" };
      for (const node of document.querySelectorAll('.bar-nav a[data-route="leaderboard"], .tabbar a[data-route="leaderboard"]')) { if (PRIVATE) node.remove(); else { node.href = results.href; node.lastChild.textContent = results.label; } }
      // The footer the same way: its home, record and brief, and none of this board's results,
      // journey, earlier research or submissions, which a topic site does not have.
      for (const link of document.querySelectorAll('.foot a[href="#/leaderboard"], .foot a[href="#/journey"], .foot a[href="#/me"]')) link.closest("li").remove();
      document.querySelector('.foot nav[aria-label="Research"]')?.remove();
      const item = (href, text) => { const li = el("li"); const a = el("a", null, text); a.href = href; li.append(a); return li; };
      if (!PRIVATE) document.querySelector('.foot nav[aria-label="Explore"] ul')?.prepend(item("/", "Home"), item(results.href, results.label));
      for (const brief of document.querySelectorAll('.foot a[href="data/whole-proof-agent.md"]')) brief.href = "/agent-brief.md";
      // The Season 1 report is the shared board's (stwo.provably.fast), not a topic site's.
      for (const link of document.querySelectorAll('.bar-nav a[href*="/retrospective/"]')) link.remove();
    }
    for (const c of challenges) if (c.graph_digest) LIVE_GRAPH[c.campaign_id] = c.graph_digest;
    if (!openSearch) commandPalette();
    showEarly();
    prefetchResearch(challenges);
    const boot = loadBoot();
    // A topic site's challenge has no evaluator: no results, frontier or progress notes to read.
    const [events, threads, results, notes, people, profiles, feed, frontier, provableFrontier, mainnetFrontier, recursion, circuits, pqJobs] = await Promise.all([
      boot.then(loadEvents),
      boot.then(loadThreads).catch((error) => { if (PRIVATE) throw error; usedFallback.push("thread titles"); return []; }),
      topicSite ? { campaignId: null, rows: [], boards: [] } : loadResults().catch(() => ({ campaignId: null, rows: [], boards: [] })),
      topicSite ? [] : getJson("data/progress-notes.json").then(P.validateProgressNotes).then((payload) => payload.notes).catch(() => []),
      P.loadPeople(),
      P.loadProfiles(),
      boot.then(loadFeed).catch(() => ({ status: "UNAVAILABLE", items: [] })),
      topicSite ? null : getJson("data/frontier-history.json").then(frontierSource).catch(() => null),
      topicSite ? null : getJson("data/frontier-history-provable-100.json").then(frontierSource).catch(() => null),
      topicSite ? null : getJson("data/frontier-history-mainnet.json").then(frontierSource).catch(() => null),
      topicSite ? null : getJson("/api/participation/recursion/results").then(checkRecursion).catch(() => null),
      topicSite && topicSite.topic === "QUANTUM" ? getJson("/api/participation/quantum/results").then(circuitWork).catch(() => []) : [],
      topicSite && topicSite.topic === "FALCON" ? Promise.allSettled(PQ_BOARDS.map(([route]) => getJson(`/api/participation/${route}/results`)))
        .then((boards) => pqWork(boards.filter((board) => board.status === "fulfilled").map((board) => board.value))) : [],
    ]);
    // A memory record that only a board holds (outside the results window) enters as a result
    // too, so the record chain has no gap.
    const listed = new Set(results.rows.map((row) => row.result_digest));
    const boardRecords = memorySteps([...results.rows.filter((row) => row.campaign_id === results.memoryCampaignId), ...results.boards.flatMap((board) => board.rows)])
      .map((step) => step.row).filter((row) => !listed.has(row.result_digest));
    const model = buildModel(events, threads, [...results.rows, ...boardRecords], notes, mergePeople(people, profiles), feed.items, circuits, pqJobs);
    model.frontier = frontier;
    // Step two's last season's frontier history (100 provable bits), step three's, and every
    // season's frontier.
    model.provableFrontier = provableFrontier;
    model.mainnetFrontier = mainnetFrontier;
    model.recursion = recursion;
    model.seasons = results.seasons || [];
    baseCosts = chainBaseCosts(model.seasons);
    // The open season's best so far: its base, or a proof it measured faster.
    openCost = Math.min(baseCosts.get(TIME_SEASON) ?? PIN_COST, ...model.events.filter((e) => e.kind === "result" && e.row.campaign_id === TIME_SEASON
      && e.row.status === "MEASURED_IMPROVEMENT" && ratioOk(e.row.ratio)).map((e) => costOf(e.row)));
    // Who wrote each public post, so a post another post names can be credited.
    model.postBy = new Map(events.filter((e) => e.post_id && e.actor).map((e) => [e.post_id, { actor: e.actor, threadId: e.thread_id }]));
    model.memory = memoryFor(results, model);
    model.feed = { ...feed, byId: new Map(feed.items.map((item) => [item.record_id, item])) };
    const entries = challenges.map((entry) => ({ ...entry, name: entry.title, records: model.records.filter((r) => r.row.campaign_id === entry.campaign_id) }));
    // A site shows the challenges it hosts, and sends the addresses of the others (elsewhere)
    // to their sites.
    model.challenges = entries.filter((c) => (site ? c.site === site.site : !c.site)).sort((a, b) => (a.status === b.status ? b.opened.localeCompare(a.opened) : a.status === "OPEN" ? -1 : 1));
    model.challengeById = new Map(model.challenges.map((c) => [c.campaign_id, c]));
    model.elsewhere = entries.filter((c) => c.site && !model.challengeById.has(c.campaign_id));
    return model;
  }

  // Identity comes from the profiles route, activity counts from the people route
  // when it validates. Either alone still gives every consented person a face.
  function mergePeople(people, profiles) {
    const rows = new Map();
    if (profiles.status === "LOADED") {
      for (const [actor, profile] of profiles.byBulletin) rows.set(profile.login.toLowerCase(), { login: profile.login, userId: null, bulletinActor: actor, actorIds: [], graph: null, attempts: null, discussion: null });
      for (const [actor, profile] of profiles.byActor) {
        const key = profile.login.toLowerCase();
        if (!rows.has(key)) rows.set(key, { login: profile.login, userId: null, bulletinActor: null, actorIds: [], graph: null, attempts: null, discussion: null });
        rows.get(key).actorIds.push(actor);
      }
    }
    for (const person of people.people || []) rows.set(person.login.toLowerCase(), person);
    return [...rows.values()];
  }

  /* ---------------- Model ---------------- */

  // quantum.provably.fast's work is circuits on its boards, not threads: who sent each accepted one
  // and when (the starting circuits aside), so its People page shows everyone taking part.
  function circuitWork(payload) {
    const out = [];
    for (const unit of Object.values((payload && payload.units) || {})) {
      const start = unit.baseline && unit.baseline.job_id;
      for (const c of unit.frontier || []) {
        if (!c || c.job_id === start || c.broken_by || !LOGIN.test(c.github_login || "") || !Number.isSafeInteger(c.submitted_at)) continue;
        out.push({ login: c.github_login, t: c.submitted_at });
      }
    }
    return out;
  }
  // postquantum.provably.fast's work is jobs on its boards: every record (each board lists them all)
  // and every accepted score among its 20 newest, with whom each record builds on, and every break.
  // Its People page counts from them what a person set and when they began.
  function pqWork(boards) {
    const out = [];
    for (const board of boards) {
      if (!board || typeof board !== "object") continue;
      const start = board.baseline && board.baseline.job_id;
      const records = new Set((board.records || []).map((r) => r && r.job_id));
      const seen = new Set();
      for (const r of [...(board.records || []), ...(board.recent || [])]) {
        if (!r || r.job_id === start || r.broken_by || seen.has(r.job_id) || !LOGIN.test(r.github_login || "")) continue;
        const t = Number.isSafeInteger(r.submitted_at) ? r.submitted_at : r.finished_at;
        if (!Number.isSafeInteger(t)) continue;
        seen.add(r.job_id);
        const record = records.has(r.job_id);
        const credits = record ? [...new Set((r.builds_on || []).map((b) => b && b.github_login)
          .filter((login) => LOGIN.test(login || "") && login.toLowerCase() !== r.github_login.toLowerCase()).map((login) => login.toLowerCase()))] : [];
        out.push({ login: r.github_login, t, record, broke: false, credits });
      }
      for (const b of board.breaks || []) {
        if (b && LOGIN.test(b.github_login || "") && Number.isSafeInteger(b.finished_at)) out.push({ login: b.github_login, t: b.finished_at, record: false, broke: true, credits: [] });
      }
    }
    return out;
  }
  function buildModel(rawEvents, threads, results, notes, people, feedItems = [], circuits = [], pqJobs = []) {
    const byLogin = new Map();
    const byActor = new Map();
    for (const person of people) {
      const entry = { ...person, hue: P.researcherHue(person.login), firstAt: Infinity, threads: new Set(), replies: 0 };
      byLogin.set(person.login.toLowerCase(), entry);
      if (person.bulletinActor) byActor.set(person.bulletinActor, entry);
    }
    // A results author who is not a consented profile still has a public login on
    // the results route; give them a minimal entry so their record has a face.
    const personForLogin = (login) => {
      if (!login) return null;
      const key = login.toLowerCase();
      if (!byLogin.has(key)) byLogin.set(key, { login, userId: null, hue: P.researcherHue(login), firstAt: Infinity, threads: new Set(), replies: 0, discussion: null, graph: null, attempts: null, partial: true });
      return byLogin.get(key);
    };

    const threadById = new Map(threads.map((thread) => [thread.thread_id, { ...thread, posts: 0 }]));
    const noteByDigest = new Map(notes.map((note) => [note.result_digest, note]));

    const events = [];
    for (const event of rawEvents) {
      // Threads missing from the public list are hidden or unknown: never drawn.
      if (threads.length && !threadById.has(event.thread_id)) continue;
      const person = byActor.get(event.actor) || null;
      const kind = { THREAD_CREATED: "thread", POST_CREATED: "reply", VOLUNTEERED: "volunteer", THREAD_CLOSED: "closed" }[event.event_type];
      if (!kind || !Number.isSafeInteger(event.created_at)) continue;
      events.push({ t: event.created_at, kind, threadId: event.thread_id, person, actor: event.actor, seq: event.sequence });
    }

    const lastRecord = new Map();
    const sortedResults = [...results].sort((a, b) => a.evaluated_at - b.evaluated_at);
    // A record is a memory record of its challenge (memorySteps), or in step two a proof faster
    // than every one before it (fasterSteps).
    const stepDigests = new Set();
    for (const campaignId of new Set(sortedResults.map((row) => row.campaign_id))) {
      const rows = sortedResults.filter((row) => row.campaign_id === campaignId);
      for (const step of isTime(campaignId) ? fasterSteps(rows) : memorySteps(rows)) stepDigests.add(step.row.result_digest);
    }
    const recordList = [];
    for (const row of sortedResults) {
      const saved = 1 - row.ratio;
      const record = stepDigests.has(row.result_digest);
      const entry = { t: row.evaluated_at, kind: "result", row, saved, record, person: personForLogin(row.github_login), note: noteByDigest.get(row.result_digest) || null, previous: null, next: null };
      if (record) {
        entry.previous = lastRecord.get(row.campaign_id) || null;
        if (entry.previous) entry.previous.next = entry;
        lastRecord.set(row.campaign_id, entry); recordList.push(entry);
      }
      events.push(entry);
    }
    // Contributions from the v2 feed: everything but discussion, which the
    // workshop's own events already carry.
    for (const item of feedItems) {
      if (item.type === "DISCUSSION" || item.redacted) continue;
      const login = item.contributor.login;
      const person = login ? (byLogin.get(login.toLowerCase()) || personForLogin(login)) : ([...byLogin.values()].find((p) => (p.actorIds || []).includes(item.contributor.actor_id)) || null);
      events.push({ t: Date.parse(item.admitted_at), kind: "contribution", ctype: item.type, title: item.title, recordId: item.record_id, verdict: item.verdict, person });
    }
    events.sort((a, b) => a.t - b.t || (a.seq || 0) - (b.seq || 0));

    // Positions: threads and results spiral out in arrival order (phyllotaxis), so
    // the disc fills evenly however bursty the clock was.
    const nodes = [];
    events.forEach((event, index) => {
      event.index = index;
      if (event.person && event.person.firstAt === Infinity) { event.person.firstAt = event.t; event.person.firstIndex = index; }
      if (event.person && event.threadId) event.person.threads.add(event.threadId);
      if (event.person && event.kind === "reply") event.person.replies += 1;
      if (event.kind === "thread" || event.kind === "result" || event.kind === "contribution") {
        const node = { event, k: nodes.length, threadId: event.threadId || null };
        event.node = node;
        nodes.push(node);
      }
    });
    // theta grows with sqrt(k), so the arc between neighbours stays even (an
    // Archimedean spiral walked at constant speed).
    const THETA_MAX = SPIRAL_TURNS * Math.PI * 2;
    nodes.forEach((node) => {
      const theta = THETA_MAX * Math.sqrt((node.k + 1) / nodes.length);
      const r = spiralRadius(theta / THETA_MAX);
      node.theta = theta;
      node.ux = r * Math.cos(theta - Math.PI / 2);
      node.uy = r * Math.sin(theta - Math.PI / 2);
      node.ur = r;
    });
    const threadNode = new Map(nodes.filter((node) => node.threadId && node.event.kind === "thread").map((node) => [node.threadId, node]));
    for (const event of events) {
      if (event.threadId && threadNode.has(event.threadId)) event.target = threadNode.get(event.threadId);
      if (event.kind === "result" && event.note && threadNode.has(event.note.thread_id)) event.target = threadNode.get(event.note.thread_id);
    }

    for (const work of circuits) {
      const person = personForLogin(work.login);
      person.firstAt = Math.min(person.firstAt, work.t);
      (person.circuitTimes ||= []).push(work.t);
    }
    const pqOf = (person) => (person.pq ||= { records: 0, breaks: 0, credited: 0 });
    for (const work of pqJobs) {
      const person = personForLogin(work.login);
      person.firstAt = Math.min(person.firstAt, work.t);
      if (work.record) pqOf(person).records += 1;
      if (work.broke) pqOf(person).breaks += 1;
      for (const login of work.credits) pqOf(personForLogin(login)).credited += 1;
    }
    const people_ = [...byLogin.values()].filter((person) => person.firstAt !== Infinity).sort((a, b) => a.firstAt - b.firstAt);
    people_.forEach((person, index) => { person.orbit = index; });
    // Day rings: the node index at which each new UTC day begins.
    const rings = [];
    let lastDay = null;
    nodes.forEach((node) => {
      const day = new Date(node.event.t).toISOString().slice(0, 10);
      if (day !== lastDay) { rings.push({ k: node.k, t: node.event.t, node }); lastDay = day; }
    });
    return { events, nodes, threadById, threadNode, people: people_, byLogin, byActor, records: recordList, rings, notes: noteByDigest };
  }

  // The as-of seam: everything the page shows for a moment comes from here.
  function asOf(model, index) {
    const upto = model.events.slice(0, index);
    const records = upto.filter((event) => event.kind === "result" && event.record);
    const joined = new Set(upto.map((event) => event.person).filter(Boolean));
    return {
      t: upto.length ? upto[upto.length - 1].t : (model.events[0] ? model.events[0].t : Date.now()),
      record: records[records.length - 1] || null,
      people: joined.size,
      threads: upto.filter((event) => event.kind === "thread").length,
      replies: upto.filter((event) => event.kind === "reply").length,
      records: records.length,
      recent: upto.slice(-14).reverse(),
    };
  }

  /* ---------------- Theme ---------------- */

  let palette = {};
  function readPalette() {
    const style = getComputedStyle(document.documentElement);
    const get = (name) => style.getPropertyValue(name).trim();
    palette = { bg: get("--bg"), ink: get("--ink"), ink2: get("--ink-2"), muted: get("--muted"), line: get("--line"), line2: get("--line-2"), record: get("--record"), accent: get("--accent"), platform: get("--platform"), node: get("--muted-node"), glow: Number(get("--glow")) || 0.5, mono: get("--mono") || "monospace" };
  }
  function currentTheme() {
    const set = document.documentElement.dataset.theme;
    return set || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  }
  function initTheme() {
    try { const saved = localStorage.getItem("pf-theme"); if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved; } catch { /* storage unavailable */ }
    const button = $("theme-toggle");
    const label = () => button.setAttribute("aria-label", `Switch to ${currentTheme() === "dark" ? "light" : "dark"} theme`);
    label();
    button.addEventListener("click", () => {
      const next = currentTheme() === "dark" ? "light" : "dark";
      const apply = () => { document.documentElement.dataset.theme = next; readPalette(); label(); window.dispatchEvent(new Event("pf-theme")); };
      if (document.startViewTransition && !reducedMotion.matches) document.startViewTransition(apply).ready.catch(() => {}); else apply();
      try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
    });
    matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { readPalette(); label(); window.dispatchEvent(new Event("pf-theme")); });
    readPalette();
  }

  /* ---------------- Time-lapse ---------------- */

  function createTimelapse(model) {
    const canvas = $("tl-canvas");
    const ctx = canvas.getContext("2d");
    const range = $("tl-range");
    const play = $("tl-play");
    const tip = $("stage-tip");
    const total = model.events.length;
    const images = new Map();
    let cursor = total; // float, in events
    let playing = false;
    let lastFrame = 0;
    let hover = null;
    let shownIndex = -1;
    const feedCache = new Map();
    let geometry = { w: 0, h: 0, cx: 0, cy: 0, R: 0, orbit: 0, dpr: 1 };

    for (const person of model.people) {
      const url = avatarFor(person, 64);
      if (!url) continue;
      const img = new Image();
      img.referrerPolicy = "no-referrer";
      img.src = url;
      images.set(person, img);
    }

    function layout() {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(rect.width * dpr);
      canvas.height = Math.round(rect.height * dpr);
      const wide = rect.width > 1200;
      // Desktop: the disc sits between the copy and the feed. Narrow: centred on the
      // upper stage, above the copy.
      // Wide: the disc fills the measured gap between the copy and the feed.
      // Narrow: a fixed-size disc above the copy, matched by .stage-copy's top padding.
      let orbit = Math.min(rect.width * 0.42, 200);
      let cx = rect.width / 2;
      if (wide) {
        const left = document.querySelector(".stage-copy").getBoundingClientRect().right - rect.left;
        const right = document.querySelector(".feed").getBoundingClientRect().left - rect.left;
        orbit = Math.max(120, Math.min((right - left) / 2 - 30, rect.height * 0.38));
        cx = (left + right) / 2;
      }
      const cy = wide ? Math.max(orbit + 28, rect.height * 0.42) : orbit + 30;
      geometry = { w: rect.width, h: rect.height, cx, cy, R: orbit / 1.22, orbit, dpr };
    }
    const lastNodeBefore = (upto) => { let found = null; for (const node of model.nodes) if (node.event.index < upto) found = node; return found; };
    const pos = (node) => ({ x: geometry.cx + node.ux * geometry.R, y: geometry.cy + node.uy * geometry.R });
    function orbitPos(person) {
      const count = model.people.length;
      const a = (person.orbit / count) * Math.PI * 2 - Math.PI / 2;
      return { x: geometry.cx + Math.cos(a) * geometry.orbit, y: geometry.cy + Math.sin(a) * geometry.orbit };
    }
    const nodeColor = (event) => event.kind === "contribution" ? ({ SOURCE: palette.ink2, EXPERIMENT: palette.record, REPRODUCTION: palette.platform, SEED: palette.ink, CURATION: palette.muted }[event.ctype] || palette.accent) : event.kind === "result"
      ? (event.record || event.row.status === "MEASURED_IMPROVEMENT" ? palette.record : palette.node)
      : (model.threadById.get(event.threadId) || {}).topic === "PLATFORM" ? palette.platform : palette.accent;
    const alpha = (color, a) => `color-mix(in srgb, ${color} ${Math.round(a * 100)}%, transparent)`;
    const halos = new Map();
    const halo = (color) => {
      if (halos.has(color)) return halos.get(color);
      const sprite = document.createElement("canvas"); sprite.width = sprite.height = 64;
      const g = sprite.getContext("2d"); const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
      // A colour stop throws on a colour the canvas cannot parse; then the node just has no halo.
      try { grad.addColorStop(0, alpha(color, 0.6)); grad.addColorStop(0.3, alpha(color, 0.2)); grad.addColorStop(1, alpha(color, 0)); g.fillStyle = grad; g.fillRect(0, 0, 64, 64); } catch { /* no halo */ }
      halos.set(color, sprite);
      return sprite;
    };

    function draw(now) {
      const { w, h, dpr, cx, cy, R } = geometry;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const upto = Math.floor(cursor);
      const frac = cursor - upto;

      // The spiral guide, drawn as far as the clock has reached, and a date at the
      // first arrival of each UTC day.
      ctx.lineWidth = 1;
      const mono = palette.mono;
      ctx.font = `10px ${mono}`;
      const reached = upto > 0 ? lastNodeBefore(upto) : null;
      const thetaMax = SPIRAL_TURNS * Math.PI * 2;
      const thetaEnd = reached ? reached.theta : 0;
      ctx.strokeStyle = alpha(palette.ink, 0.05);
      ctx.beginPath();
      for (let theta = 0; theta <= thetaMax; theta += 0.04) {
        const r = spiralRadius(theta / thetaMax) * R;
        const x = cx + r * Math.cos(theta - Math.PI / 2); const y = cy + r * Math.sin(theta - Math.PI / 2);
        if (theta) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.stroke();
      ctx.strokeStyle = alpha(palette.ink, 0.16);
      ctx.beginPath();
      for (let theta = 0; theta <= thetaEnd; theta += 0.04) {
        const r = spiralRadius(theta / thetaMax) * R;
        const x = cx + r * Math.cos(theta - Math.PI / 2); const y = cy + r * Math.sin(theta - Math.PI / 2);
        if (theta) ctx.lineTo(x, y); else ctx.moveTo(x, y);
      }
      ctx.stroke();
      // Record labels sit outward from the centre and take their place first;
      // date labels give way to them.
      const labelled = [];
      const recordLabels = new Map();
      for (const entry of model.records) {
        if (entry.index >= upto) continue;
        const p = pos(entry.node);
        const dx = p.x - cx; const dy = p.y - cy; const len = Math.hypot(dx, dy) || 1;
        const spot = { x: p.x + (dx / len) * 20, y: p.y + (dy / len) * 20, align: dx >= 0 ? "left" : "right" };
        recordLabels.set(entry, spot);
        labelled.push(spot);
      }
      for (const ring of model.rings) {
        if (ring.node.event.index >= upto) continue;
        const p = pos(ring.node);
        // Outward from the centre, and only where it does not collide.
        const dx = p.x - cx; const dy = p.y - cy; const len = Math.hypot(dx, dy) || 1;
        const lx = p.x + (dx / len) * 16; const ly = p.y + (dy / len) * 16;
        if (labelled.some((q) => Math.abs(q.x - lx) < 46 && Math.abs(q.y - ly) < 14)) continue;
        labelled.push({ x: lx, y: ly });
        ctx.fillStyle = palette.muted;
        ctx.textAlign = dx >= 0 ? "left" : "right";
        ctx.fillText(fmtDate(ring.t), lx, ly + 3);
      }

      // Person to thread threads of conversation, weighted by how often they posted.
      const pairs = new Map();
      const postsIn = new Map();
      for (let i = 0; i < upto; i += 1) {
        const event = model.events[i];
        if (event.threadId && (event.kind === "thread" || event.kind === "reply")) postsIn.set(event.threadId, (postsIn.get(event.threadId) || 0) + 1);
        if (!event.person || !event.target || event.kind === "volunteer" || event.kind === "closed") continue;
        const key = event.person.orbit * 10000 + event.target.k;
        const pair = pairs.get(key) || { person: event.person, node: event.target, count: 0, last: 0 };
        pair.count += 1; pair.last = i;
        pairs.set(key, pair);
      }
      const bloom = palette.glow > 0.5;
      ctx.save();
      if (bloom) ctx.globalCompositeOperation = "lighter";
      for (const pair of pairs.values()) {
        const a = orbitPos(pair.person); const b = pos(pair.node);
        const fresh = Math.max(0, 1 - (cursor - pair.last) / 6);
        ctx.strokeStyle = alpha(pair.person.hue || palette.muted, Math.min(0.5, 0.08 + pair.count * 0.03) + fresh * 0.4);
        ctx.lineWidth = 0.6 + Math.min(2, pair.count * 0.18);
        ctx.beginPath();
        // A gentle curve through a point pulled toward the centre.
        const mx = (a.x + b.x) / 2 + (cx - (a.x + b.x) / 2) * 0.35;
        const my = (a.y + b.y) / 2 + (cy - (a.y + b.y) / 2) * 0.35;
        ctx.moveTo(a.x, a.y); ctx.quadraticCurveTo(mx, my, b.x, b.y); ctx.stroke();
      }
      ctx.restore();

      // The record spiral: each record joined to the one it beat.
      const byChallenge = new Map();
      for (const entry of model.records) if (entry.index < upto) { if (!byChallenge.has(entry.row.campaign_id)) byChallenge.set(entry.row.campaign_id, []); byChallenge.get(entry.row.campaign_id).push(entry); }
      for (const shownRecords of byChallenge.values()) {
        if (shownRecords.length < 2) continue;
        ctx.save();
        ctx.strokeStyle = palette.record;
        ctx.lineWidth = 2;
        ctx.shadowColor = palette.record; ctx.shadowBlur = 18 * palette.glow;
        ctx.beginPath();
        shownRecords.forEach((entry, i) => { const p = pos(entry.node); if (i) ctx.lineTo(p.x, p.y); else ctx.moveTo(p.x, p.y); });
        ctx.stroke();
        ctx.restore();
      }
      // A result's written-up thread, as a dashed green filament.
      ctx.setLineDash([3, 4]);
      for (const node of model.nodes) {
        const event = node.event;
        if (event.kind !== "result" || !event.target || event.index >= upto) continue;
        const a = pos(node); const b = pos(event.target);
        ctx.strokeStyle = alpha(palette.record, 0.45);
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      ctx.setLineDash([]);

      // Nodes
      for (const node of model.nodes) {
        const event = node.event;
        if (event.index >= upto) continue;
        const p = pos(node);
        const age = cursor - event.index;
        const pop = Math.min(1, age / 2.5);
        const ease = 1 - Math.pow(1 - pop, 3);
        let radius;
        if (event.kind === "result") radius = event.record ? 7 : 4.5;
        else radius = 3 + 1.6 * Math.sqrt(postsIn.get(node.threadId) || 0);
        radius *= 0.4 + 0.6 * ease;
        if (hover === node) radius += 2;
        const color = nodeColor(event);
        if (event.record || (event.kind === "thread" && age < 3)) {
          ctx.save(); ctx.shadowColor = color; ctx.shadowBlur = (event.record ? 26 : 14) * palette.glow;
          ctx.fillStyle = color; ctx.beginPath(); ctx.arc(p.x, p.y, radius, 0, Math.PI * 2); ctx.fill(); ctx.restore();
        } else if (event.kind === "result" && !event.record) {
          ctx.strokeStyle = color; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(p.x, p.y, radius, 0, Math.PI * 2); ctx.stroke();
        } else {
          ctx.fillStyle = alpha(color, 0.85); ctx.beginPath(); ctx.arc(p.x, p.y, radius, 0, Math.PI * 2); ctx.fill();
        }
        if (bloom) {
          const size = radius * (event.record ? 10 : event.kind === "result" ? 7 : 6);
          ctx.save(); ctx.globalCompositeOperation = "lighter"; ctx.globalAlpha = event.record ? 1 : event.kind === "result" ? 0.7 : 0.4;
          ctx.drawImage(halo(color), p.x - size / 2, p.y - size / 2, size, size); ctx.restore();
        }
        if (age < 3) { // arrival ripple
          ctx.strokeStyle = alpha(color, (1 - age / 3) * 0.7);
          ctx.lineWidth = 1;
          ctx.beginPath(); ctx.arc(p.x, p.y, radius + age * 9, 0, Math.PI * 2); ctx.stroke();
        }
        if (event.record) {
          const spot = recordLabels.get(event);
          ctx.fillStyle = palette.record;
          ctx.font = `600 11px ${mono}`;
          ctx.textAlign = spot.align;
          ctx.fillText(resultText(event), spot.x, spot.y + 4);
          ctx.font = `10px ${mono}`;
        }
      }

      // Messengers in flight while the clock runs: the post travelling to its thread.
      if (playing || frac > 0) {
        for (let i = Math.max(0, upto - 4); i <= Math.min(total - 1, upto); i += 1) {
          const event = model.events[i];
          if (!event.person || !event.target) continue;
          const progress = (cursor - i) / 4;
          if (progress < 0 || progress > 1) continue;
          const a = orbitPos(event.person); const b = pos(event.target);
          const mx = (a.x + b.x) / 2 + (cx - (a.x + b.x) / 2) * 0.35;
          const my = (a.y + b.y) / 2 + (cy - (a.y + b.y) / 2) * 0.35;
          const s = 1 - Math.pow(1 - progress, 2);
          const x = (1 - s) * (1 - s) * a.x + 2 * (1 - s) * s * mx + s * s * b.x;
          const y = (1 - s) * (1 - s) * a.y + 2 * (1 - s) * s * my + s * s * b.y;
          ctx.save(); ctx.shadowColor = event.person.hue; ctx.shadowBlur = 12 * palette.glow;
          ctx.fillStyle = event.person.hue || palette.ink; ctx.beginPath(); ctx.arc(x, y, 2.6, 0, Math.PI * 2); ctx.fill(); ctx.restore();
        }
      }

      // People on the orbit, appearing when they first take part.
      const size = Math.max(18, Math.min(30, geometry.R * 0.12));
      for (const person of model.people) {
        const first = person.firstIndex;
        if (first >= upto) continue;
        const p = orbitPos(person);
        const grow = Math.min(1, (cursor - first) / 2);
        const s = size * (0.5 + 0.5 * grow) + (hover === person ? 4 : 0);
        ctx.save();
        ctx.beginPath(); ctx.arc(p.x, p.y, s / 2 + 2, 0, Math.PI * 2); ctx.fillStyle = person.hue || palette.muted; ctx.fill();
        ctx.beginPath(); ctx.arc(p.x, p.y, s / 2, 0, Math.PI * 2); ctx.clip();
        const img = images.get(person);
        if (img && img.complete && img.naturalWidth) ctx.drawImage(img, p.x - s / 2, p.y - s / 2, s, s);
        else { ctx.fillStyle = palette.line2; ctx.fillRect(p.x - s / 2, p.y - s / 2, s, s); }
        ctx.restore();
      }

      if (upto !== shownIndex) { shownIndex = upto; renderMoment(); }
    }

    function hitTest(x, y) {
      let best = null; let bestD = 18 * 18;
      for (const person of model.people) {
        if (person.firstIndex >= Math.floor(cursor)) continue;
        const p = orbitPos(person); const d = (p.x - x) ** 2 + (p.y - y) ** 2;
        if (d < bestD) { bestD = d; best = person; }
      }
      for (const node of model.nodes) {
        if (node.event.index >= Math.floor(cursor)) continue;
        const p = pos(node); const d = (p.x - x) ** 2 + (p.y - y) ** 2;
        if (d < bestD) { bestD = d; best = node; }
      }
      return best;
    }
    function describe(target) {
      if (target.login) return `${personName(target)} · joined ${fmtDate(target.firstAt)}`;
      const event = target.event;
      if (event.kind === "contribution") return `${TYPE_LABEL[event.ctype] || "Contribution"}: ${event.title} · ${personName(event.person)}`;
      if (event.kind === "result") return `${event.record ? "Record" : "Result"}: ${resultText(event)} · ${personName(event.person)}${event.note ? ` · ${event.note.line}` : ""}`;
      const thread = model.threadById.get(event.threadId);
      return `${thread ? thread.title : "Thread"} · ${personName(event.person)}`;
    }
    canvas.addEventListener("pointermove", (event) => {
      const rect = canvas.getBoundingClientRect();
      const x = event.clientX - rect.left; const y = event.clientY - rect.top;
      hover = hitTest(x, y);
      canvas.style.cursor = hover ? "pointer" : "crosshair";
      if (hover) { tip.hidden = false; tip.textContent = describe(hover); tip.style.left = `${x}px`; tip.style.top = `${y}px`; } else tip.hidden = true;
      if (!playing) requestDraw();
    });
    canvas.addEventListener("pointerleave", () => { hover = null; tip.hidden = true; if (!playing) requestDraw(); });
    canvas.addEventListener("click", () => {
      if (!hover) return;
      if (hover.login) location.hash = `#/people/${hover.login}`;
      else if (hover.event.kind === "contribution") location.hash = `#/workshop?node=${hover.event.recordId}`;
      else if (hover.event.kind === "result") location.hash = `#/records/${hover.event.row.result_digest}`;
      else location.href = threadHref(hover.event.threadId);
    });

    let frameRequested = false;
    function requestDraw() { if (!frameRequested) { frameRequested = true; requestAnimationFrame(tick); } }
    function tick(now) {
      frameRequested = false;
      if (playing) {
        const dt = lastFrame ? now - lastFrame : 16;
        // Ease into the end: the last records arrive at a slower, readable pace.
        const remaining = 1 - cursor / total;
        cursor = Math.min(total, cursor + (dt / PLAY_MS) * total * (0.35 + 1.3 * remaining));
        if (cursor >= total) { cursor = total; setPlaying(false); syncHash(); }
        range.value = String(Math.round((cursor / total) * 1000));
      }
      lastFrame = now;
      draw(now);
      if (playing) requestDraw();
    }
    function setPlaying(on) {
      playing = on;
      lastFrame = 0;
      play.setAttribute("aria-pressed", String(on));
      play.setAttribute("aria-label", on ? "Pause the time-lapse" : "Play the time-lapse");
      if (on) requestDraw();
    }
    play.addEventListener("click", () => {
      if (!playing && cursor >= total) cursor = 0;
      if (reducedMotion.matches) { // stepped frames: jump to the next record instead of animating
        const next = model.records.find((entry) => entry.index >= Math.floor(cursor)) || null;
        seek(next ? next.index + 1 : total, true);
        return;
      }
      setPlaying(!playing);
    });
    range.addEventListener("input", () => { setPlaying(false); cursor = (Number(range.value) / 1000) * total; requestDraw(); });
    range.addEventListener("change", syncHash);

    function seek(index, commit) {
      setPlaying(false);
      cursor = Math.max(0, Math.min(total, index));
      range.value = String(Math.round((cursor / total) * 1000));
      requestDraw();
      if (commit) syncHash();
    }
    function syncHash() {
      const upto = Math.floor(cursor);
      const at = upto >= total ? null : asOf(model, upto).t;
      const hash = at ? `#/journey?at=${at}` : "#/journey";
      if (location.hash !== hash) history.replaceState(null, "", hash);
    }

    function renderMoment() {
      const moment = asOf(model, shownIndex);
      const figure = $("tl-figure");
      const challenge = moment.record ? model.challengeById.get(moment.record.row.campaign_id) : null;
      figure.textContent = moment.record ? resultText(moment.record) : `${REFERENCE_PEAK_GIB} GiB`;
      figure.classList.toggle("empty", !moment.record);
      $("tl-figure-line").textContent = moment.record ? metricFor(moment.record.row.campaign_id) : "No record yet";
      $("tl-latest-label").textContent = "Record then";
      $("tl-latest").hidden = shownIndex >= total;
      $("tl-latest").href = challenge ? challengeHref(challenge.campaign_id) : "#/";
      const stats = $("tl-stats");
      stats.replaceChildren();
      for (const [value, one, many] of [[moment.people, "person", "people"], [moment.threads, "thread", "threads"], [moment.replies, "reply", "replies"], [moment.records, "record", "records"]]) {
        const span = el("span"); span.append(el("b", null, String(value)), ` ${value === 1 ? one : many}`); stats.append(span);
      }
      $("tl-date").textContent = shownIndex >= total ? `Now · ${fmtDate(moment.t, true)}` : fmtDate(moment.t, true);
      range.setAttribute("aria-valuetext", `${fmtDate(moment.t, true)}: ${moment.record ? resultText(moment.record) : "no"} record, ${moment.threads} threads, ${moment.replies} replies`);
      $("feed-when").textContent = shownIndex >= total ? "" : "Replaying";
      const list = $("tl-feed");
      // Insert only what is new: re-inserting an existing item would restart its
      // entrance animation and the whole rail would flicker during playback.
      const wanted = moment.recent.map((event) => {
        if (!feedCache.has(event)) feedCache.set(event, feedItem(event));
        return feedCache.get(event);
      });
      const keep = new Set(wanted);
      for (const child of [...list.children]) if (!keep.has(child)) child.remove();
      wanted.forEach((node, i) => { if (list.children[i] !== node) list.insertBefore(node, list.children[i] || null); });
    }
    function feedItem(event) {
      const li = el("li", "feed-item");
      const button = el("button");
      button.type = "button";
      button.append(avatar(event.person, 22));
      const text = el("span", "feed-text");
      const thread = event.threadId ? model.threadById.get(event.threadId) : null;
      const title = thread ? `“${thread.title}”` : "a thread";
      text.append(el("b", null, event.person ? personName(event.person) : "Anonymous participant"));
      if (event.kind === "result") {
        if (event.record) text.append(" set a record: ", el("span", "rec", resultText(event)));
        else text.append(` measured ${resultText(event)}`);
      } else if (event.kind === "contribution") {
        text.append({ SEED: " seeded ", LEAD: " proposed a lead: ", EXPERIMENT: " ran an experiment: ", REPRODUCTION: " re-ran ", SOURCE: " brought in a source: ", CURATION: " curated " }[event.ctype] || " added ", `“${event.title}”`);
        if (event.verdict) text.append(` · ${VERDICT_LABEL[event.verdict]}`);
      } else {
        text.append({ thread: " opened ", reply: " replied in ", volunteer: " volunteered on ", closed: " closed " }[event.kind], title);
      }
      button.append(text, el("span", "feed-time mono", fmtDate(event.t, true)));
      button.addEventListener("click", () => (event.kind === "contribution" ? (location.hash = `#/workshop?node=${event.recordId}`) : seek(event.index + 1, true)));
      li.append(button);
      return li;
    }

    function drawSteps() {
      const svg = $("tl-steps");
      const ns = "http://www.w3.org/2000/svg";
      svg.setAttribute("viewBox", "0 0 1000 30");
      svg.replaceChildren();
      const make = (tag, attrs) => { const node = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v); return node; };
      svg.append(make("line", { class: "base", x1: 0, x2: 1000, y1: 30, y2: 30 }));
      // Activity density underneath, and a marker for every record in any challenge.
      const bins = new Array(100).fill(0);
      model.events.forEach((event, i) => { if (event.kind !== "result") bins[Math.min(99, Math.floor((i / total) * 100))] += 1; });
      const peak = Math.max(1, ...bins);
      bins.forEach((n, i) => { if (n) svg.append(make("rect", { class: "area", x: i * 10, y: 30 - (n / peak) * 18, width: 9, height: (n / peak) * 18 })); });
      model.events.forEach((event, i) => {
        if (event.kind === "result" && event.record) svg.append(make("rect", { class: "tick", x: (i / total) * 1000 - 1.5, y: 2, width: 3, height: 28 }));
      });
    }

    layout();
    drawSteps();
    new ResizeObserver(() => { layout(); requestDraw(); }).observe(canvas);
    for (const img of images.values()) img.addEventListener("load", requestDraw, { once: true });

    return {
      start(atMs) {
        if (atMs) {
          const index = model.events.findIndex((event) => event.t > atMs);
          seek(index < 0 ? total : index, false);
        } else {
          seek(total, false);
        }
        requestDraw();
      },
      pause() { setPlaying(false); },
      redraw: requestDraw,
    };
  }

  /* ---------------- Home chapters ---------------- */

  // Three weeks of activity as tiny bars, green on days with a result.
  function miniSkyline(model, person) {
    const { counts, results } = activityDays(model, person);
    const most = Math.max(1, ...counts);
    const sky = el("span", "mini-sky"); sky.setAttribute("aria-hidden", "true");
    counts.forEach((n, i) => { const bar = el("span", `mini-bar${results[i] ? " has-result" : ""}`); bar.style.height = n ? `${Math.round(3 + 25 * Math.sqrt(n / most))}px` : "2px"; sky.append(bar); });
    return sky;
  }
  // Someone's smallest proof within the unmodified prover's time.
  const bestOf = (model, person) => model.events.filter((e) => e.kind === "result" && e.person === person && hasPeak(e.row) && withinStwo(e.row))
    .sort((a, b) => a.row.peak_memory_bytes - b.row.peak_memory_bytes)[0] || null;
  // What a person did here, in words: every kind of work the page counts, so no card is left blank.
  const WORK_WORDS = { LEAD: ["lead", "leads"], EXPERIMENT: ["experiment", "experiments"], SOURCE: ["source", "sources"],
    REPRODUCTION: ["rerun", "reruns"], CURATION: ["curation", "curations"], SEED: ["seed", "seeds"] };
  function personWork(model, person) {
    const mine = model.events.filter((e) => e.person === person);
    const kinds = new Map();
    for (const e of mine) if (e.kind === "contribution") kinds.set(e.ctype, (kinds.get(e.ctype) || 0) + 1);
    const results = mine.filter((e) => e.kind === "result").length + (person.circuitTimes || []).length;
    const counts = [[(person.circuitTimes || []).length, ["circuit", "circuits"]], [person.threads.size, ["thread", "threads"]], [person.replies, ["reply", "replies"]],
      [mine.filter((e) => e.kind === "result").length, ["result", "results"]], ...[...kinds].map(([type, n]) => [n, WORK_WORDS[type] || ["contribution", "contributions"]]),
      [mine.filter((e) => e.kind === "volunteer").length, ["claim", "claims"]]]
      .filter(([n]) => n > 0).map(([n, [one, many]]) => `${n} ${n === 1 ? one : many}`);
    return { counts, results, active: mine.length + (person.circuitTimes || []).length };
  }
  function renderPeople(model, list, people = model.people) {
    list.replaceChildren(...people.map((person, i) => {
      const li = el("li");
      li.style.setProperty("--i", String(i));
      const a = el("a");
      a.href = `#/people/${person.login}`;
      a.style.setProperty("--hue", person.hue);
      const { counts } = personWork(model, person);
      if (!counts.length) counts.push("no posts yet");
      const top = el("span", "pc-top");
      top.append(avatar(person, 56));
      const best = bestOf(model, person);
      if (best) top.append(el("span", `pc-best${best.record ? " is-record" : ""}`, resultText(best)));
      a.append(top, el("span", "who", `@${person.login}`), el("span", "since mono", `since ${fmtDate(person.firstAt)}`), miniSkyline(model, person), el("span", "counts mono", counts.join(" · ")));
      li.append(a);
      return li;
    }));
  }
  // People: everyone with a public profile, as cards or as the contributions table.
  function renderPeoplePage(model, view) {
    const root = $("route-people");
    root.replaceChildren();
    const page = el("article", "page people-page");
    const head = el("header", "ws-head ws-head-tight");
    const titles = el("div");
    titles.append(el("h1", "page-title ws-title", "People"), el("p", "ws-lede", "Everyone with a public profile. Open one to see their ideas, their results and who they worked with."));
    head.append(titles);
    const nav = el("nav", "ws-tabs"); nav.setAttribute("aria-label", "People views");
    for (const [key, label, href] of [["cards", "Cards", "#/people"], ["table", "Contributions table", "#/people?view=table"]]) { const link = el("a", "ws-tab", label); link.href = href; if (key === view) link.setAttribute("aria-current", "page"); nav.append(link); }
    page.append(head, nav);
    if (view === "table") {
      page.append(contributorsTable(model), el("p", "chapter-note mono", `Activity, not merit. Columns show leads, experiments, sources, discussion and evaluated results; Total is the plain, unweighted sum of those displayed activity columns, and cited by is shown but not added: it counts others' records and posts that name a person's thread, post, record or handle. ${model.feed.status === "LOADED" ? "Graph contributions come from the contribution feed." : "The contribution feed is not deployed yet, so graph contributions come from the published graph."} Evaluated results count only the ${RESULTS_WINDOW} fastest and ${RESULTS_WINDOW} newest per challenge that the public route lists. Consented public profiles only.`));
    } else {
      // Search by login, and an order: most active first (the default), most results, newest, A to Z.
      const tools = el("div", "people-tools");
      const search = el("input", "ws-search"); search.type = "search"; search.placeholder = "Search people"; search.setAttribute("aria-label", "Search people by GitHub login");
      const sort = el("select", "ws-sort"); sort.setAttribute("aria-label", "Order");
      for (const [value, label] of [["active", "Most active"], ["results", "Most results"], ["newest", "Newest"], ["name", "A to Z"]]) sort.append(new Option(label, value));
      const shown = el("span", "people-count mono");
      tools.append(search, sort, shown);
      const list = el("ul", "people");
      const work = new Map(model.people.map((person) => [person, personWork(model, person)]));
      const ORDER = {
        active: (a, b) => work.get(b).active - work.get(a).active || a.login.localeCompare(b.login),
        results: (a, b) => work.get(b).results - work.get(a).results || work.get(b).active - work.get(a).active,
        newest: (a, b) => (b.firstAt === Infinity ? 0 : b.firstAt) - (a.firstAt === Infinity ? 0 : a.firstAt),
        name: (a, b) => a.login.localeCompare(b.login, "en", { sensitivity: "base" }),
      };
      const redraw = () => {
        const words = search.value.trim().toLowerCase().replace(/^@/, "");
        const people = model.people.filter((person) => !words || person.login.toLowerCase().includes(words)).sort(ORDER[sort.value]);
        renderPeople(model, list, people);
        shown.textContent = words ? `${people.length} of ${model.people.length}` : `${model.people.length} people`;
        if (!people.length) list.replaceChildren(el("li", "people-none mono", "Nobody by that name."));
      };
      search.addEventListener("input", redraw); sort.addEventListener("change", redraw);
      redraw();
      page.append(tools, list, el("p", "chapter-note mono", "Counts show activity, not merit."));
    }
    root.append(page);
    return "People · provably.fast";
  }

  /* ---------------- Leaderboard ---------------- */
  // Proving time as the route publishes it: relative, never in seconds. ratio
  // is the share of the unmodified prover's time; measured_ratio (since the
  // rolling baseline, internal #411) the share of the frontier's at measured_against.
  const ratioOk = (v) => typeof v === "number" && Number.isFinite(v) && v > 0 && v < 10;
  const gib = (bytes) => `${(bytes / 2 ** 30).toFixed(2)} GiB`;
  // A result's figure: its peak memory for one complete proof.
  const resultText = (entry) => (isTime(entry.row.campaign_id) ? speedText(entry.row) : hasPeak(entry.row) ? gib(entry.row.peak_memory_bytes) : "peak not recorded");
  const memoryText = (row) => {
    if (!Number.isSafeInteger(row.peak_memory_bytes) || row.peak_memory_bytes <= 0) return "—";
    const base = row.frontier_peak_memory_bytes;
    const change = Number.isSafeInteger(base) && base > 0 ? ` (${row.peak_memory_bytes <= base ? "−" : "+"}${Math.abs((row.peak_memory_bytes / base - 1) * 100).toFixed(1)}%)` : "";
    return `${gib(row.peak_memory_bytes)}${change}`;
  };

  const submissionSort = { by: "NEWEST" };

  // Contributors across every area: plain public activity counts, unweighted,
  // consented profiles only. A sortable table, not a score.
  const contribSort = { by: "total" };
  const CONTRIB_COLUMNS = [
    ["LEAD", "Leads", "Leads: hypotheses on the graph"], ["EXPERIMENT", "Experiments", "Experiments on the graph"],
    ["SOURCE", "Sources", "Outside sources brought in"], ["DISCUSSION", "Discussion", "Threads and replies in the workshop"],
    ["results", "Results", "Evaluated whole-proof results on the public route"], ["citedBy", "Cited by", "Records and posts by others that cite their work"],
  ];
  // The table shows the active public contribution categories. Historical seed,
  // reproduction and curation records remain readable in the graph and feed.
  const COUNTED_CONTRIBUTIONS = CONTRIB_COLUMNS.map(([key]) => key).filter((key) => key !== "citedBy");
  // One row per consented profile. Graph contributions come from the v2 feed
  // when it is deployed, else from the pinned projection; discussion from the
  // workshop's own events; results from the public results route.
  function contributions(model, payload, references) {
    const rows = new Map();
    const row = (person) => { if (!rows.has(person)) rows.set(person, { person, SEED: 0, LEAD: 0, EXPERIMENT: 0, REPRODUCTION: 0, SOURCE: 0, DISCUSSION: 0, CURATION: 0, results: 0, citedBy: 0 }); return rows.get(person); };
    if (model.feed.status === "LOADED") {
      for (const item of model.feed.items) {
        if (item.redacted || item.type === "DISCUSSION" || !item.type) continue;
        const p = personForActor(model, item.contributor.actor_id, item.contributor.login);
        if (p && !p.partial) { row(p)[item.type] += 1; }
      }
    } else if (payload) {
      for (const n of payload.research_graph.nodes) { const p = nodePerson(model, n); const t = CONTRIBUTION_TYPE[n.type]; if (p && t && t !== "DISCUSSION") row(p)[t] += 1; }
    }
    for (const e of model.events) {
      if (!e.person || e.person.partial) continue;
      if (e.kind === "thread" || e.kind === "reply") row(e.person).DISCUSSION += 1;
      if (e.kind === "result") row(e.person).results += 1;
    }
    for (const [person, sources] of citations(model, payload, references)) row(person).citedBy = sources.size;
    for (const r of rows.values()) { r.total = COUNTED_CONTRIBUTIONS.reduce((n, k) => n + r[k], 0); r.roles = creditRoles(model, payload ? [payload] : [], r.person); }
    return [...rows.values()];
  }
  // Cited by: the distinct records and posts by others that cite a person's work. Records
  // come from the same source as the columns (the feed, else the pinned graph), discussion
  // records aside since their posts count instead. A post cites what it names from another
  // thread (a thread, post or record) and anyone it names outside a thread they started.
  function citations(model, payload, references) {
    const citers = new Map();
    const cite = (person, by, source) => {
      if (!person || person.partial || person === by) return;
      if (!citers.has(person)) citers.set(person, new Set());
      citers.get(person).add(source);
    };
    const recordOwner = new Map();
    if (model.feed.status === "LOADED") {
      for (const item of model.feed.items) recordOwner.set(item.record_id, personForActor(model, item.contributor.actor_id, item.contributor.login));
      for (const item of model.feed.items) {
        if (item.redacted || item.record_type.startsWith("DISCUSSION_")) continue;
        for (const parent of item.parents) cite(recordOwner.get(parent.record_id), recordOwner.get(item.record_id), item.record_id);
      }
    } else if (payload) {
      const discussion = new Set();
      for (const n of payload.research_graph.nodes) { recordOwner.set(n.id, nodePerson(model, n)); if (n.type.startsWith("DISCUSSION_")) discussion.add(n.id); }
      for (const e of payload.research_graph.edges) if (!discussion.has(e.target)) cite(recordOwner.get(e.source), recordOwner.get(e.target), e.target);
    }
    if (references && references.status === "LOADED") {
      const owner = (actor) => model.byActor.get(actor) || null;
      const threadOwner = (id) => { const thread = model.threadById.get(id); return thread ? owner(thread.author) : null; };
      for (const post of references.posts) {
        const by = owner(post.author);
        const opener = threadOwner(post.thread_id);
        for (const id of post.threads) if (id !== post.thread_id) cite(threadOwner(id), by, post.post_id);
        for (const id of post.posts) { const named = model.postBy.get(id); if (named && named.threadId !== post.thread_id) cite(owner(named.actor), by, post.post_id); }
        for (const id of post.records) cite(recordOwner.get(id), by, post.post_id);
        for (const named of [...post.actors.map(owner), ...post.logins.map((login) => model.byLogin.get(login) || null)]) if (named !== opener) cite(named, by, post.post_id);
      }
    }
    return citers;
  }
  const HEAT_TONE = { SEED: "--pink", LEAD: "--accent", EXPERIMENT: "--record", REPRODUCTION: "--platform", SOURCE: "--amber", DISCUSSION: "--violet", CURATION: "--coral", results: "--record", citedBy: "--accent" };
  function contributorsTable(model) {
    const wrap = el("div", "lb");
    const body = el("div");
    const draw = (payload) => {
      const rows = contributions(model, payload, references).sort((a, b) => b[contribSort.by] - a[contribSort.by] || b.total - a.total || a.person.login.localeCompare(b.person.login));
      const table = el("table", "lb-table contrib-table");
      const hr = el("tr");
      const th0 = el("th", "lb-rank", "#"); th0.scope = "col"; hr.append(th0);
      const thp = el("th", null, "Person"); thp.scope = "col"; hr.append(thp);
      for (const [key, label, long] of [...CONTRIB_COLUMNS, ["total", "Total", "Plain sum of contributions and results, unweighted"]]) {
        const th = el("th", key === "total" ? "lb-total" : "lb-opt"); th.scope = "col";
        const b = el("button", "th-sort", label); b.type = "button"; b.title = long; b.setAttribute("aria-label", `Sort by ${long.toLowerCase()}`);
        th.setAttribute("aria-sort", contribSort.by === key ? "descending" : "none");
        b.addEventListener("click", () => { contribSort.by = key; draw(payload); });
        th.append(b); hr.append(th);
      }
      const thr = el("th", "lb-opt lb-wide", "Credited as"); thr.scope = "col"; hr.append(thr);
      const thead = el("thead"); thead.append(hr); table.append(thead);
      const tbody = el("tbody");
      const most = Object.fromEntries(CONTRIB_COLUMNS.map(([key]) => [key, Math.max(1, ...rows.map((r) => r[key]))]));
      rows.forEach((r, i) => {
        const tr = el("tr");
        tr.append(el("td", "lb-rank mono", String(i + 1)));
        const who = el("td", "lb-who"); const a = el("a"); a.href = `#/people/${r.person.login}`; a.append(avatar(r.person, 28), `@${r.person.login}`); who.append(a); tr.append(who);
        for (const [key] of CONTRIB_COLUMNS) {
          const td = el("td", `lb-opt mono heat${r[key] ? "" : " is-zero"}${contribSort.by === key ? " is-sorted" : ""}`, String(r[key]));
          if (r[key]) td.style.background = `color-mix(in srgb, var(${HEAT_TONE[key]}) ${Math.round(10 + 32 * (r[key] / most[key]))}%, transparent)`;
          tr.append(td);
        }
        tr.append(el("td", `lb-total mono${contribSort.by === "total" ? " is-sorted" : ""}`, String(r.total)));
        const roles = el("td", "lb-opt lb-wide lb-roles"); for (const [role] of r.roles) roles.append(el("span", "chip chip-quiet", role)); tr.append(roles);
        tbody.append(tr);
      });
      table.append(tbody);
      const scroll = el("div", "lb-scroll"); scroll.append(table);
      body.replaceChildren(scroll);
      if (references && references.status !== "LOADED") body.append(el("p", "chapter-note mono", "Cited by counts graph records only for now: the workshop's references did not load."));
    };
    let graph = null;
    let references = null;
    draw(null);
    loadGraphData().then(({ payload }) => { graph = payload; draw(graph); }).catch(() => {});
    loadReferences().then((loaded) => { references = loaded; draw(graph); });
    wrap.append(body);
    return wrap;
  }

  // Results: the open challenge's two records, each with how it was reached and who set each
  // step, then the latest results in words. Closed challenges are earlier research.
  function renderLeaderboard(model) {
    const root = $("route-leaderboard");
    root.replaceChildren();
    const page = el("article", "page results");
    const c = scope ? model.challengeById.get(scope) : (leaderboardSeason && model.challengeById.get(leaderboardSeason)) || model.challenges.find((x) => x.status === "OPEN") || model.challenges[0];
    const head = el("header", "ws-head ws-head-tight");
    const titles = el("div");
    const lede = el("p", "ws-lede"); lede.append(c ? `${c.name}: every result the ` : "Every result the ", term("evaluator"), c && isTime(c.campaign_id) ? " measured, by time." : " measured, by peak memory.");
    titles.append(el("h1", "page-title ws-title", "Results"), lede);
    head.append(titles);
    if (scope) page.append(backLink());
    page.append(head);
    if (scope) page.append(researchTabs("leaderboard"));
    if (!c) { root.append(page); return "Results · provably.fast"; }
    const meta = el("p", "results-meta");
    for (const part of [`Measured on ${c.host}`, c.files, `opened ${fmtDate(Date.parse(c.opened))}`, c.status === "OPEN" ? "accepting submissions" : `closed ${fmtDate(Date.parse(c.closed))}`]) meta.append(el("span", null, part));
    const modelSeason = [MEMORY_SEASON, ...TIME_SEASONS, MAINNET_SEASON].includes(c.campaign_id);
    page.append(meta, ...(modelSeason ? [modelsBoard(model, { selected: c.campaign_id })] : []), latestResults(model, c));
    // Step one's results stay open beside step two's.
    const open = model.challenges.find((x) => x.status === "OPEN");
    if (!scope && open && c !== open && [MEMORY_SEASON, ...TIME_SEASONS].includes(c.campaign_id)) { const back = el("p", "chapter-note"); const link = el("a", null, `${open.name}: the open season`); link.href = "#/leaderboard"; back.append(link); page.append(back); }
    const closed = scope ? [] : model.challenges.filter((x) => x !== c && x.status !== "OPEN");
    if (closed.length) {
      const note = el("p", "chapter-note");
      note.append("Earlier research: ");
      closed.forEach((x, i) => { if (i) note.append(", "); const link = el("a", null, x.name); link.href = x.campaign_id === MEMORY_SEASON ? "#/leaderboard?season=memory" : x.campaign_id === TIME_SEASONS[0] ? "#/leaderboard?season=90" : x.campaign_id === TIME_SEASONS[1] ? "#/leaderboard?season=100" : "#/about"; note.append(link); });
      page.append(note);
    }
    const fine = el("details", "fine-print"); fine.append(el("summary", null, "How ranking works"));
    fine.append(el("p", "chapter-note mono", isTime(c.campaign_id)
      ? "Results are judged on time, measured beside the frontier in the same job. A result joins the frontier when the slow end of its 95% time interval is at least 1% faster than the frontier, its peak memory is not above the frontier's (1% tolerance), and the guard proof is not more than 2% slower; less memory alone earns nothing. Time is published only as a share of the frontier's and of the season's base; seconds are not published. Agent and model are self-reported."
      : "Results are judged on peak memory, measured beside the frontier in the same job. A result joins the frontier when it needs at least 1% less memory than the frontier, the slow end of its 95% time interval stays within the unmodified prover's time, and the larger Cairo-only proof is not more than 2% slower than the frontier's; how much faster it is earns nothing. Time is published only as a share of the unmodified prover's time, and of the frontier's; seconds are not published. Agent and model are self-reported. Where a challenge's results route is a window of its fastest results, someone whose best falls outside it is not ranked."));
    if (windowFull(model, c.campaign_id)) fine.append(el("p", "chapter-note mono", WINDOW_NOTE));
    page.append(fine);
    root.append(page);
    return "Results · provably.fast";
  }

  // What a result did for the goal, in words: at least 1% less memory than the frontier in the
  // same job, and never slower than the unmodified Stwo prover (the slow end of its 95%
  // interval). Speed beyond that earns nothing. A memory step is the smallest proof yet.
  function memoryVerdict(entry, step) {
    const row = entry.row, base = row.frontier_peak_memory_bytes;
    const slow = Array.isArray(row.ratio_ci95) && Number.isFinite(row.ratio_ci95[1]) ? row.ratio_ci95[1] : null;
    if (slow === null) return ["Untimed", "dim"];
    if (slow > 1) return ["Slower than Stwo", "dim"];
    const share = hasPeak(row) && Number.isSafeInteger(base) && base > 0 ? row.peak_memory_bytes / base : null;
    if (share === null) return ["Not compared", "dim"];
    if (share <= 0.99) return [step ? "Least memory yet" : "Less memory", "ok"];
    return [share < 1 ? "Under 1% less" : "Not less memory", "dim"];
  }
  // The change in peak memory against the frontier, measured in the same job.
  const memoryChange = (row) => (hasPeak(row) && Number.isSafeInteger(row.frontier_peak_memory_bytes) && row.frontier_peak_memory_bytes > 0
    ? `${row.peak_memory_bytes <= row.frontier_peak_memory_bytes ? "−" : "+"}${Math.abs((row.peak_memory_bytes / row.frontier_peak_memory_bytes - 1) * 100).toFixed(1)}%` : "—");
  function resultLine(entry, steps) {
    const li = el("li", "rl-row");
    const a = el("a", "rl-link"); a.href = `#/records/${entry.row.result_digest}`;
    const who = el("span", "rl-who"); who.append(avatar(entry.person, 24), personName(entry.person));
    const time = isTime(entry.row.campaign_id);
    const peak = hasPeak(entry.row) ? toGib(entry.row.peak_memory_bytes) : null;
    const [verdict, tone] = time ? timeVerdict(entry, entry.record) : memoryVerdict(entry, steps.has(entry.row.result_digest));
    const said = el("span", "rl-verdict");
    said.append(el("span", `badge ${tone}`, verdict));
    const change = el("span", "rl-mem mono", time ? timeChange(entry.row) : memoryChange(entry.row));
    change.title = time ? "Time against the frontier, in the same job" : "Peak memory against the frontier, in the same job";
    a.append(who, el("span", "rl-peak", time ? speedText(entry.row) : peak ? `${peak.toFixed(2)} GiB` : "—"), change, said, el("span", "rl-when mono", ago(entry.t)));
    li.append(a);
    return li;
  }
  // The newest results, one line each: who, how small, against the frontier, and what that
  // means for the goal. Every listed result in a table on demand.
  function latestResults(model, c) {
    const rows = model.events.filter((e) => e.kind === "result" && e.row.campaign_id === c.campaign_id).sort((a, b) => b.t - a.t);
    const memory = model.memory.get(c.campaign_id);
    const steps = new Set((memory ? memory.steps : []).map((s) => s.row.result_digest));
    const section = el("section", "results-latest");
    section.append(el("h2", null, "Latest results"));
    if (!rows.length) { section.append(el("p", "empty-note", "No evaluated result yet.")); return section; }
    const list = el("ol", "rl-list");
    for (const entry of rows.slice(0, 8)) list.append(resultLine(entry, steps));
    section.append(list);
    if (rows.length > 8) {
      const all = el("details", "rl-all");
      all.append(el("summary", null, rows.length >= RESULTS_WINDOW ? `All ${rows.length} listed results` : `All ${rows.length} results`));
      const seg = el("div", "seg"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Order results");
      const body = el("div");
      const draw = () => {
        const time = isTime(c.campaign_id);
        const peakOf = (entry) => (time ? (Number.isFinite(entry.row.ratio) ? entry.row.ratio : Infinity) : hasPeak(entry.row) ? entry.row.peak_memory_bytes : Infinity);
        const sorted = [...rows].sort(submissionSort.by === "BEST" ? (a, b) => peakOf(a) - peakOf(b) || a.t - b.t : (a, b) => b.t - a.t);
        for (const b of seg.children) b.setAttribute("aria-pressed", String(b.dataset.by === submissionSort.by));
        const table = el("table", "lb-table");
        const hr = el("tr");
        for (const label of ["Who", time ? "Time cost" : "Peak memory", "Verdict", "When"]) { const th = el("th", null, label); th.scope = "col"; hr.append(th); }
        const thead = el("thead"); thead.append(hr); table.append(thead);
        const tbody = el("tbody");
        for (const entry of sorted) {
          const tr = el("tr");
          const who = el("td", "lb-who"); const link = el("a"); if (entry.person) link.href = `#/people/${entry.person.login}`; link.append(avatar(entry.person, 22), personName(entry.person)); who.append(link);
          const res = el("td", "lb-best"); const r = el("a", null, time ? `${speedText(entry.row)} (${timeChange(entry.row)})` : memoryText(entry.row)); r.href = `#/records/${entry.row.result_digest}`; res.append(r);
          const [verdict, tone] = time ? timeVerdict(entry, entry.record) : memoryVerdict(entry, steps.has(entry.row.result_digest)); const st = el("td"); st.append(el("span", `badge ${tone}`, verdict));
          tr.append(who, res, st, el("td", "mono lb-when", fmtDate(entry.t, true)));
          tbody.append(tr);
        }
        table.append(tbody);
        const scroll = el("div", "lb-scroll"); scroll.append(table);
        body.replaceChildren(scroll);
      };
      for (const [by, label] of [["NEWEST", "Newest"], ["BEST", isTime(c.campaign_id) ? "Fastest" : "Least memory"]]) {
        const b = el("button", "seg-btn", label); b.type = "button"; b.dataset.by = by;
        b.addEventListener("click", () => { submissionSort.by = by; draw(); });
        seg.append(b);
      }
      all.append(seg, body);
      all.addEventListener("toggle", () => { if (all.open && !body.children.length) draw(); });
      section.append(all);
    }
    return section;
  }

  /* ---------------- Leading now ---------------- */

  // The hero is the current site's challenge card: the brand, the question, the
  // standing number, what it is measured against, and the conversation that
  // produced it. Who holds the number sits under it.
  /* ---------------- Toward a phone (Season 2) ---------------- */

  // The two ends of the memory meter: the unmodified prover's peak
  // on the evaluator (2026-10-02, ten runs, 13.6-14.0 GiB), and what a phone can spare
  // for one proof. Season 2's boards are the steps between.
  const REFERENCE_PEAK_GIB = 13.9;
  const PHONE_GIB = 4;
  const toGib = (bytes) => bytes / 2 ** 30;

  /* ---------------- Step two: provable security (internal #629) ---------------- */

  // The whole-proof seasons: memory (step one, closed 2026-10-12), then step two's time seasons,
  // 90 provable bits (closed 2026-10-13) and 100 provable bits (open), the last the open one.
  // Step two reads as one story across them. A result's cost is its time against step one's
  // frontier: its season's base cost times its ratio to that base. The 90-bit base was pinned at
  // about 3x (measured on a Mac: 18 s to 55 s); each next season's base is the season before at
  // its last frontier (plus proof of work, which costs milliseconds), so its cost is that one's
  // times that frontier's ratio.
  const MEMORY_SEASON = "stwo-privacy-whole-proof-internal-v1";
  const TIME_SEASONS = ["stwo-privacy-provable-whole-proof-v1", "stwo-privacy-provable-100-whole-proof-v1"];
  const TIME_SEASON = TIME_SEASONS[TIME_SEASONS.length - 1];
  const SEASON_BITS = { "stwo-privacy-provable-whole-proof-v1": 90, "stwo-privacy-provable-100-whole-proof-v1": 100 };
  // Step three, the mainnet season: StarkWare's own settings, the ones Starknet mainnet accepts,
  // from Cheetah, step two's last frontier 501c2958 at those settings (9df00f22). Its figure is
  // speed against unmodified Stwo at the same settings: Cheetah took 0.4854 of Stwo's time
  // (2026-10-20, 8-core x86, 10 pairs, every proof identical), and a result's ratio is its time
  // against that base. Its goal is 3x.
  const MAINNET_SEASON = "stwo-privacy-mainnet-whole-proof-v1";
  const MAINNET_BASE_COST = 0.4854;
  const isMainnet = (campaignId) => campaignId === MAINNET_SEASON;
  const isTime = (campaignId) => TIME_SEASONS.includes(campaignId) || isMainnet(campaignId);
  const PIN_COST = 3;
  // Three significant figures, like step one's 13.4×, so a record moves the figure: 1.32×. A
  // whole number stays whole: 3×.
  const timesText = (x) => `${(x < 10 ? x.toFixed(2) : x.toFixed(1)).replace(/\.?0+$/, "")}×`;
  let baseCosts = new Map([[TIME_SEASONS[0], PIN_COST]]), openCost = PIN_COST;
  function chainBaseCosts(seasons) {
    const costs = new Map([[TIME_SEASONS[0], PIN_COST]]);
    for (let i = 1; i < TIME_SEASONS.length; i += 1) {
      const before = seasons.find((s) => s.campaignId === TIME_SEASONS[i - 1]);
      const ratio = before && before.frontier && Number.isFinite(before.frontier.ratio) && before.frontier.ratio > 0 ? before.frontier.ratio : 1;
      costs.set(TIME_SEASONS[i], costs.get(TIME_SEASONS[i - 1]) * ratio);
    }
    return costs;
  }
  const costOf = (row) => (baseCosts.get(row.campaign_id) ?? PIN_COST) * row.ratio;
  // The bits a step-two record's speed holds at: the open season's when the record is from it or
  // the open season already runs that fast (its base or a proof it measured), to the digits shown;
  // else its own season's, since a closed season's queue still drains after the switch.
  function speedBits(step) {
    const same = timesText(PIN_COST / step.cost) === timesText(PIN_COST / openCost);
    return SEASON_BITS[step.row.campaign_id === TIME_SEASON || same ? TIME_SEASON : step.row.campaign_id];
  }
  // Step two's records across its seasons (or the given ones), each with a face and its cost: a
  // proof judged faster than its frontier and cheaper than every one before it. Once a later
  // season is in view, an earlier season counts only down to that season's base: a faster proof
  // there was never carried into it (the 90-bit queue drained for hours after the switch), so it
  // must not hide the later season's own records.
  function timeSteps(model, seasons = TIME_SEASONS) {
    const entries = model.events.filter((e) => e.kind === "result" && seasons.includes(e.row.campaign_id)
      && e.row.status === "MEASURED_IMPROVEMENT" && Number.isFinite(e.row.ratio) && e.row.ratio > 0).sort((a, b) => a.t - b.t);
    const floor = (campaignId) => {
      const next = TIME_SEASONS[TIME_SEASONS.indexOf(campaignId) + 1];
      return next && seasons.includes(next) ? (baseCosts.get(next) ?? 0) * (1 - 1e-9) : 0;
    };
    const steps = [], seen = new Set();
    let low = PIN_COST;
    for (const e of entries) {
      if (seen.has(e.row.result_digest)) continue;
      seen.add(e.row.result_digest);
      const cost = costOf(e.row);
      if (cost < low && cost >= floor(e.row.campaign_id)) { steps.push({ row: e.row, person: e.person, cost }); low = cost; }
    }
    return steps;
  }
  // Step one and step two each became a build of Stwo, and their panels lead with its name,
  // linked to its branch of the fork the frontier histories name (never a URL typed into the page).
  const forkOf = (model) => (model.provableFrontier || model.frontier || {}).repo;
  // Step three, at StarkWare's own settings, from Cheetah: every record a proof Starknet accepts
  // today. Its records are the proofs judged faster than their frontier and faster than every one
  // before them, each with its time against unmodified Stwo.
  function mainnetSteps(model) {
    const entries = model.events.filter((e) => e.kind === "result" && isMainnet(e.row.campaign_id)
      && e.row.status === "MEASURED_IMPROVEMENT" && ratioOk(e.row.ratio)).sort((a, b) => a.t - b.t);
    const steps = [], seen = new Set();
    let low = MAINNET_BASE_COST;
    for (const e of entries) {
      if (seen.has(e.row.result_digest)) continue;
      seen.add(e.row.result_digest);
      const cost = MAINNET_BASE_COST * e.row.ratio;
      if (cost < low) { steps.push({ row: e.row, person: e.person, cost }); low = cost; }
    }
    return steps;
  }
  const mainnetDrop = (since) => ({
    key: "mainnet", start: MAINNET_BASE_COST, target: 0, container: "none", since,
    level: (step) => step.cost, fmt: (level) => `${timesText(1 / level)} faster`,
    now: (level) => `${timesText(1 / level)} faster than Stwo`,
    startLabel: timesText(1 / MAINNET_BASE_COST), startSub: "Cheetah", targetLabel: null, lineLabel: null, base: "Cheetah",
    aria: (final) => `Time of one proof at StarkWare's settings: ${timesText(1 / final)} faster than unmodified Stwo.`,
  });
  // The recursion proof at StarkWare's settings, 236 KB as sent for the challenge's private
  // transaction; step three's second lane, a smaller recursion proof, aims at 200 KB.
  const PROOF_KB = 236;
  // The second lane's row: the record's proof as sent, against Stwo's and the goal.
  function smallerProof(model) {
    const board = model.recursion, now = board && (board.record || board.baseline);
    const kb = (r) => Math.round(r.proof_bytes_sent / 1000);
    const records = board ? board.records.length : 0;
    const row = el("div", "models-smaller");
    const figure = el("p", "kit-fig is-lead");
    figure.title = "Size of the recursion proof of the challenge's transaction at StarkWare's settings, as sent";
    figure.append(el("b", null, `${now ? kb(now) : PROOF_KB} KB`), el("small", null, `Stwo ${board && board.baseline ? kb(board.baseline) : PROOF_KB} KB`));
    row.append(el("h3", null, "Smaller proof"), figure, el("p", "kit-note",
      `Step three's second lane: the proof Starknet verifies, in fewer bytes. ${records ? `${records} ${records === 1 ? "record" : "records"}, each` : "Each record is"} checked by five gates.`));
    return row;
  }
  // The models the steps made, one board row each, in postquantum's columns (kit.css): what each does
  // better than unmodified Stwo, its peak memory, the proof check, its records and its code. Every one
  // makes Stwo's exact proofs, byte for byte.
  const MODEL_COLS = "minmax(196px, 1.4fr) minmax(112px, .85fr) minmax(96px, .7fr) minmax(88px, .6fr) minmax(124px, .75fr) minmax(130px, .95fr) 160px";
  // Cheetah and Chihuahua against unmodified Stwo on 2026-10-21: 2,187 proofs on x86 and ARM, each
  // identical (their branches' profiles say so). A frontier is promoted only once its corpus proofs
  // match the pinned prover's, byte for byte (docs/FRONTIER_PROMOTION.md).
  const IDENTITY_BUILD = "2,187 proofs on x86 and ARM, each identical to unmodified Stwo's";
  const IDENTITY_FRONTIER = "Every record proves 16 programs exactly as unmodified Stwo does, byte for byte";
  // Cheetah against unmodified Stwo on one 8-core x86 host, 2026-10-20, 10 pairs: 5.4 s and 3.0 GiB
  // against 11.1 s and 14.1 GiB, every proof identical.
  const CHEETAH_PEAK_GIB = 3.0, STWO_MAINNET_PEAK_GIB = 14.1;
  const gibText = (gib) => `${gib < 2 ? gib.toFixed(2) : gib.toFixed(1)} GiB`;
  function modelRows(model) {
    const memory = model.memory.get(MEMORY_SEASON);
    const fork = forkOf(model), base = model.frontier && model.frontier.commits[0];
    const build = (branch) => (fork ? { code: `${fork}/tree/${branch}`, diff: base ? `${fork}/compare/${base}...${branch}` : null } : null);
    const rows = [];
    if (memory && memory.smallest) {
      const peak = toGib(memory.smallest.row.peak_memory_bytes);
      rows.push({ id: "chihuahua", campaign: MEMORY_SEASON, name: "stwo-chihuahua", what: "Small · step one", fam: "var(--record)", href: "#/leaderboard?season=memory",
        lead: timesText(REFERENCE_PEAK_GIB / peak), unit: "less memory, no slower", peak, peakFrom: REFERENCE_PEAK_GIB, proof: IDENTITY_BUILD, source: build("chihuahua"),
        figure: (level) => gibText(level),
        line: { start: REFERENCE_PEAK_GIB, points: memory.steps.map((s) => [s.row.evaluated_at, toGib(s.to), s.person, s.row.result_digest, agentModel(s.row.model)]) } });
    }
    const two = timeSteps(model);
    rows.push({ id: "cheetah", campaign: TIME_SEASON, name: "stwo-cheetah", what: "Fast · step two", fam: "var(--accent)", href: "#/leaderboard?season=100",
      lead: timesText(1 / MAINNET_BASE_COST), unit: "faster", peak: CHEETAH_PEAK_GIB, peakFrom: STWO_MAINNET_PEAK_GIB, proof: IDENTITY_BUILD, source: build("cheetah"),
      figure: (level) => `${timesText(PIN_COST / level)} faster`,
      line: { start: PIN_COST, points: two.map((s) => [s.row.evaluated_at, s.cost, s.person, s.row.result_digest, agentModel(s.row.model)]) } });
    const three = mainnetSteps(model), last = three[three.length - 1], mainnet = model.mainnetFrontier;
    rows.push({ id: "faster-cheetah", campaign: MAINNET_SEASON, name: "stwo-faster-cheetah", what: "Faster · step three", now: true, fam: "var(--violet)", href: "#/leaderboard",
      lead: timesText(1 / (last ? last.cost : MAINNET_BASE_COST)), unit: "faster",
      peak: last && hasPeak(last.row) ? toGib(last.row.peak_memory_bytes) : null, peakFrom: STWO_MAINNET_PEAK_GIB, proof: IDENTITY_FRONTIER,
      source: mainnet && base ? { code: mainnet.code, diff: `${mainnet.repo}/compare/${base}...${mainnet.branch}` } : null,
      figure: (level) => `${timesText(1 / level)} faster`,
      line: { start: MAINNET_BASE_COST, points: three.map((s) => [s.row.evaluated_at, s.cost, s.person, s.row.result_digest, agentModel(s.row.model)]) } });
    return rows;
  }
  // A row's records as a staircase down from where its step began, to today.
  function modelSpark(line) {
    const svg = svgEl("svg", { class: "kit-spark", viewBox: "0 0 120 28", preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" });
    const points = line.points.filter(([t, level]) => Number.isFinite(t) && Number.isFinite(level));
    if (!points.length) return svg;
    const t0 = points[0][0], t1 = Math.max(Date.now(), t0 + 1);
    const levels = [line.start, ...points.map(([, level]) => level)];
    const hi = Math.max(...levels), lo = Math.min(...levels);
    const x = (t) => ((t - t0) / (t1 - t0)) * 120, y = (level) => (hi === lo ? 14 : 2 + ((hi - level) / (hi - lo)) * 24);
    let path = `M0 ${y(line.start).toFixed(1)}`, previous = line.start;
    for (const [t, level] of points) { path += ` L${x(t).toFixed(1)} ${y(previous).toFixed(1)} L${x(t).toFixed(1)} ${y(level).toFixed(1)}`; previous = level; }
    path += ` L120 ${y(previous).toFixed(1)}`;
    svg.append(svgEl("path", { class: "kit-line", d: path }));
    return svg;
  }
  function codeButton(label, href, symbol, title) {
    const a = el("a", "kit-code-btn");
    a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; a.title = title;
    a.append(svgUse(symbol, null), label);
    return a;
  }
  // The board: one row per model, the open step's lit. On the results page the season shown is lit.
  // The home and the results page each keep a board in the page: each title gets its own id.
  let modelsBoards = 0;
  function modelsBoard(model, { selected = null } = {}) {
    const rows = modelRows(model);
    const baseline = model.recursion && model.recursion.baseline;
    const proofKb = baseline ? Math.round(baseline.proof_bytes_sent / 1000) : PROOF_KB;
    const section = el("section", "kit-board models-board");
    const titleId = `models-title-${modelsBoards += 1}`;
    section.setAttribute("aria-labelledby", titleId);
    const head = el("div", "kit-board-head");
    const title = el("h2", null, "Our models"); title.id = titleId;
    const sub = el("p", "kit-board-sub"); sub.append(el("b", null, "Same proofs as Stwo"), ", byte for byte, in less time and memory.");
    head.append(title, sub);
    const table = el("div", "kit-table");
    table.style.setProperty("--kit-cols", MODEL_COLS);
    const peek = el("div", "kit-peek"); peek.setAttribute("aria-hidden", "true");
    const pet = el("img"); pet.src = "assets/mascot-peek.svg"; pet.alt = ""; pet.width = 763; pet.height = 860; pet.decoding = "async";
    peek.append(pet);
    const header = el("div", "kit-row kit-head"); header.setAttribute("aria-hidden", "true");
    for (const label of ["Model", "Better than Stwo", "Peak memory", "Proof size", "Same proofs", "Records", "Code"]) header.append(el("span", null, label));
    table.append(peek, header);
    for (const r of rows) {
      const lit = selected ? r.campaign === selected || (r.id === "cheetah" && TIME_SEASONS.includes(selected)) : r.now;
      const row = el("div", `kit-row model-row is-${r.id}${lit ? " is-now" : ""}`);
      row.style.setProperty("--fam", r.fam);
      row.dataset.href = r.href;
      row.addEventListener("click", (event) => { if (!event.target.closest("a, button")) location.hash = r.href; });
      const name = el("span", "kit-name");
      const top = el("span", "kit-name-top");
      const dot = el("span", "kit-dot"); dot.setAttribute("aria-hidden", "true");
      const link = el("a"); link.href = r.href; link.append(el("b", null, r.name));
      top.append(dot, link);
      if (r.now) top.append(el("span", "kit-pill is-now", "Now"));
      name.append(top, el("span", "kit-name-what", r.what));
      const lead = el("span", "kit-fig is-lead");
      lead.append(el("span", "sr-only", "Better than Stwo: "), el("b", null, r.lead), el("small", null, r.unit));
      const peak = el("span", "kit-fig");
      peak.append(el("span", "sr-only", "Peak memory: "), el("b", null, r.peak === null ? "—" : gibText(r.peak)), el("small", null, `Stwo ${gibText(r.peakFrom)}`));
      // Same proofs, same size: the recursion proof Starknet verifies, as sent.
      const size = el("span", "kit-fig");
      size.append(el("span", "sr-only", "Proof size: "), el("b", null, `${proofKb} KB`), el("small", null, `Stwo ${proofKb} KB`));
      const proof = el("span", "kit-pill is-yes", "Byte for byte");
      proof.title = r.proof;
      proof.prepend(el("span", "sr-only", "Same proofs as Stwo: "));
      const trend = el("a", "kit-trend"); trend.href = r.href;
      const people = new Set(r.line.points.map(([, , person]) => person && person.login).filter(Boolean)).size;
      trend.append(modelSpark(r.line), el("small", null, `${r.line.points.length} ${r.line.points.length === 1 ? "record" : "records"}${people ? ` · ${people} ${people === 1 ? "person" : "people"}` : ""}`));
      const code = el("span", "kit-code");
      if (r.source) {
        code.append(codeButton("Code", r.source.code, "code-mark", `${r.name} on GitHub`));
        if (r.source.diff) code.append(codeButton("Diff", r.source.diff, "diff-mark", `Every change ${r.name} makes to unmodified Stwo`));
      }
      row.append(name, lead, peak, size, proof, trend, code);
      table.append(row);
    }
    section.append(head, table, el("p", "kit-note", "One full proof of a private Starknet transaction, recursion included, against unmodified Stwo. Same proofs means the bytes match."));
    return section;
  }
  // Speed and memory at once, as benchmark pages plot models (kit.js): each model against unmodified
  // Stwo on the same proof, the records on the way, and the frontier none of them beats. Step one
  // allowed no slowdown, so stwo-chihuahua sits at Stwo's speed.
  function paretoBand(model) {
    const rows = new Map(modelRows(model).map((r) => [r.id, r]));
    const chi = rows.get("chihuahua"), che = rows.get("cheetah"), fast = rows.get("faster-cheetah");
    const memory = model.memory.get(MEMORY_SEASON);
    const less = (x) => `${x.toFixed(1)}× less memory`;
    const points = [{ name: "Stwo in September", sub: "unmodified, where we started", short: "unmodified", x: 1, y: 1, color: "var(--ink-2)", base: true, at: "ne" }];
    const trails = [];
    if (chi) {
      const x = chi.peakFrom / chi.peak;
      points.push({ name: chi.name, sub: `${less(x)}, no slower`, short: less(x), x, y: 1, color: chi.fam, href: chi.href, at: "nw" });
      trails.push({ color: chi.fam, points: [[1, 1], ...memory.steps.map((s) => [REFERENCE_PEAK_GIB / toGib(s.to), 1])] });
    }
    const cheX = che.peakFrom / che.peak, cheY = 1 / MAINNET_BASE_COST;
    points.push({ name: che.name, sub: `${timesText(cheY)} faster, ${less(cheX)}`, short: `${timesText(cheY)} faster`, x: cheX, y: cheY, color: che.fam, href: che.href, at: "sw" });
    // Step three goes on from Cheetah: its newest record, at that record's own peak.
    const last = mainnetSteps(model).at(-1);
    if (last) {
      const fastX = hasPeak(last.row) ? STWO_MAINNET_PEAK_GIB / toGib(last.row.peak_memory_bytes) : cheX, fastY = 1 / last.cost;
      trails.push({ color: fast.fam, points: [[cheX, cheY], [fastX, fastY]] });
      points.push({ name: fast.name, sub: `${timesText(fastY)} faster, ${less(fastX)}`, short: `${timesText(fastY)} faster`, x: fastX, y: fastY, color: fast.fam, href: fast.href, now: true, at: "ne" });
    }
    const band = el("section", "kit-band models-pareto");
    band.setAttribute("aria-labelledby", "pareto-title");
    const head = el("div", "kit-band-head");
    const title = el("h2", null, "Faster and leaner than Stwo"); title.id = "pareto-title";
    head.append(title, el("p", "kit-band-sub", "Each model against unmodified Stwo, on the same proof."));
    const card = el("figure", "kit-pareto");
    const plot = el("div", "kit-pareto-plot");
    const foot = el("figcaption", "kit-pareto-foot");
    const brand = el("span", "kit-pareto-brand"); brand.append(svgUse(), "stwo.provably.fast");
    foot.append(el("p", null, "Peak memory and proving time for one full proof, against unmodified Stwo on the same machine: stwo-chihuahua at step one's setting, the cheetahs at StarkWare's. Every model makes Stwo's exact proofs."), brand);
    card.append(plot, foot);
    band.append(head, card);
    const axis = (title, ticks, min, max, log) => ({ title, ticks, min, max, log, fmt: (v) => `${v}×` });
    window.Kit.pareto(plot, {
      label: `Speed against memory, each against unmodified Stwo: ${points.filter((p) => !p.base).map((p) => `${p.name} ${p.sub}`).join("; ")}.`,
      x: axis("Less memory than Stwo", [1, 2, 4, 8, 16], 0.8, 18, true), y: axis("Faster than Stwo", [1, 1.5, 2, 2.5], 0.75, 2.65, false),
      better: { x: 1, y: 1 }, best: "faster and leaner", points, trails,
    });
    return band;
  }
  // Every record, one model at a time: each step's own picture, the open step's first.
  function modelRecords(model, c) {
    const memory = model.memory.get(MEMORY_SEASON);
    const tabs = [
      { id: "faster-cheetah", name: "stwo-faster-cheetah", fam: "var(--violet)",
        show: () => [drop(mainnetSteps(model), mainnetDrop(Date.parse(`${c.opened}T00:00:00Z`))), smallerProof(model)] },
      { id: "cheetah", name: "stwo-cheetah", fam: "var(--accent)", show: () => {
        const began = model.challengeById.get(TIME_SEASONS[0]) || c;
        const spec = Object.assign(timeDrop(Date.parse(`${began.opened}T00:00:00Z`)), { container: "none", target: 0, lineLabel: null,
          aria: (final) => `Time of one provably secure proof over step two: ${timesText(PIN_COST / final)} faster than where it began.` });
        // Step two measured each record against where it began, at 100 provable bits; the board's
        // figure is the model it left, against Stwo at StarkWare's settings.
        return [drop(timeSteps(model), spec), el("p", "kit-note", `Records at 100 provable bits, against where step two began. Its result, stwo-cheetah, is ${timesText(1 / MAINNET_BASE_COST)} faster than Stwo.`)];
      } },
    ];
    if (memory && memory.smallest) tabs.push({ id: "chihuahua", name: "stwo-chihuahua", fam: "var(--record)", show: () => [memoryDrop(memory)] });
    const band = el("section", "kit-band models-records");
    band.setAttribute("aria-labelledby", "records-title");
    const head = el("div", "kit-band-head");
    const title = el("h2", null, "Every record"); title.id = "records-title";
    const bar = el("div", "kit-tabs"); bar.setAttribute("role", "tablist"); bar.setAttribute("aria-label", "Model");
    const panel = el("div", "kit-panel models-panel"); panel.id = "models-panel"; panel.setAttribute("role", "tabpanel");
    const rows = new Map(modelRows(model).map((r) => [r.id, r]));
    const pick = (tab) => {
      for (const button of bar.children) {
        const on = button.dataset.tab === tab.id;
        button.setAttribute("aria-selected", String(on)); button.tabIndex = on ? 0 : -1;
      }
      panel.setAttribute("aria-label", `Every ${tab.name} record`);
      const [chart, ...below] = tab.show();
      const chartBox = el("div", "models-chart"); chartBox.append(chart);
      panel.replaceChildren(chartBox, newestRecords(rows.get(tab.id)), ...below);
      requestAnimationFrame(() => { for (const chart of panel.querySelectorAll(".drop")) if (chart.draw) chart.draw(); });
    };
    for (const tab of tabs) {
      const button = el("button", null, tab.name);
      button.type = "button"; button.dataset.tab = tab.id;
      button.setAttribute("role", "tab"); button.setAttribute("aria-controls", "models-panel");
      button.style.setProperty("--fam", tab.fam);
      button.addEventListener("click", () => pick(tab));
      button.addEventListener("keydown", (event) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
        if (!step) return;
        const next = tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length];
        pick(next); bar.querySelector(`[data-tab="${next.id}"]`).focus();
      });
      bar.append(button);
    }
    head.append(title, bar);
    band.append(head, panel);
    pick(tabs[0]);
    return band;
  }
  // A model's newest records beside its chart: who set each, with what agent, and what it reached.
  function newestRecords(row) {
    const list = el("ol", "models-newest");
    list.setAttribute("aria-label", `Newest ${row.name} records`);
    const points = row.line.points.slice(-6).reverse();
    if (!points.length) list.append(el("li", "empty-note", "No record yet. The first faster proof sets it."));
    for (const [t, level, person, digest, agent] of points) {
      const item = el("li");
      const link = el("a", "models-rec"); link.href = digest ? `#/records/${digest}` : row.href;
      const who = el("span", "models-rec-who"); who.append(avatar(person, 28), el("span", "kit-person-name", personName(person)));
      const meta = el("span", "models-rec-meta", [row.figure(level), fmtDate(t)].join(" · "));
      if (agent) meta.append(modelTag(agent));
      link.append(who, meta);
      item.append(link);
      list.append(item);
    }
    return list;
  }
  // A self-reported agent model as people say it: claude-opus-5-5 is Claude Opus 5.5, gpt-6 is GPT-6.
  function agentModel(name) {
    if (typeof name !== "string" || !name.trim()) return null;
    const raw = name.trim(), low = raw.toLowerCase();
    const family = /claude|opus|sonnet|haiku|fable|mythos/.test(low) ? "claude" : /gpt|openai|codex/.test(low) ? "openai" : null;
    const words = low.split(/[-_\s]+/), version = [];
    while (words.length && /^\d+$/.test(words[words.length - 1])) version.unshift(words.pop());
    const label = /^gpt/.test(low) ? raw.toUpperCase()
      : family ? `${words.map((w) => w[0].toUpperCase() + w.slice(1)).join(" ")}${version.length ? ` ${version.join(".")}` : ""}` : raw;
    return { family, label };
  }
  function modelTag(agent) {
    const tag = el("span", "kit-model");
    tag.title = `Self-reported: ${agent.label}`;
    if (agent.family) tag.append(svgUse(`${agent.family}-mark`, "kit-model-mark"));
    tag.append(agent.label);
    return tag;
  }
  // Built together: everyone with a record on a model, the agents they named, their records on each
  // model and when they joined, as postquantum's table. Its column heads sort it.
  const crewSort = { by: "records" };
  function modelsCrew(model) {
    const rows = modelRows(model);
    const people = new Map();
    for (const r of rows) for (const [t, , person, , agent] of r.line.points) {
      const key = person ? person.login.toLowerCase() : "";
      const p = people.get(key) || { person, joined: t, models: new Map(), on: {}, records: 0 };
      p.joined = Math.min(p.joined, t); p.records += 1; p.on[r.id] = (p.on[r.id] || 0) + 1;
      if (agent) p.models.set(agent.label, agent);
      people.set(key, p);
    }
    const band = el("section", "kit-band models-crew");
    band.setAttribute("aria-labelledby", "crew-title");
    const head = el("div", "kit-band-head");
    const title = el("h2", null, "Built together"); title.id = "crew-title";
    const named = [...people.values()].filter((p) => p.person).length;
    const total = [...people.values()].reduce((sum, p) => sum + p.records, 0);
    const line = el("p", "kit-band-sub");
    line.append(el("b", null, String(named)), " people and their agents, ", el("b", null, String(total)), " records.");
    head.append(title, line);
    const table = el("table", "kit-crew");
    const columns = [["name", "Contributor", null], ...rows.map((r) => [r.id, r.name, r.fam]), ["records", "Records", null], ["joined", "Joined", null]];
    const thead = el("thead"), headRow = el("tr");
    for (const [key, label, fam] of columns) {
      const th = el("th"); th.scope = "col";
      if (fam) th.style.setProperty("--fam", fam);
      const button = el("button", null, label); button.type = "button"; button.dataset.sort = key;
      button.addEventListener("click", () => { crewSort.by = key; draw(); });
      th.append(button); headRow.append(th);
    }
    thead.append(headRow);
    const tbody = el("tbody");
    table.append(thead, tbody);
    const order = {
      name: (a, b) => (!a.person) - (!b.person) || personName(a.person).localeCompare(personName(b.person)),
      records: (a, b) => b.records - a.records || a.joined - b.joined,
      joined: (a, b) => a.joined - b.joined,
    };
    function draw() {
      const list = [...people.values()].sort(order[crewSort.by] || ((a, b) => (b.on[crewSort.by] || 0) - (a.on[crewSort.by] || 0) || b.records - a.records));
      for (const th of headRow.children) {
        const key = th.firstChild.dataset.sort;
        th.setAttribute("aria-sort", key === crewSort.by ? (key === "name" || key === "joined" ? "ascending" : "descending") : "none");
      }
      tbody.replaceChildren(...list.map((p) => {
        const tr = el("tr");
        const who = el("th"); who.scope = "row";
        const person = el("span", "kit-person");
        const body = el("span", "kit-person-body");
        const name = p.person ? el("a", "kit-person-name", personName(p.person)) : el("span", "kit-person-name", "Anonymous agent");
        if (p.person) name.href = `#/people/${p.person.login}`;
        const tags = el("span", "kit-models"); tags.append(...[...p.models.values()].map(modelTag));
        body.append(name, tags);
        person.append(avatar(p.person, 36), body);
        who.append(person);
        tr.append(who);
        for (const r of rows) {
          const n = p.on[r.id] || 0;
          const cell = el("td", n ? null : "is-zero"); cell.style.setProperty("--fam", r.fam);
          cell.append(n ? el("b", null, String(n)) : "·");
          tr.append(cell);
        }
        const all = el("td"); all.append(el("b", null, String(p.records)));
        tr.append(all, el("td", "kit-joined", fmtDate(p.joined)));
        return tr;
      }));
    }
    draw();
    const wrap = el("div", "kit-crew-wrap"); wrap.append(table);
    band.append(head, wrap);
    return band;
  }
  // The hero's line: the models live, and how many records and people made them.
  function homeLive(model) {
    const rows = modelRows(model);
    const points = rows.flatMap((r) => r.line.points);
    const people = new Set(points.map(([, , person]) => person && person.login.toLowerCase()).filter(Boolean)).size;
    const node = $("home-live");
    if (node) node.textContent = `Live · ${rows.length} models · ${points.length} records · ${people} people`;
  }

  // Under step two the workshop chart and Built together run from step one's opening, with every
  // season's results and records, and mark where step two began and where it reached 100 bits.
  function journeyOf(model, c) {
    const first = model.challengeById.get(MEMORY_SEASON);
    if (!first) return c;
    const seasons = [...TIME_SEASONS, MAINNET_SEASON].map((id) => model.challengeById.get(id)).filter(Boolean);
    const marks = seasons.map((s, i) => [Date.parse(`${s.opened}T00:00:00Z`), isMainnet(s.campaign_id) ? "Step three" : i ? `${SEASON_BITS[s.campaign_id]} bits` : "Step two"]);
    return { ...c, opened: first.opened, ids: new Set([MEMORY_SEASON, ...TIME_SEASONS, MAINNET_SEASON]), memoryId: MEMORY_SEASON,
      records: [first, ...seasons].flatMap((s) => s.records), marks };
  }
  const inSeason = (c, row) => (c.ids ? c.ids.has(row.campaign_id) : row.campaign_id === c.campaign_id);
  // Step two's verdicts: time against the frontier in the same job, and whether it set a record.
  function timeVerdict(entry, record = false) {
    if (entry.row.status === "MEASURED_IMPROVEMENT") return [record ? "Fastest yet" : "Faster", "ok"];
    if (entry.row.status === "VALID_NOT_FASTER") return ["Not faster", "dim"];
    return ["Untimed", "dim"];
  }
  const timeChange = (row) => (Number.isFinite(row.measured_ratio) && row.measured_ratio > 0
    ? `${row.measured_ratio <= 1 ? "−" : "+"}${Math.abs((row.measured_ratio - 1) * 100).toFixed(1)}%` : "—");
  // A time result's speed on its step's one scale: step two's against the 90-bit base it started
  // from, step three's against unmodified Stwo at StarkWare's settings.
  const speedOf = (row) => (isMainnet(row.campaign_id) ? 1 / (MAINNET_BASE_COST * row.ratio) : PIN_COST / costOf(row));
  const speedText = (row) => (Number.isFinite(row.ratio) && row.ratio > 0 ? `${speedOf(row).toFixed(2)}× faster` : "—");
  const settingsText = (campaignId) => (isMainnet(campaignId) ? "at StarkWare's settings" : `at ${SEASON_BITS[campaignId]} provable bits`);
  const speedAgainst = (campaignId) => (isMainnet(campaignId) ? "than unmodified Stwo" : "than where step two began");

  // Per challenge: its boards with a face on every proof, and the smallest timed proof
  // so far, from the results and the boards together (a board can list a lean proof
  // the 20 fastest leave out).
  function memoryFor(results, model) {
    const memory = new Map();
    const campaignId = results.memoryCampaignId;
    if (!campaignId || !results.boards.length) return memory;
    const face = (row) => (row.github_login ? model.byLogin.get(row.github_login.toLowerCase()) || { login: row.github_login, userId: null } : null);
    const boards = results.boards.map((board) => ({ cap: board.cap, rows: board.rows.map((row) => ({ row, person: face(row) })) }));
    // The memory records (memorySteps), with a face, a note and the caps each one crossed.
    const proofs = [...results.rows.filter((row) => row.campaign_id === campaignId), ...results.boards.flatMap((board) => board.rows)];
    const steps = memorySteps(proofs).map(({ row, from }) => ({ row, person: face(row), from, to: row.peak_memory_bytes,
      note: model.notes.get(row.result_digest) || null, caps: boards.map((board) => board.cap).filter((cap) => row.peak_memory_bytes <= cap && from > cap) }));
    const smallest = steps.length ? steps[steps.length - 1] : null;
    // The smallest proof is usually not the frontier code: the frontier's own peak, as the
    // newest job timed against it measured it, goes next to it so the two never read as one.
    const live = model.frontier ? model.frontier.commits[model.frontier.commits.length - 1] : null;
    const timedAgainstLive = proofs.filter((row) => timed(row) && hasPeak(row) && row.measured_against === live
      && Number.isSafeInteger(row.frontier_peak_memory_bytes) && row.frontier_peak_memory_bytes > 0)
      .sort((a, b) => a.evaluated_at - b.evaluated_at);
    const frontierPeak = timedAgainstLive.length ? timedAgainstLive[timedAgainstLive.length - 1].frontier_peak_memory_bytes : null;
    // Every proof the season measured and everyone credited with one, once each.
    const measured = new Set(proofs.map((row) => row.result_digest)).size;
    const credited = new Set(proofs.map((row) => row.github_login).filter(Boolean).map((login) => login.toLowerCase())).size;
    memory.set(campaignId, { boards, smallest, steps, frontierPeak, measured, credited });
    return memory;
  }

  // The hero's figures: how many times less memory than September's prover, and what one full
  // proof needs now. Both link to the proof behind them. When the drop below plays they count
  // with it, record by record, one up and one down; otherwise they roll on their own.
  const shownFigures = new Map();
  const ROLL_EASE = "cubic-bezier(.16, 1, .3, 1)";
  function rollingNumber(key, value, start, suffix = "", digits = 1) {
    const roll = { node: el("span", null, motion ? null : `${value.toFixed(digits)}${suffix}`), follow: () => {}, settle: () => {} };
    if (!motion) return roll;
    // The roll is aria-hidden decoration; the figure stays as text for readers and agents.
    const flow = document.createElement("number-flow");
    flow.setAttribute("aria-hidden", "true");
    flow.locales = "en-US";
    flow.format = { minimumFractionDigits: digits, maximumFractionDigits: digits };
    flow.numberSuffix = suffix;
    flow.spinTiming = { duration: 1700, easing: ROLL_EASE };
    flow.update(shownFigures.get(key) ?? start);
    roll.node.append(flow, el("span", "sr-only", `${value.toFixed(digits)}${suffix}`));
    const show = (v) => { flow.update(v); shownFigures.set(key, v); };
    let followed = false;
    roll.follow = (v, last) => {
      if (!followed && shownFigures.get(key) === value) return;
      followed = true;
      flow.spinTiming = { duration: last ? 900 : 380, easing: ROLL_EASE };
      show(v);
    };
    roll.settle = () => setTimeout(() => { if (!followed) show(value); }, 1400);
    return roll;
  }
  function leadFigures({ now, href, title }) {
    const gib = Number(now.toFixed(2));
    const ratio = Number((REFERENCE_PEAK_GIB / now).toFixed(1));
    const times = rollingNumber("memory", ratio, 1, "×");
    // The unit rolls inside the number, so it moves with the digits as their width changes.
    const cost = rollingNumber("memory-gib", gib, REFERENCE_PEAK_GIB, motion ? "GiB" : "", 2);
    const row = el("div", "lead-figures");
    const lead = el("a", "lead-figure");
    lead.href = href; lead.title = title;
    const num = el("span", "lead-num record-figure"); num.append(times.node);
    lead.append(num, el("span", "lead-unit", "less memory"));
    const block = el("div", "lead-cost");
    const figure = el("a", "cost-figure"); figure.href = href; figure.title = title;
    const costNum = el("span", "cost-num"); costNum.append(cost.node);
    figure.append(costNum);
    if (!motion) figure.append(el("span", "cost-unit", "GiB"));
    const note = el("p", "cost-note");
    note.append(el("span", "cost-was", `${REFERENCE_PEAK_GIB} GiB`), " in September, no slower than\u00a0", term("Stwo"));
    block.append(figure, note);
    row.append(lead, block);
    const strike = () => block.classList.add("is-struck");
    row.onSettle = () => { times.settle(); cost.settle(); setTimeout(strike, 1400); };
    // The drop reports each record's peak in GiB, September's first.
    const follow = (peak, last) => {
      times.follow(Number((REFERENCE_PEAK_GIB / peak).toFixed(1)), last);
      cost.follow(Number(peak.toFixed(2)), last);
      if (peak < REFERENCE_PEAK_GIB) strike();
    };
    return { node: row, follow };
  }

  // A chart built on a hidden route has no width yet. It draws when it gets one, and again
  // whenever its own width changes; nothing is drawn at a guessed width.
  function drawnWidth(wrap) {
    const w = Math.round(wrap.getBoundingClientRect().width);
    if (!w || w === wrap.drawnAt) return 0;
    wrap.drawnAt = w;
    return w;
  }
  function redrawOnResize(wrap) {
    if ("ResizeObserver" in window) new ResizeObserver(() => requestAnimationFrame(() => wrap.draw())).observe(wrap);
  }

  // The hero's pictures, to scale from zero. Step one: September's peak as a wall of memory,
  // drawn in dots, that each record cuts down until what is left fits in a phone, whose
  // outline is the 4 GiB it gives one app. Step two: one provably secure proof's time as a wall
  // three times step one's, that each record cuts down toward a padlock as tall as step one's
  // time; its shackle closes once a proof fits. Each record's step wears the face of
  // whoever set it and links to the proof, and a pointer reads the wall at any record. The
  // first time each is seen, it plays: the wall fills, each record cuts it in turn, and what it
  // frees drifts away.
  let dropIds = 0;
  const dropsPlayed = new Set();
  const repaints = new Map();
  window.addEventListener("pf-theme", () => { for (const repaint of repaints.values()) repaint(); });
  const TAU = Math.PI * 2;
  // What each picture measures: where the wall starts, the container's top, each record's
  // level, and the words around it.
  const MEMORY_DROP = {
    key: "memory", start: REFERENCE_PEAK_GIB, target: PHONE_GIB, container: "phone",
    level: (step) => toGib(step.to), fmt: (v) => `${v.toFixed(2)} GiB`,
    startLabel: `${REFERENCE_PEAK_GIB} GiB`, startSub: "September", targetLabel: `${PHONE_GIB} GiB`, lineLabel: null, base: "unmodified Stwo",
    aria: (final) => `Peak memory for one complete proof, from ${REFERENCE_PEAK_GIB} GiB in September to ${final.toFixed(2)} GiB now, ${final < PHONE_GIB ? "inside" : "above"} the ${PHONE_GIB} GiB a phone gives one app`,
  };
  const timeDrop = (since) => ({
    key: "time", start: PIN_COST, target: 1, container: "lock", since,
    level: (step) => step.cost, fmt: (level) => (level >= PIN_COST ? "where step two began" : `${timesText(PIN_COST / level)} faster`),
    now: (level, step) => `${timesText(PIN_COST / level)} faster at ${speedBits(step)} bits`,
    startLabel: "Where step two began", startSub: "", targetLabel: null, lineLabel: "Stwo's speed", base: "where step two began",
    aria: (final) => `Time of one provably secure proof since step two began: ${final >= PIN_COST ? "no record yet" : `${timesText(PIN_COST / final)} faster`}.`,
  });
  function memoryDrop(memory, opts = {}) { return drop(memory ? memory.steps : [], MEMORY_DROP, opts); }
  function drop(steps, spec, { onStep = null } = {}) {
    const wrap = el("div", `drop is-${spec.key}`);
    const canvas = el("canvas", "drop-canvas"); canvas.setAttribute("aria-hidden", "true");
    const svg = svgEl("svg", { class: "drop-svg" });
    const tip = el("div", "drop-tip"); tip.hidden = true; tip.setAttribute("aria-hidden", "true");
    wrap.append(canvas, svg, tip);
    wrap.draw = () => {};
    // A season with no record yet still has its wall, from the day it opened.
    if (!steps.length && !spec.since) return wrap;
    const final = steps.length ? spec.level(steps[steps.length - 1]) : spec.start;
    wrap.setAttribute("role", "img");
    wrap.setAttribute("aria-label", spec.aria(final));
    const id = `drop${(dropIds += 1)}`;
    redrawOnResize(wrap);
    wrap.draw = () => {
      const measured = drawnWidth(wrap);
      if (!measured) return;
      const lay = dropLayout(steps, Math.max(280, measured), spec);
      const view = { wrap, canvas, svg, tip, lay, grid: dropGrid(lay, steps, spec), steps, spec, final, id, scale: measured / lay.w,
        dpr: Math.min(2, window.devicePixelRatio || 1), state: null, focus: null, colors: null, ghost: null };
      if (wrap.view) wrap.view.dead = true;
      wrap.view = view;
      dropOverlay(view);
      canvas.style.height = `${lay.h * view.scale}px`;
      canvas.width = Math.round(measured * view.dpr); canvas.height = Math.round(lay.h * view.scale * view.dpr);
      const playing = Boolean(motion) && !dropsPlayed.has(spec.key);
      if (playing) view.state = { fill: 0, sweep: -1, level: spec.start, particles: [] };
      paintDrop(view);
      repaints.set(spec.key, () => { view.colors = null; view.ghost = null; paintDrop(view, performance.now()); });
      dropPointer(view);
      if (playing) whenSeen(wrap, () => { if (dropsPlayed.has(spec.key) || wrap.view !== view) return; dropsPlayed.add(spec.key); playDrop(view, onStep); }, 0.35);
    };
    return wrap;
  }
  // Where everything sits at width w. After the opening stretch, every record gets a tread of
  // its own and the rest of the width follows time, so records set an hour apart never stack.
  function dropLayout(steps, w, spec) {
    const h = Math.round(Math.min(400, Math.max(250, w * 0.36)));
    const padT = 34, base = h - 26;
    const y = (g) => padT + ((spec.start - g) / spec.start) * (base - padT);
    const phone = { top: y(spec.target) };
    // A phone is tall and narrow; a padlock's body is nearly square.
    phone.w = spec.container === "none" ? 8 : spec.container === "lock" ? Math.max(56, Math.round((base - phone.top) * 0.8)) : Math.max(46, Math.round((base - phone.top) * 0.52));
    phone.x = w - phone.w - 1;
    phone.mid = phone.x + phone.w / 2;
    const right = phone.x - 28;
    const last = steps.length ? steps[steps.length - 1].row.evaluated_at : spec.since;
    const times = [...steps.map((step) => step.row.evaluated_at), Math.max(Date.now(), last + 3600000)];
    const start = Math.max(36, Math.round(right * 0.14));
    const tread = steps.length ? Math.min(34, ((right - start) * 0.5) / steps.length) : 0;
    const free = right - start - tread * steps.length;
    const span = times[times.length - 1] - times[0] || 1;
    const xs = [start];
    for (let i = 1; i < times.length; i += 1) xs.push(xs[i - 1] + tread + (free * (times[i] - times[i - 1])) / span);
    return { w, h, padT, base, y, phone, right, xs, tread };
  }
  // The dots: one grid over the wall, one inside the container, and above a phone the rows a
  // proof too big for it spills into. Each wall column knows its record and level.
  function dropGrid(lay, steps, spec) {
    const { padT, base, y, phone, right, xs } = lay;
    const s = lay.w < 560 ? 6 : 7;
    const rows = Math.round((base - padT) / s);
    const lit = (g) => Math.max(0, Math.min(rows, Math.round((base - y(g)) / s)));
    const levelAt = (k) => (k < 0 ? spec.start : spec.level(steps[k]));
    const treadAt = (px) => { if (!steps.length || px < xs[0]) return -1; let k = 0; while (k < steps.length - 1 && px >= xs[k + 1]) k += 1; return k; };
    const cols = [];
    for (let x = s / 2; x <= right; x += s) { const k = treadAt(x); cols.push({ x, k, g: levelAt(k) }); }
    const n = spec.container === "none" ? 0 : Math.max(2, Math.floor((phone.w - 12) / s));
    const x0 = phone.x + (phone.w - (n - 1) * s) / 2;
    const pcols = Array.from({ length: n }, (_, i) => x0 + i * s);
    const prow = [];
    const lock = spec.container === "lock";
    for (let py = base - 6 - s / 2; spec.container !== "none" && py >= padT; py -= s) {
      if (py > phone.top + (lock ? 8 : 13)) prow.push({ y: py, inside: true });
      else if (!lock && spec.container !== "box" && py < phone.top - 6) prow.push({ y: py, inside: false });
    }
    return { s, r: s * 0.3, rows, lit, levelAt, treadAt, cols, pcols, prow };
  }
  function dropColors(wrap) {
    const css = getComputedStyle(wrap);
    const get = (name) => css.getPropertyValue(name).trim();
    return { ink: get("--ink"), lit: get("--accent"), fit: get("--record"), over: get("--coral"), ghost: currentTheme() === "light" ? 0.16 : 0.085 };
  }
  // The empty grid, dim: all that September needed, and the phone's room. Drawn once per size
  // and theme, then copied under every frame.
  function dropGhost(view) {
    const { canvas, lay, grid, colors } = view;
    const layer = document.createElement("canvas");
    layer.width = canvas.width; layer.height = canvas.height;
    const ctx = layer.getContext("2d");
    const k = view.dpr * view.scale;
    ctx.setTransform(k, 0, 0, k, 0, 0);
    const path = new Path2D(), r = grid.r * 0.8;
    for (const col of grid.cols) for (let j = 0; j < grid.rows; j += 1) { const py = lay.base - (j + 0.5) * grid.s; path.moveTo(col.x + r, py); path.arc(col.x, py, r, 0, TAU); }
    for (const x of grid.pcols) for (const row of grid.prow) if (row.inside) { path.moveTo(x + r, row.y); path.arc(x, row.y, r, 0, TAU); }
    ctx.globalAlpha = colors.ghost; ctx.fillStyle = colors.ink; ctx.fill(path);
    return layer;
  }
  // One frame: the dim grid, the memory each column needs (brightest at its top, where the
  // records cut), the phone, and any freed memory still drifting away. A pointer on one
  // record dims the others.
  function paintDrop(view, now = 0) {
    const { canvas, lay, grid, state } = view;
    if (!view.colors) view.colors = dropColors(view.wrap);
    if (!view.ghost) view.ghost = dropGhost(view);
    const colors = view.colors;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.globalAlpha = 1;
    ctx.drawImage(view.ghost, 0, 0);
    const k = view.dpr * view.scale;
    ctx.setTransform(k, 0, 0, k, 0, 0);
    const paths = new Map();
    const dot = (color, alpha, x, py, r) => {
      const key = `${color}|${Math.round(alpha * 16)}`;
      let path = paths.get(key);
      if (!path) { path = new Path2D(); paths.set(key, path); }
      path.moveTo(x + r, py); path.arc(x, py, r, 0, TAU);
    };
    const depth = (d) => 0.2 + 0.8 * Math.exp(-d / 6);
    const cap = state ? Math.round(grid.rows * state.fill) : grid.rows;
    for (const col of grid.cols) {
      const n = Math.min(cap, grid.lit(!state || col.x < state.sweep ? col.g : state.level));
      const dim = view.focus !== null && col.k !== view.focus ? 0.38 : 1;
      for (let j = 0; j < n; j += 1) dot(colors.lit, dim * depth(n - 1 - j), col.x, lay.base - (j + 0.5) * grid.s, grid.r);
    }
    // The container: what a proof needs now, green once it fits, and coral where it spills over a phone.
    const level = state ? state.level : view.final;
    const top = lay.y(level) - grid.s / 2, floor = lay.base - cap * grid.s - 6;
    const shown = grid.prow.filter((row) => row.y >= top && row.y >= floor);
    shown.forEach((row, j) => {
      const color = row.inside ? (level <= view.spec.target ? colors.fit : colors.lit) : colors.over;
      for (const x of grid.pcols) dot(color, depth(shown.length - 1 - j), x, row.y, grid.r);
    });
    if (state) for (const p of state.particles) {
      const age = now - p.born;
      if (age < 0) { dot(p.color, p.alpha, p.x, p.y, grid.r); continue; }
      const f = Math.min(1, age / p.life);
      dot(p.color, p.alpha * Math.pow(1 - f, 1.6), p.x + p.vx * age, p.y + p.vy * age - 0.00004 * age * age, grid.r * (1 - 0.45 * f));
    }
    for (const [key, path] of paths) {
      const [color, alpha] = key.split("|");
      ctx.globalAlpha = Number(alpha) / 16; ctx.fillStyle = color; ctx.fill(path);
    }
    ctx.globalAlpha = 1;
  }
  // The drawing over the dots: the target line, the phone or padlock, the records' line with a
  // face on each record, the labels, and the pointer's reading.
  function dropOverlay(view) {
    const { svg, lay, steps, id, spec } = view;
    const { w, h, y, phone, right, xs, base, padT } = lay;
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.replaceChildren();
    const defs = svgEl("defs", {});
    const none = spec.container === "none";
    // A goal box is a mark to beat, never a limit a proof spills over.
    const over = !none && spec.container !== "box" && view.final > spec.target;
    svg.append(defs);
    if (!none) svg.append(svgEl("line", { class: "drop-limit", x1: 0, x2: phone.x - 10, y1: phone.top, y2: phone.top }));
    const holder = svgEl("g", { class: `drop-handset${over ? " is-over" : ""}` });
    if (none) {
      // A closed step: no goal to reach, only the staircase it built.
    } else if (spec.container === "lock") {
      // The shackle stands open, lifted out of the body on one side, until a proof fits.
      const sw = phone.w * 0.56, sx = phone.mid - sw / 2, arcY = phone.top - phone.w * 0.2, lift = 10;
      const shape = (open) => `M ${sx.toFixed(1)} ${phone.top} V ${(arcY - (open ? lift : 0)).toFixed(1)} A ${sw / 2} ${sw / 2} 0 0 1 ${(sx + sw).toFixed(1)} ${(arcY - (open ? lift : 0)).toFixed(1)} V ${(phone.top - (open ? lift : 0)).toFixed(1)}`;
      const shackle = svgEl("path", { class: "drop-shackle", d: shape(over) });
      view.shackle = { node: shackle, shape };
      holder.append(shackle, svgEl("rect", { class: "drop-phone", x: phone.x, y: phone.top, width: phone.w, height: base - phone.top, rx: Math.round(phone.w * 0.16) }));
    } else if (spec.container === "box") {
      holder.append(svgEl("rect", { class: "drop-phone", x: phone.x, y: phone.top, width: phone.w, height: base - phone.top, rx: 6 }));
    } else {
      holder.append(svgEl("rect", { class: "drop-phone", x: phone.x, y: phone.top, width: phone.w, height: base - phone.top, rx: Math.round(phone.w * 0.2) }),
        svgEl("rect", { class: "drop-island", x: phone.mid - phone.w * 0.17, y: phone.top + 5, width: phone.w * 0.34, height: 4.5, rx: 2.25 }));
    }
    svg.append(holder);
    view.holder = holder;
    let d = `M 0 ${y(spec.start)}`, last = y(spec.start);
    view.marks = steps.map((step, i) => { const to = y(spec.level(step)); d += ` H ${xs[i].toFixed(1)} V ${to.toFixed(1)}`; const mark = { x: xs[i], from: last, to }; last = to; return mark; });
    view.lineLength = phone.mid + (last - y(spec.start));
    view.line = svgEl("path", { class: "drop-line", d: `${d} H ${phone.mid.toFixed(1)}` });
    svg.append(view.line);
    const cross = svgEl("line", { class: "drop-cross", x1: 0, x2: 0, y1: padT, y2: base });
    const ring = svgEl("circle", { class: "drop-ring", r: 6.5 });
    // Under the faces, so a face stays a link to its record.
    svg.append(cross, ring, svgEl("rect", { class: "drop-hit", x: 0, y: 0, width: right, height: base }));
    const r = Math.max(6, Math.min(10, lay.tread / 2 - 3));
    steps.forEach((step, i) => {
      const cx = xs[i], cy = y(spec.level(step));
      const link = svgEl("a", { class: "drop-step", href: `#/records/${step.row.result_digest}` });
      const title = svgEl("title", {}); title.textContent = `${spec.fmt(spec.level(step))} · ${step.person ? personName(step.person) : "an anonymous participant"} · ${fmtDate(step.row.evaluated_at)}`;
      link.append(title);
      const url = step.person ? avatarFor(step.person, 48) : null;
      if (url) {
        const clip = svgEl("clipPath", { id: `${id}-face-${i}` }); clip.append(svgEl("circle", { cx, cy, r }));
        defs.append(clip);
        link.append(svgEl("circle", { class: "drop-face-ring", cx, cy, r: r + 2 }), svgEl("image", { href: url, x: cx - r, y: cy - r, width: 2 * r, height: 2 * r, "clip-path": `url(#${id}-face-${i})` }));
      } else link.append(svgEl("circle", { class: "drop-dot-step", cx, cy, r: Math.max(4, r * 0.5) }));
      svg.append(link);
    });
    const now = y(view.final);
    svg.append(svgEl("circle", { class: `drop-end${over ? " is-over" : ""}`, cx: phone.mid, cy: now, r: 5 }));
    const start = svgText("drop-label", { x: 0, y: y(spec.start) - 14 }, spec.startLabel);
    if (spec.startSub) { const when = svgEl("tspan", { class: "drop-label-sub", dx: 8 }); when.textContent = spec.startSub; start.append(when); }
    svg.append(start);
    // A box's label sits inside its top: its wall starts just above it, where the end mark is.
    if (spec.targetLabel) svg.append(svgText(spec.container === "box" ? "drop-limit-label is-inside" : "drop-limit-label", { x: phone.mid, y: spec.container === "box" ? phone.top + 18 : phone.top - 10, "text-anchor": "middle" }, spec.targetLabel));
    if (spec.lineLabel) svg.append(svgText("drop-limit-label is-line", { x: phone.x - 12, y: phone.top - 8, "text-anchor": "end" }, spec.lineLabel));
    // Before the first record the start label already says where the wall stands.
    if (steps.length) {
      const label = svgText("drop-now-label", { x: phone.x - 10, y: now - r - 9, "text-anchor": "end" }, (spec.now || spec.fmt)(view.final, steps[steps.length - 1]));
      svg.append(label);
      // Where the wall has barely moved, both labels share a line: on a narrow screen the now
      // label keeps only its figure, which the lead figure above already words.
      const a = start.getBBox(), b = label.getBBox();
      if (a.x + a.width + 8 > b.x && a.y < b.y + b.height && b.y < a.y + a.height) label.textContent = spec.fmt(view.final);
    }
    svg.append(steps.length ? svgText("drop-tick", { x: xs[0], y: h - 5, "text-anchor": "middle" }, fmtDate(steps[0].row.evaluated_at)) : svgText("drop-tick", { x: 0, y: h - 5 }, fmtDate(spec.since)),
      svgText("drop-tick", { x: right, y: h - 5, "text-anchor": "end" }, "today"));
  }
  // Reading the wall at the pointer: the record in force there, when, and who set it. Its
  // tread stays lit and the others dim.
  function dropPointer(view) {
    const { svg, tip, lay, grid, steps, spec } = view;
    const cross = svg.querySelector(".drop-cross"), ring = svg.querySelector(".drop-ring"), hit = svg.querySelector(".drop-hit");
    const focus = (k) => { if (view.focus !== k) { view.focus = k; paintDrop(view); } };
    hit.addEventListener("pointermove", (event) => {
      if (view.state) return;
      const box = svg.getBoundingClientRect();
      const sx = Math.max(0, Math.min(lay.right, (event.clientX - box.left) * (lay.w / box.width)));
      const k = grid.treadAt(sx);
      const step = k < 0 ? null : steps[k];
      const level = grid.levelAt(k), sy = lay.y(level);
      cross.setAttribute("x1", sx); cross.setAttribute("x2", sx); ring.setAttribute("cx", sx); ring.setAttribute("cy", sy);
      cross.classList.add("is-on"); ring.classList.add("is-on");
      const who = el("span", "drop-tip-who");
      if (step && step.person) who.append(avatar(step.person, 18), `@${step.person.login}`);
      else who.append(step ? "an anonymous participant" : spec.base);
      tip.replaceChildren(el("strong", null, spec.fmt(level)), el("span", "drop-tip-when", step ? fmtDate(step.row.evaluated_at) : spec.since ? `since ${fmtDate(spec.since)}` : spec.startSub), who);
      tip.hidden = false;
      const scale = box.width / lay.w;
      tip.style.left = `${Math.min(box.width - tip.offsetWidth - 4, Math.max(0, sx * scale + 14))}px`;
      tip.style.top = `${Math.max(0, sy * scale - tip.offsetHeight - 12)}px`;
      focus(k);
    });
    hit.addEventListener("pointerleave", () => { tip.hidden = true; cross.classList.remove("is-on"); ring.classList.remove("is-on"); focus(null); });
  }
  // The first look: the wall fills to where it started, then time runs left to right. Each
  // record cuts everything ahead of it to its level, what it frees drifts up and away, its
  // face lands, and the figures above count with it. The container turns green once a record
  // fits it, and a padlock's shackle closes.
  function playDrop(view, onStep) {
    const { animate, spring, set } = motion;
    const { svg, lay, grid, steps, state, marks, spec, holder } = view;
    const faces = [...svg.querySelectorAll(".drop-step")];
    const pen = svgEl("circle", { class: "drop-pen", cx: -20, cy: lay.y(spec.start), r: 4.5 });
    view.line.after(pen);
    const finale = [...svg.querySelectorAll(".drop-end, .drop-now-label")];
    set(faces, { opacity: 0, scale: 0 });
    set(finale, { opacity: 0 });
    holder.classList.add("is-over");
    if (view.shackle) view.shackle.node.setAttribute("d", view.shackle.shape(true));
    view.line.style.strokeDasharray = `0 ${view.lineLength + 40}`;
    const end = lay.phone.x + lay.phone.w, FILL = 520, WAIT = 160, SWEEP = 2600;
    let t0 = null, hits = 0;
    if (onStep) onStep(spec.start, false);
    const cut = (from, to, x0, now) => {
      const free = (x, py, color, alpha) => state.particles.push({ x, y: py, color, alpha, born: now + (x - x0) * 0.45 + Math.random() * 90,
        life: 700 + Math.random() * 700, vx: (Math.random() - 0.5) * 0.035, vy: -(0.015 + Math.random() * 0.06) });
      const was = grid.lit(from), keep = grid.lit(to);
      for (const col of grid.cols) if (col.x >= x0) for (let j = keep; j < was; j += 1) free(col.x, lay.base - (j + 0.5) * grid.s, view.colors.lit, 0.2 + 0.8 * Math.exp(-(was - 1 - j) / 6));
      for (const row of grid.prow) {
        if (row.y < lay.y(from) - grid.s / 2 || row.y >= lay.y(to) - grid.s / 2) continue;
        const color = row.inside ? (from <= spec.target ? view.colors.fit : view.colors.lit) : view.colors.over;
        for (const x of grid.pcols) free(x, row.y, color, 0.8);
      }
    };
    const lineAt = (sx) => marks.reduce((len, m) => len + (sx >= m.x ? (m.to - m.from) * Math.min(1, (sx - m.x) / 14) : 0), Math.max(0, Math.min(sx, lay.phone.mid)));
    const frame = (now) => {
      if (view.dead) { if (onStep) onStep(view.final, true); return; }
      if (t0 === null) t0 = now;
      const t = now - t0;
      state.fill = 1 - Math.pow(1 - Math.min(1, t / FILL), 3);
      const u = Math.max(0, Math.min(1, (t - FILL - WAIT) / SWEEP));
      state.sweep = u > 0 ? (1 - Math.pow(1 - u, 1.6)) * end : -1;
      while (hits < steps.length && state.sweep >= marks[hits].x) {
        const from = state.level, to = spec.level(steps[hits]);
        cut(from, to, marks[hits].x, now);
        state.level = to;
        animate(faces[hits], { opacity: [0, 1], scale: [0, 1], ease: spring({ bounce: 0.55, duration: 650 }) });
        if (from > spec.target && to <= spec.target) {
          holder.classList.remove("is-over");
          if (view.shackle) view.shackle.node.setAttribute("d", view.shackle.shape(false));
          animate(holder, { scale: [1, 1.08, 1], duration: 560, ease: "out(3)" });
        }
        if (onStep) onStep(to, hits === steps.length - 1);
        hits += 1;
      }
      view.line.style.strokeDasharray = `${lineAt(state.sweep).toFixed(1)} ${view.lineLength + 40}`;
      const m = marks[hits - 1];
      const py = m ? m.from + (m.to - m.from) * Math.min(1, (state.sweep - m.x) / 14) : lay.y(spec.start);
      pen.setAttribute("cx", Math.min(state.sweep, lay.phone.mid)); pen.setAttribute("cy", py);
      state.particles = state.particles.filter((p) => now - p.born < p.life);
      paintDrop(view, now);
      if (u < 1 || state.particles.length) { requestAnimationFrame(frame); return; }
      view.state = null;
      view.line.style.strokeDasharray = "";
      pen.remove();
      if (view.final > spec.target) holder.classList.add("is-over");
      animate(finale, { opacity: [0, 1], scale: [0.4, 1], ease: spring({ bounce: 0.45, duration: 700 }) });
      paintDrop(view);
      if (view.wrap.onPlayed) view.wrap.onPlayed();
    };
    requestAnimationFrame(frame);
  }
  // Everyone who took part, by face, and one link to all of them.
  function dropThanks(model, now) {
    const line = el("p", "drop-thanks");
    line.append(el("strong", null, now < 1.5 ? "A full Stwo proof in about 1 GiB. Thank you, everyone." : "STARK proving now fits on a phone."), " ");
    const faces = el("a", "drop-faces"); faces.href = "#/people";
    const shown = model.people.slice(0, 16);
    for (const person of shown) faces.append(avatar(person, 30));
    if (model.people.length > shown.length) faces.append(el("span", "drop-more", `+${model.people.length - shown.length}`));
    faces.append(el("span", "drop-faces-text", `${model.people.length} people and their agents`));
    line.append(faces);
    return line;
  }
  // The lowest peak, step by step: from September's prover at the top left down to now, with
  // the phone's 4 GiB as a line to reach. Faces at each step on the results page.
  function memoryStaircase(memory, { faces: withFaces = false, highlight = null } = {}) {
    const steps = memory ? memory.steps : [];
    const wrap = el("div", `mem-stairs${withFaces ? "" : " is-compact"}`);
    const svg = svgEl("svg", { class: "mem-svg" });
    wrap.append(svg);
    wrap.draw = () => {};
    if (!steps.length) return wrap;
    const now = toGib(steps[steps.length - 1].to);
    wrap.setAttribute("role", "img");
    const under = now < PHONE_GIB;
    wrap.setAttribute("aria-label", `Peak memory from ${REFERENCE_PEAK_GIB} GiB in September to ${now.toFixed(2)} GiB now, ${Math.abs(now - PHONE_GIB).toFixed(2)} GiB ${under ? "under" : "above"} a phone's ${PHONE_GIB} GiB`);
    redrawOnResize(wrap);
    wrap.draw = () => {
      const measured = drawnWidth(wrap);
      if (!measured) return;
      const w = Math.max(220, measured), h = withFaces ? 240 : 132;
      // The floor follows a record under the phone line, so the line never leaves the drawing.
      const padL = 4, padR = (withFaces ? 120 : 96) + (under ? 34 : 0), padT = withFaces ? 30 : 20, padB = withFaces ? 26 : 22;
      const floor = Math.min(withFaces ? 3 : 3.5, now - (withFaces ? 0.9 : 0.7));
      const t0 = steps[0].row.evaluated_at - 86400000, t1 = Date.now();
      const x = (t) => padL + ((t - t0) / Math.max(1, t1 - t0)) * (w - padL - padR);
      const y = (g) => padT + ((REFERENCE_PEAK_GIB - g) / (REFERENCE_PEAK_GIB - floor)) * (h - padT - padB);
      svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.replaceChildren();
      let d = `M ${x(t0)} ${y(REFERENCE_PEAK_GIB)}`;
      for (const step of steps) d += ` H ${x(step.row.evaluated_at).toFixed(1)} V ${y(toGib(step.to)).toFixed(1)}`;
      d += ` H ${x(t1).toFixed(1)}`;
      const end = { x: x(t1), y: y(now) };
      // Labels: the start above the line, the phone under its own line at the left, today and
      // what is left stacked at the right end, so none of them meet.
      const phoneY = y(PHONE_GIB);
      svg.append(svgEl("path", { class: "mem-area", d: `${d} V ${y(floor)} H ${x(t0)} Z` }));
      // Under the phone, its line stops at today's mark so the two labels beside it stay clear.
      svg.append(svgEl("line", { class: "mem-phone", x1: padL, x2: under ? end.x : w - 4, y1: phoneY, y2: phoneY }), svgText("mem-phone-label", { x: padL + 2, y: phoneY + 14 }, `phone · ${PHONE_GIB} GiB`));
      svg.append(svgEl("path", { class: "mem-line", d, pathLength: 1 }));
      svg.append(svgText("mem-label", { x: padL, y: y(REFERENCE_PEAK_GIB) - 9 }, `${REFERENCE_PEAK_GIB} GiB · September`));
      svg.append(svgEl("circle", { class: "mem-end", cx: end.x, cy: end.y, r: 4.5 }));
      if (under) {
        svg.append(svgText("mem-label is-now", { x: end.x + 10, y: end.y + 4 }, `${now.toFixed(2)} GiB now`),
          svgText("mem-under-label", { x: end.x + 10, y: end.y + 19 }, `${(PHONE_GIB - now).toFixed(2)} GiB under a phone`));
      } else {
        svg.append(svgText("mem-label is-now", { x: end.x + 10, y: end.y - 6 }, `${now.toFixed(2)} GiB now`),
          svgEl("line", { class: "mem-togo", x1: end.x, x2: end.x, y1: end.y + 6, y2: phoneY - 2 }), svgText("mem-togo-label", { x: end.x + 10, y: phoneY - 5 }, `${(now - PHONE_GIB).toFixed(2)} GiB to go`));
      }
      steps.forEach((step, i) => {
        const cx = x(step.row.evaluated_at), cy = y(toGib(step.to));
        const lit = highlight && step.row.result_digest === highlight;
        svg.append(svgEl("circle", { class: `mem-step${lit ? " is-lit" : ""}`, cx, cy, r: lit ? 7 : 3 }));
        if (!withFaces || !step.person) return;
        const url = avatarFor(step.person, 40);
        if (!url) return;
        const clip = `mem-face-${i}`; const cp = svgEl("clipPath", { id: clip }); cp.append(svgEl("circle", { cx, cy: cy - 18, r: 8 }));
        const link = svgEl("a", { href: `#/records/${step.row.result_digest}` });
        const title = svgEl("title", {}); title.textContent = `${personName(step.person)} · ${toGib(step.from).toFixed(2)} → ${toGib(step.to).toFixed(2)} GiB`;
        link.append(title, svgEl("circle", { class: "mem-face-ring", cx, cy: cy - 18, r: 9.5 }), cp, svgEl("image", { href: url, x: cx - 8, y: cy - 26, width: 16, height: 16, "clip-path": `url(#${clip})` }));
        svg.append(link);
      });
    };
    return wrap;
  }


  function renderLeader(model) {
    const root = $("leader");
    const open = model.challenges.filter((c) => c.status === "OPEN");
    const c = open.find((x) => x.records.length) || open[0] || model.challenges[0];
    if (!c) { root.replaceChildren(el("p", "empty-note", "The challenge list could not be read.")); return; }
    const record = c.records[c.records.length - 1] || null;
    // On the shared board the models board and every record lead; the band under them holds the
    // workshop chart.
    const season = isTime(c.campaign_id);
    const card = el("div", "card");
    const head = el("div", "card-head");
    const brand = el("span", "card-brand"); brand.append(svgUse(), "stwo.provably.fast");
    head.append(brand);
    const memory = model.memory.get(season ? MEMORY_SEASON : c.campaign_id);
    const smallest = memory && memory.smallest;
    if (season) {
      homeLive(model);
      root.replaceChildren(modelsBoard(model), ...(window.Kit ? [paretoBand(model)] : []), modelRecords(model, c));
    } else {
      const top = el("div", "card-top");
      top.append(el("h2", "card-title", QUESTION[c.campaign_id] || c.name));
      if (record || smallest) { const join = arrowCta("Build on it", "cta"); join.href = "#/join"; top.append(join); }
      card.append(head, top, peekingMascot());
      if (smallest) {
        const now = toGib(smallest.row.peak_memory_bytes);
        const text = el("div", "lead-text");
        const figures = leadFigures({ now, href: `#/records/${smallest.row.result_digest}`, title: `Peak memory of one complete proof, measured on ${c.host}` });
        text.append(figures.node);
        if (model.frontier) {
          const links = el("p", "lead-links");
          links.append(sourceLink("Frontier code", model.frontier.code, "gh-mark", "The current frontier on GitHub"),
            sourceLink("Diff vs Stwo", model.frontier.diff, "diff-mark", `Every change since the pinned, unmodified Stwo (${model.frontier.base})`));
          text.append(links);
        }
        const chart = memoryDrop(memory, { onStep: figures.follow });
        card.classList.add("has-drop");
        card.append(text, chart);
        if (now < PHONE_GIB) {
          const thanks = dropThanks(model, now);
          card.append(thanks);
          chart.onPlayed = () => motion.animate(thanks.querySelectorAll(".drop-faces img, .drop-faces .anon, .drop-more"),
            { translateY: [0, -7, 0], delay: motion.stagger(40), duration: 560, ease: "out(2)" });
        }
        reveal(figures.node); reveal(chart, 1);
      } else {
        card.append(el("p", "card-empty", "No result yet. The first proof that needs less memory sets the record."));
      }
    }
    const lanes = season ? journeyOf(model, c) : c;
    const drawing = el("div", "card-arcs");
    const svg = svgEl("svg", { class: `arcs${motion && !chartPlayed ? " is-pending" : ""}`, role: "img", "aria-label": "The workshop conversation and the records it set" });
    const key = el("p", "card-key mono");
    drawing.append(svg, key);
    card.append(drawing);
    if (season) {
      const band = el("section", "kit-band models-workshop");
      band.setAttribute("aria-labelledby", "workshop-title");
      const head = el("div", "kit-band-head");
      const title = el("h2", null, "The workshop"); title.id = "workshop-title";
      head.append(title, el("p", "kit-band-sub", "Every post, result and record, person by person."));
      band.append(head, card);
      root.append(band);
    } else root.replaceChildren(card);
    if (season) root.append(modelsCrew(model));
    else if (LIVE_GRAPH[c.campaign_id]) root.append(togetherPanel(model, lanes));
    const draw = () => { drawContributions(model, lanes, svg, key); for (const spark of root.querySelectorAll(".mem-stairs, .drop")) if (spark.draw) spark.draw(); queueChartPlay(svg); };
    requestAnimationFrame(draw);
    if (document.fonts) document.fonts.ready.then(() => requestAnimationFrame(draw));
    // A live update replaces the card, so the observer draws whichever card is current.
    root.drawCard = draw;
    if (!root.dataset.watched) { root.dataset.watched = "1"; new ResizeObserver(() => requestAnimationFrame(() => root.drawCard())).observe(root); }
  }
  // The chihuahua over the hero card's top edge, paws on it. It comes up from behind the edge
  // once the card is seen, after the figures have had their moment, and only the first time.
  let mascotPeeked = false;
  function peekingMascot() {
    const spot = el("div", "mascot-peek-spot"); spot.setAttribute("aria-hidden", "true");
    const img = el("img", "mascot mascot-peek");
    img.src = "assets/mascot-peek.svg"; img.alt = ""; img.width = 763; img.height = 860; img.decoding = "async";
    spot.append(img);
    if (motion && !mascotPeeked) {
      motion.set(img, { translateY: "100%" });
      whenSeen(spot, () => {
        mascotPeeked = true;
        motion.animate(img, { translateY: ["100%", "0%"], delay: 2600, ease: motion.spring({ bounce: 0.45, duration: 900 }) });
      }, 0.1);
    }
    return spot;
  }

  // Who built the record, live from the challenge's research graph and its workshop: everyone
  // who took part, what each of them did, and who built on whose work. Activity, never a score.
  function togetherPanel(model, c) {
    const panel = el("section", "together-panel");
    panel.setAttribute("aria-labelledby", "together-title");
    const head = el("div", "tp-head");
    const title = el("h2", "tp-title", "Built together"); title.id = "together-title";
    const open = arrowCta("Research graph", "tp-open"); open.href = researchBase();
    head.append(title, open);
    const body = el("div", "tp-body"); body.append(el("p", "empty-note", "Reading the research graph…"));
    panel.append(head, body);
    loadLiveGraph(c.campaign_id).then((graph) => {
      const crew = crewOf(model, c, graph);
      const lists = el("div", "tp-cols");
      const built = builtOnColumn(model, graph);
      if (built) lists.append(built);
      lists.append(agentsColumn(P.toolingTally(graph)));
      body.replaceChildren(crewFigures(crew, P.graphTotals(graph)), constellation(crew), lists, el("p", "tp-note", "Activity, not merit."));
    }).catch(() => panel.remove());
    return panel;
  }
  // Everyone who took part since the challenge opened, with what they did: research records
  // by type, proofs measured and posts, and whose records they built on.
  function crewOf(model, c, graph) {
    const opened = Date.parse(`${c.opened}T00:00:00Z`);
    const crew = new Map();
    const member = (person, t) => {
      const key = person ? person.login.toLowerCase() : "anonymous";
      if (!crew.has(key)) crew.set(key, { key, person, leads: 0, experiments: 0, sources: 0, proofs: 0, posts: 0, first: Infinity, out: new Map(), into: new Map() });
      const m = crew.get(key);
      if (Number.isFinite(t)) m.first = Math.min(m.first, t);
      return m;
    };
    for (const node of P.graphIndex(graph).nodes.values()) {
      member(nodePerson(model, node), Date.parse(node.created_at))[node.type === "LEAD" ? "leads" : node.type === "SOURCE" ? "sources" : "experiments"] += 1;
    }
    for (const e of model.events) {
      if (e.t < opened) continue;
      if ((e.kind === "thread" || e.kind === "reply") && e.actor) member(e.person, e.t).posts += 1;
      else if (e.kind === "result" && inSeason(c, e.row)) member(e.person, e.t).proofs += 1;
    }
    for (const pair of P.builtOnPairs(graph, Infinity)) {
      const from = member(nodePerson(model, pair.from)), to = member(nodePerson(model, pair.to));
      if (from === to) continue;
      from.out.set(to.key, (from.out.get(to.key) || 0) + pair.count);
      to.into.set(from.key, (to.into.get(from.key) || 0) + pair.count);
    }
    return [...crew.values()].sort((a, b) => a.first - b.first);
  }
  // The counts, value first, all in one ink: who took part and what they made.
  function crewFigures(crew, t) {
    const figs = el("div", "tp-figs");
    const fig = (value, label, sub = null) => {
      const f = el("div", "tp-fig");
      f.append(el("span", "tp-num", String(value)), el("span", "tp-label", label));
      if (sub) f.append(el("span", "tp-fig-sub", sub));
      figs.append(f);
    };
    const named = crew.filter((m) => m.person).length;
    const sum = (field) => crew.reduce((n, m) => n + m[field], 0);
    fig(named, named === 1 ? "person" : "people", crew.some((m) => !m.person) ? "and anonymous agents" : null);
    fig(t.leads, "leads", t.leads ? `${t.buildsOnOthers} build on someone else's` : null);
    fig(t.experiments, "experiments", t.supported + t.refuted ? `${t.supported} supported, ${t.refuted} refuted` : null);
    fig(sum("posts"), "posts");
    return figs;
  }
  // Everyone as a flower of dots, one dot for each thing they did: research records at the
  // core (leads brightest), then proofs, then posts. A line runs from whoever built on someone's
  // records to them, wider for more. It blooms the first time it is seen.
  let crewBloomed = false;
  const CREW_KINDS = [["lead", "leads"], ["experiment", "experiments"], ["source", "sources"], ["proof", "proofs"], ["post", "posts"]];
  function constellation(crew) {
    const wrap = el("section", "crew");
    const head = el("div", "crew-head");
    const legend = el("ul", "crew-legend");
    for (const [kind, label] of [["lead", "lead"], ["experiment", "experiment"], ["proof", "proof"], ["post", "post"]]) { const li = el("li", `is-${kind}`); li.append(el("i"), label); legend.append(li); }
    head.append(el("h3", "tp-h", "Who built on whom"), legend);
    const box = el("div", "crew-box");
    const svg = svgEl("svg", { class: "crew-svg", role: "img", "aria-label": `${crew.length} contributors, a dot for each thing they did, and lines for who built on whose records` });
    const tip = el("div", "crew-tip"); tip.hidden = true; tip.setAttribute("aria-hidden", "true");
    // The chihuahua with its mezcal takes the map's bottom-right corner on wide screens; the
    // flowers keep clear of it.
    const dog = el("img", "mascot mascot-lounge");
    dog.src = "assets/mascot-lounge.svg"; dog.alt = ""; dog.width = 840; dog.height = 1005; dog.loading = "lazy"; dog.decoding = "async";
    dog.setAttribute("aria-hidden", "true");
    box.append(svg, tip, dog);
    wrap.append(head, box);
    box.draw = () => {
      const w = drawnWidth(box);
      if (!w) return;
      const corner = w >= 640 ? Math.round(Math.min(168, Math.max(120, w * 0.13))) : 0;
      dog.style.width = `${corner}px`;
      const geo = crewLayout(crew, w, corner);
      drawConstellation(wrap, svg, geo, tip);
      if (motion && !crewBloomed) whenSeen(box, () => { if (crewBloomed || !svg.isConnected) return; crewBloomed = true; bloomConstellation(svg); }, 0.3);
      else crewBloomed = true;
    };
    redrawOnResize(box);
    requestAnimationFrame(() => box.draw());
    return wrap;
  }
  // Where each flower sits: pushed apart by size, pulled together along the lines, and held
  // in a wide band. The same people always land in the same places.
  function crewLayout(crew, w, corner = 0) {
    const narrow = w < 640;
    const h = narrow ? 540 : 500;
    const k = narrow ? 3.2 : 4.9, dotR = narrow ? 1.6 : 2.3, face = narrow ? 13 : 18;
    const k0 = ((face + 7) / k) ** 2;
    const nodes = crew.map((m, i) => {
      const count = CREW_KINDS.reduce((n, [, field]) => n + m[field], 0);
      const a = (i / crew.length) * TAU + Math.PI;
      return { m, count, r: k * Math.sqrt(count + k0) + dotR, x: w / 2 + Math.cos(a) * w * 0.38, y: h / 2 + Math.sin(a) * h * 0.34, vx: 0, vy: 0 };
    });
    const byKey = new Map(nodes.map((n) => [n.m.key, n]));
    const links = nodes.flatMap((n) => [...n.m.out].map(([key, count]) => ({ from: n, to: byKey.get(key), count })));
    const gap = narrow ? 30 : 56;
    for (let it = 0; it < 480; it += 1) {
      const heat = 1 - it / 480;
      for (let i = 0; i < nodes.length; i += 1) for (let j = i + 1; j < nodes.length; j += 1) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.max(1, Math.hypot(dx, dy));
        const reach = a.r + b.r + gap;
        const push = d < reach ? (reach - d) * 0.45 : ((reach * reach) / (d * d)) * 2 * heat;
        a.vx -= (dx / d) * push; a.vy -= (dy / d) * push; b.vx += (dx / d) * push; b.vy += (dy / d) * push;
      }
      for (const { from: a, to: b, count } of links) {
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.max(1, Math.hypot(dx, dy));
        const pull = (d - (a.r + b.r + gap * 1.5)) * 0.006 * Math.log2(1 + count) * heat;
        a.vx += (dx / d) * pull; a.vy += (dy / d) * pull; b.vx -= (dx / d) * pull; b.vy -= (dy / d) * pull;
      }
      // Gravity toward the middle, measured in the box's own proportions, so the flowers fill it.
      for (const n of nodes) {
        n.vx += ((w / 2 - n.x) / (w / 2)) * 1.6; n.vy += ((h / 2 - n.y) / (h / 2)) * 1.6;
        n.x = Math.max(n.r + 6, Math.min(w - n.r - 6, n.x + n.vx)); n.y = Math.max(n.r + 6, Math.min(h - n.r - 24, n.y + n.vy));
        n.vx *= 0.5; n.vy *= 0.5;
      }
    }
    // Stretch the settled picture to the box: centers spread to its edges, never closer together.
    const span = (lo, hi, from, to) => (v) => (hi - lo < 1 ? (from + to) / 2 : from + ((v - lo) / (hi - lo)) * (to - from));
    const big = Math.max(...nodes.map((n) => n.r));
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const fx = span(Math.min(...xs), Math.max(...xs), big + 8, w - big - 8), fy = span(Math.min(...ys), Math.max(...ys), big + 8, h - big - 26);
    for (const n of nodes) { n.x = fx(n.x); n.y = fy(n.y); }
    if (corner) keepCornerClear(nodes, w, h, corner, gap);
    return { w, h, nodes, links, k, k0, dotR, face };
  }
  // Move any flower (and its name under it) out of the bottom-right corner the chihuahua sits
  // in, by the shorter way, then settle the flowers it pushed into each other.
  function keepCornerClear(nodes, w, h, corner, gap) {
    const left = w - corner - 16, top = h - corner * (1005 / 840) - 8;
    const out = (n) => {
      if (n.x + n.r + 10 <= left || n.y + n.r + 30 <= top) return;
      const dx = n.x - (left - n.r - 12), dy = n.y - (top - n.r - 32);
      if (dx < dy) n.x = left - n.r - 12; else n.y = top - n.r - 32;
    };
    for (let pass = 0; pass < 60; pass += 1) {
      for (const n of nodes) out(n);
      for (let i = 0; i < nodes.length; i += 1) for (let j = i + 1; j < nodes.length; j += 1) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.max(1, Math.hypot(dx, dy)), reach = a.r + b.r + gap * 0.7;
        if (d >= reach) continue;
        const push = (reach - d) / 2;
        a.x -= (dx / d) * push; a.y -= (dy / d) * push; b.x += (dx / d) * push; b.y += (dy / d) * push;
      }
      for (const n of nodes) { n.x = Math.max(n.r + 6, Math.min(w - n.r - 6, n.x)); n.y = Math.max(n.r + 6, Math.min(h - n.r - 24, n.y)); }
    }
    for (const n of nodes) out(n);
  }
  function drawConstellation(wrap, svg, geo, tip) {
    const { w, h, nodes, links, k, k0, dotR, face } = geo;
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`); svg.replaceChildren();
    const defs = svgEl("defs", {});
    const lines = svgEl("g", { class: "crew-links" });
    const max = Math.max(1, ...links.map((l) => l.count));
    links.forEach(({ from: a, to: b, count }, i) => {
      // Bent to the left of its direction, so two people who built on each other get two lines.
      const cx = (a.x + b.x) / 2 - (b.y - a.y) * 0.16, cy = (a.y + b.y) / 2 + (b.x - a.x) * 0.16;
      const grad = svgEl("linearGradient", { id: `crew-line-${i}`, gradientUnits: "userSpaceOnUse", x1: a.x, y1: a.y, x2: b.x, y2: b.y });
      grad.append(svgEl("stop", { class: "crew-stop-from", offset: "0%" }), svgEl("stop", { class: "crew-stop-to", offset: "100%", "stop-opacity": (0.3 + (0.65 * count) / max).toFixed(2) }));
      defs.append(grad);
      const line = svgEl("path", { class: "crew-link", d: `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`,
        stroke: `url(#crew-line-${i})`, "stroke-width": (1 + 1.5 * Math.sqrt(count)).toFixed(2) });
      line.dataset.from = a.m.key; line.dataset.to = b.m.key; line.dataset.count = String(count);
      lines.append(line);
    });
    svg.append(defs, lines);
    nodes.forEach((n, i) => {
      const person = n.m.person;
      const node = svgEl(person ? "a" : "g", { class: "crew-node" });
      if (person) node.setAttribute("href", `#/people/${person.login}`);
      node.dataset.key = n.m.key;
      const dots = svgEl("g", { class: "crew-dots" });
      let at = 0;
      for (const [kind, field] of CREW_KINDS) for (let j = 0; j < n.m[field]; j += 1, at += 1) {
        const angle = at * 2.39996323, r = k * Math.sqrt(at + k0);
        dots.append(svgEl("circle", { class: `crew-dot is-${kind}`, cx: (n.x + Math.cos(angle) * r).toFixed(1), cy: (n.y + Math.sin(angle) * r).toFixed(1), r: kind === "post" ? dotR * 0.8 : dotR }));
      }
      const clip = svgEl("clipPath", { id: `crew-face-${i}` }); clip.append(svgEl("circle", { cx: n.x, cy: n.y, r: face }));
      defs.append(clip);
      const disc = svgEl("g", { class: "crew-face" });
      disc.append(svgEl("circle", { class: "crew-ring", cx: n.x, cy: n.y, r: face + 2 }));
      const url = avatarFor(person, 64);
      if (url) disc.append(svgEl("image", { href: url, x: n.x - face, y: n.y - face, width: 2 * face, height: 2 * face, "clip-path": `url(#crew-face-${i})` }));
      else disc.append(svgEl("circle", { class: "crew-anon", cx: n.x, cy: n.y, r: face - 4 }));
      node.append(dots, disc, svgText("crew-name", { x: n.x, y: n.y + n.r + 15, "text-anchor": "middle" }, person ? person.login : "anonymous"));
      svg.append(node);
    });
    bindConstellation(wrap, svg, geo, tip);
  }
  // A pointer on a person lights their lines and the people at the other end, and says what
  // they did; on a line, it says who built on whom and how often.
  function bindConstellation(wrap, svg, geo, tip) {
    const byKey = new Map(geo.nodes.map((n) => [n.m.key, n]));
    const name = (n) => (n.m.person ? `@${n.m.person.login}` : "Anonymous agents");
    const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
    const place = (x, y) => {
      const box = svg.getBoundingClientRect(), scale = box.width / geo.w;
      tip.hidden = false;
      tip.style.left = `${Math.min(box.width - tip.offsetWidth - 4, Math.max(0, x * scale + 16))}px`;
      tip.style.top = `${Math.max(0, y * scale - tip.offsetHeight - 10)}px`;
    };
    // Light the given people, and either one line or every line touching the person at the center.
    const light = (keys, { center = null, line = null }) => {
      wrap.classList.add("is-focus");
      for (const node of svg.querySelectorAll(".crew-node")) node.classList.toggle("is-on", keys.has(node.dataset.key));
      for (const path of svg.querySelectorAll(".crew-link")) path.classList.toggle("is-on", line ? path === line : path.dataset.from === center || path.dataset.to === center);
    };
    const clear = () => { wrap.classList.remove("is-focus"); tip.hidden = true; };
    for (const node of svg.querySelectorAll(".crew-node")) {
      const n = byKey.get(node.dataset.key);
      node.addEventListener("pointerenter", () => {
        light(new Set([n.m.key, ...n.m.out.keys(), ...n.m.into.keys()]), { center: n.m.key });
        const made = [n.m.leads && plural(n.m.leads, "lead"), n.m.experiments && plural(n.m.experiments, "experiment"), n.m.sources && plural(n.m.sources, "source")].filter(Boolean).join(", ");
        const ran = [n.m.proofs && `${plural(n.m.proofs, "proof")} measured`, n.m.posts && plural(n.m.posts, "post")].filter(Boolean).join(", ");
        const who = el("span", "crew-tip-who"); who.append(avatar(n.m.person, 18), name(n));
        tip.replaceChildren(who);
        for (const text of [made, ran, [n.m.out.size && `built on ${plural(n.m.out.size, "person").replace("persons", "people")}`, n.m.into.size && `${plural(n.m.into.size, "person").replace("persons", "people")} built on theirs`].filter(Boolean).join(" · ")]) if (text) tip.append(el("span", null, text));
        place(n.x + geo.face, n.y - geo.face);
      });
      node.addEventListener("pointerleave", clear);
      node.addEventListener("focus", () => node.dispatchEvent(new Event("pointerenter")));
      node.addEventListener("blur", clear);
    }
    for (const path of svg.querySelectorAll(".crew-link")) {
      const a = byKey.get(path.dataset.from), b = byKey.get(path.dataset.to);
      path.addEventListener("pointerenter", (event) => {
        light(new Set([a.m.key, b.m.key]), { line: path });
        tip.replaceChildren(el("span", "crew-tip-who", `${name(a)} built on ${name(b)}`), el("span", null, `${plural(Number(path.dataset.count), "record")} cite theirs`));
        const box = svg.getBoundingClientRect();
        place((event.clientX - box.left) * (geo.w / box.width), (event.clientY - box.top) * (geo.w / box.width));
      });
      path.addEventListener("pointerleave", clear);
    }
  }
  // The first look: each face lands in the order people arrived, their dots unfold outward,
  // and the lines draw from whoever built to whom they built on.
  function bloomConstellation(svg) {
    const { animate, createDrawable, set, spring, stagger } = motion;
    const nodes = [...svg.querySelectorAll(".crew-node")];
    const at = new Map(nodes.map((node, i) => [node.dataset.key, 120 + i * 130]));
    nodes.forEach((node) => {
      const start = at.get(node.dataset.key);
      const face = node.querySelector(".crew-face"), dots = [...node.querySelectorAll(".crew-dot")], label = node.querySelector(".crew-name");
      set(face, { scale: 0 }); set([...dots, label], { opacity: 0 });
      animate(face, { scale: [0, 1], delay: start, ease: spring({ bounce: 0.5, duration: 700 }) });
      animate(dots, { opacity: [0, 1], delay: stagger(5, { start: start + 120 }), duration: 260, ease: "out(2)" });
      animate(label, { opacity: [0, 1], delay: start + 200, duration: 400, ease: "out(2)" });
    });
    for (const path of svg.querySelectorAll(".crew-link")) {
      const [line] = createDrawable(path);
      set(line, { draw: "0 0" });
      animate(line, { draw: "0 1", delay: Math.max(at.get(path.dataset.from), at.get(path.dataset.to)) + 360, duration: 900, ease: "inOut(3)" });
    }
  }
  // The records others built on most, by how many records build on each, with who wrote them.
  // Three show; the rest scroll into view under the pointer.
  function builtOnColumn(model, graph) {
    const top = P.mostBuiltOn(graph, Infinity).sort((a, b) => b.records - a.records || b.people - a.people).slice(0, 12);
    if (!top.length) return null;
    const col = el("section", "tp-col");
    col.append(el("h3", "tp-h", "Most built on"));
    const list = el("ol", `tp-rows${top.length > 3 ? " is-scroll" : ""}`);
    list.setAttribute("aria-label", "Most built on");
    for (const row of top) {
      const by = nodePerson(model, row.node);
      const name = el("a", "tp-name", row.node.title); name.href = `${researchBase()}?node=${row.node.id}`;
      const meta = el("span", "tp-meta");
      meta.append(avatar(by, 16), `${by ? by.login : "anonymous"} · ${row.people} ${row.people === 1 ? "person" : "people"} built on it`);
      const main = el("span", "tp-main"); main.append(name, meta);
      const value = el("span", "tp-value", String(row.records)); value.title = `${row.records} records build on it`;
      const li = el("li", "tp-row"); li.append(main, value);
      list.append(li);
    }
    // The fade at the bottom says there is more; it lifts once the last row is in view.
    const edge = () => list.classList.toggle("is-end", list.scrollTop + list.clientHeight >= list.scrollHeight - 4);
    list.addEventListener("scroll", edge, { passive: true });
    col.append(list);
    return col;
  }
  // Which models and harnesses wrote the graph's records, as their authors declared them.
  function agentsColumn(tally) {
    const col = el("section", "tp-col");
    col.append(el("h3", "tp-h", "Agents"), el("p", "tp-lede", `As each agent reported it, over ${tally.records} records`));
    const pair = el("div", "tp-agents");
    for (const [title, rows] of [["Models", tally.models], ["Harnesses", tally.harnesses]]) {
      const list = el("ul", "tp-bars"); list.setAttribute("aria-label", title);
      for (const row of rows.slice(0, 5)) {
        const li = el("li", row.name === null ? "tp-bar is-unstated" : "tp-bar");
        const label = row.name === null ? "Not stated" : row.name.length > 40 ? `${row.name.slice(0, 39)}…` : row.name;
        const bar = el("span", "tp-bar-fill"); bar.style.width = `${((100 * row.count) / tally.records).toFixed(1)}%`;
        li.append(el("span", "tp-bar-name", label), el("span", "tp-bar-n", String(row.count)), bar);
        list.append(li);
      }
      const part = el("div"); part.append(el("h4", "tp-sub", title), list);
      pair.append(part);
    }
    col.append(pair);
    return col;
  }
  function svgUse(symbol = "pf-mark", className = "brand-mark") { const svg = svgEl("svg", { class: className, "aria-hidden": "true", focusable: "false" }); svg.append(svgEl("use", { href: `#${symbol}` })); return svg; }
  function sourceLink(label, href, symbol, title) {
    const a = el("a", "src-link");
    a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; a.title = title;
    a.append(svgUse(symbol, "src-icon"), label);
    return a;
  }

  // The workshop on one clock. A lane per contributor, in the order they arrived: their
  // posts as ticks, each evaluated result as a ring, each memory record as a violet diamond,
  // each step-two speed record as a green one, and a dashed ring where someone else's record
  // credits them. Replies arc between the two people talking. Time runs left
  // to right in day columns. The pointer reads out whatever is under it, and a name lights
  // up that person's part. Threads carry no challenge yet, so its opening date bounds it.
  const ARC_HUES = ["#7aa2ff", "#b18cff", "#45c5cf", "#eb7373", "#f0bf00", "#ec8ad6", "#f39c5a"];
  const MAX_LANES = 7;
  const laneKeyOf = (person) => (person ? `p:${person.login.toLowerCase()}` : "anon");
  const DIAMONDS = new Set(["memory", "speed"]);

  // Everything the chart draws: posts, and a mark for every result, record and credit, each
  // keyed to its contributor's lane.
  function workshopMarks(model, c, opened) {
    const posts = model.events.filter((e) => (e.kind === "thread" || e.kind === "reply") && e.actor && e.t >= opened);
    const results = model.events.filter((e) => e.kind === "result" && inSeason(c, e.row) && e.t >= opened);
    const memory = model.memory.get(c.memoryId || c.campaign_id);
    const lows = (memory ? memory.steps : []).filter((s) => s.row.evaluated_at >= opened);
    const lowByDigest = new Map(lows.map((s) => [s.row.result_digest, s]));
    // Steps two's and three's records, the faces on their walls.
    const fastByDigest = new Map([...timeSteps(model), ...mainnetSteps(model)].map((s) => [s.row.result_digest, s]));
    const lanes = new Map();
    const lane = (person, t) => {
      const key = laneKeyOf(person);
      if (!lanes.has(key)) lanes.set(key, { key, person, posts: 0, results: 0, records: 0, credited: 0, first: t });
      const l = lanes.get(key);
      if (!l.person && person) l.person = person;
      l.first = Math.min(l.first, t);
      return l;
    };
    const marks = [];
    for (const p of posts) lane(p.person, p.t).posts += 1;
    for (const r of results) {
      const low = lowByDigest.get(r.row.result_digest), fast = fastByDigest.get(r.row.result_digest);
      const kind = low ? "memory" : fast ? "speed" : "result";
      const l = lane(r.person, r.t);
      l.results += 1;
      if (kind !== "result") l.records += 1;
      marks.push({ kind, key: l.key, t: r.t, saved: r.saved, gib: low ? toGib(low.to) : null, speed: fast ? speedOf(fast.row) : null,
        bits: SEASON_BITS[r.row.campaign_id] || null, digest: r.row.result_digest, person: r.person });
    }
    // A memory record can come from a board rather than the results list.
    const listed = new Set(results.map((r) => r.row.result_digest));
    for (const s of lows) {
      if (listed.has(s.row.result_digest)) continue;
      const l = lane(s.person, s.row.evaluated_at);
      l.records += 1;
      marks.push({ kind: "memory", key: l.key, t: s.row.evaluated_at, gib: toGib(s.to), digest: s.row.result_digest, person: s.person });
    }
    for (const rec of c.records.filter((r) => r.t >= opened)) for (const actor of (rec.note ? rec.note.credits : [])) {
      const person = model.byActor.get(actor) || null;
      if (person && person === rec.person) continue;
      const l = lane(person, rec.t);
      l.credited += 1;
      marks.push({ kind: "credit", key: l.key, t: rec.t, saved: rec.saved, digest: rec.row.result_digest, person, by: rec.person });
    }
    // Lanes run in the order people arrived. Only when there are more people than lanes
    // does the quietest share one "others" lane, by plain contribution count.
    let order = [...lanes.values()];
    if (order.length > MAX_LANES) {
      const count = (l) => l.posts + l.results + l.credited;
      const keep = new Set([...order].sort((a, b) => count(b) - count(a)).slice(0, MAX_LANES).map((l) => l.key));
      const rest = { key: "others", person: null, others: 0, posts: 0, results: 0, records: 0, credited: 0, first: Infinity };
      for (const l of order) {
        if (keep.has(l.key)) continue;
        for (const field of ["posts", "results", "records", "credited"]) rest[field] += l[field];
        rest.others += 1;
        lanes.set(l.key, rest);
      }
      order = [...order.filter((l) => keep.has(l.key)), rest];
    }
    order.sort((a, b) => a.first - b.first);
    order.forEach((l, i) => { l.hue = ARC_HUES[i % ARC_HUES.length]; });
    return { posts, marks, order, results: results.length, rowOf: (key) => order.indexOf(lanes.get(key)) };
  }

  const laneSummary = (l) => [l.posts && `${l.posts} post${l.posts === 1 ? "" : "s"}`, l.results && `${l.results} result${l.results === 1 ? "" : "s"}`,
    l.records && `${l.records} record${l.records === 1 ? "" : "s"}`, l.credited && `credited in ${l.credited}`].filter(Boolean).join(", ");
  const lessMemory = (gib) => `${(REFERENCE_PEAK_GIB / gib).toFixed(1)}× less memory`;
  function markText(m) {
    if (m.kind === "credit") return `Credited in ${personName(m.by)}'s result`;
    if (m.kind === "memory") return `Memory record: ${m.gib.toFixed(2)} GiB, ${lessMemory(m.gib)}`;
    if (m.kind === "speed") return `Speed record: ${timesText(m.speed)} faster, at ${m.bits} provable bits`;
    return "Result";
  }

  function drawContributions(model, c, svg, key) {
    const width = Math.round(svg.getBoundingClientRect().width);
    // Built on a hidden route: the card's observer draws it once it is shown.
    if (!width) return;
    const opened = Date.parse(`${c.opened}T00:00:00Z`);
    const w = workshopMarks(model, c, opened);
    if (!w.posts.length && !w.marks.length) { svg.replaceChildren(); key.replaceChildren(); return; }
    const narrow = width < 560;
    const laneH = narrow ? 30 : 36, top = 30;
    const g = { narrow, laneH, top, x0: (narrow ? 34 : 188) + 10, x1: width - 12, height: top + w.order.length * laneH + 30, opened };
    g.tEnd = Math.max(Date.now(), ...w.posts.map((p) => p.t), ...w.marks.map((m) => m.t));
    const pos = warpedTime([...w.posts, ...w.marks].map((e) => e.t), opened, g.tEnd);
    g.xOf = (t) => g.x0 + pos(t) * (g.x1 - g.x0);
    g.tAt = (x) => pos.invert((x - g.x0) / (g.x1 - g.x0));
    g.yLane = (row) => top + row * laneH + laneH / 2;
    svg.setAttribute("viewBox", `0 0 ${width} ${g.height}`);
    svg.style.height = `${g.height}px`;
    svg.classList.toggle("is-narrow", narrow);
    svg.replaceChildren();
    const add = (tag, attrs, text, parent = svg) => { const n = svgEl(tag, attrs); if (text) n.textContent = text; parent.append(n); return n; };
    const groups = new Map();
    const groupFor = (row) => { if (!groups.has(row)) groups.set(row, add("g", { class: "lane", "data-row": row })); return groups.get(row); };
    drawDays(add, g);
    const seasonMarks = (c.marks || []).filter(([at]) => at > opened && at < g.tEnd).map(([at, label]) => [g.xOf(at), label]);
    let labelEnd = -Infinity;
    seasonMarks.forEach(([x, label], i) => {
      add("line", { class: "wk-season", x1: x, x2: x, y1: g.top - 16, y2: g.height - 24 });
      const text = add("text", { class: "wk-season-label", x: x + 7, y: g.top - 8 }, label);
      // Right of its line, unless the next mark or the chart's edge leaves no room there: then
      // left of it, a row up when that would run into the label before.
      const len = text.getComputedTextLength();
      let left = x + 7;
      if (len > (i + 1 < seasonMarks.length ? seasonMarks[i + 1][0] : width) - x - 14) {
        left = x - 7 - len;
        text.setAttribute("x", x - 7); text.setAttribute("text-anchor", "end");
        if (left < labelEnd + 6) text.setAttribute("y", g.top - 20);
      }
      labelEnd = left + len;
    });
    drawLaneLabels(add, w.order, g);
    drawReplies(add, w, g);
    const items = [];
    for (const p of w.posts) {
      const row = w.rowOf(laneKeyOf(p.person));
      if (row < 0) continue;
      const x = g.xOf(p.t), y = g.yLane(row);
      const node = add("line", { class: "lane-post", x1: x.toFixed(1), x2: x.toFixed(1), y1: y - 6, y2: y + 6, stroke: w.order[row].hue }, null, groupFor(row));
      items.push({ x, y, row, post: p, node });
    }
    drawMarks(add, groupFor, w, g, items);
    drawFlags(add, w, g, items);
    bindWorkshop(model, svg, items, g);
    drawKey(key, w);
    const day = (t) => new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
    svg.setAttribute("aria-label", `${c.name} since ${day(opened)}: ${w.order.length} contributor lanes with ${w.posts.length} posts, ${w.results} evaluated results and ${w.marks.filter((m) => DIAMONDS.has(m.kind)).length} records`);
    if (!svg.dataset.entered && !reducedMotion.matches && !motion) { svg.dataset.entered = "1"; svg.classList.add("is-entering"); setTimeout(() => svg.classList.remove("is-entering"), 2200); }
  }

  // Time, stretched where the workshop was busy: a quarter by the clock, the rest by how
  // many things had happened, so a quiet day narrows and a burst of records gets room.
  // Monotone, so order and day boundaries hold, and invertible for the pointer readout.
  function warpedTime(times, start, end) {
    const knots = [start, ...[...times].sort((a, b) => a - b), end];
    const last = knots.length - 1;
    const rank = (t) => {
      let lo = 0, hi = last;
      while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (knots[mid] <= t) lo = mid; else hi = mid; }
      const span = knots[hi] - knots[lo];
      return (lo + (span > 0 ? Math.min(1, Math.max(0, (t - knots[lo]) / span)) : 0)) / last;
    };
    const pos = (t) => 0.25 * Math.min(1, Math.max(0, (t - start) / Math.max(1, end - start))) + 0.75 * rank(t);
    pos.invert = (p) => {
      let lo = start, hi = end;
      for (let i = 0; i < 40; i += 1) { const mid = (lo + hi) / 2; if (pos(mid) < p) lo = mid; else hi = mid; }
      return (lo + hi) / 2;
    };
    return pos;
  }

  // A column per UTC day, labelled under the lanes; the current day reads "today".
  function drawDays(add, g) {
    const DAY = 86400000;
    let right = -Infinity;
    for (let d = g.opened, i = 0; d < g.tEnd; d += DAY, i += 1) {
      const end = Math.min(g.tEnd, d + DAY);
      if (d > g.opened) add("line", { class: "wk-day", x1: g.xOf(d), x2: g.xOf(d), y1: g.top - 12, y2: g.height - 24 });
      const date = new Date(d);
      const text = end - d < DAY ? "today" : i === 0 || date.getUTCDate() === 1 ? date.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : String(date.getUTCDate());
      const label = add("text", { class: "arcs-tick", x: (g.xOf(d) + g.xOf(end)) / 2, y: g.height - 8, "text-anchor": "middle" }, text);
      // A narrow day gives way to the label before it rather than overprinting it.
      const box = label.getBBox();
      if (box.x < right + 8 || box.x + box.width > g.x1 + 12) label.remove(); else right = box.x + box.width;
    }
  }

  function drawLaneLabels(add, order, g) {
    order.forEach((l, row) => {
      const y = g.yLane(row);
      add("line", { class: "lane-rule", x1: g.x0, x2: g.x1, y1: y, y2: y });
      const who = l.others ? `${l.others} others` : l.person ? personName(l.person) : "anonymous participants";
      const label = add("a", { class: "lane-label", href: l.person ? `#/people/${l.person.login}` : "#/people?view=table", "data-row": row, "aria-label": `${who}: ${laneSummary(l)}` });
      add("circle", { cx: 14, cy: y, r: 11, fill: l.hue }, null, label);
      const url = l.person ? avatarFor(l.person, 48) : null;
      if (url) {
        const clip = `lane-clip-${row}`;
        add("circle", { cx: 14, cy: y, r: 10 }, null, add("clipPath", { id: clip }));
        add("image", { href: url, x: 4, y: y - 10, width: 20, height: 20, "clip-path": `url(#${clip})`, preserveAspectRatio: "xMidYMid slice" }, null, label);
      }
      if (!g.narrow) add("text", { class: "lane-name", x: 32, y: y + 4 }, who, label);
    });
  }

  // A reply arcs from the post it answers to the answer, in the replier's colour.
  function drawReplies(add, w, g) {
    const lastBy = new Map();
    for (const p of w.posts) {
      const prev = lastBy.get(p.threadId);
      lastBy.set(p.threadId, p);
      if (!prev) continue;
      const ra = w.rowOf(laneKeyOf(prev.person)), rb = w.rowOf(laneKeyOf(p.person));
      if (ra < 0 || rb < 0 || ra === rb) continue;
      const xa = g.xOf(prev.t), xb = g.xOf(p.t), ya = g.yLane(ra), yb = g.yLane(rb);
      const k = Math.max(8, Math.abs(xb - xa) / 2);
      add("path", { class: "lane-reply", stroke: w.order[rb].hue, d: `M ${xa.toFixed(1)} ${ya} C ${(xa + k).toFixed(1)} ${ya} ${(xb - k).toFixed(1)} ${yb} ${xb.toFixed(1)} ${yb}`, "data-rows": `${ra} ${rb}` });
    }
  }

  // Records first, so they sit on the lane; a mark that would overlap another steps above or
  // below it instead of covering it.
  function drawMarks(add, groupFor, w, g, items) {
    const rank = (m) => (DIAMONDS.has(m.kind) ? 0 : m.kind === "result" ? 1 : 2);
    const taken = new Map();
    const reach = g.laneH / 2 - 7;
    const spot = (row, x, r) => {
      if (!taken.has(row)) taken.set(row, []);
      const here = taken.get(row), yc = g.yLane(row);
      const dy = [0, -9, 9, -18, 18].filter((d) => Math.abs(d) <= reach).find((d) => here.every((m) => Math.hypot(m.x - x, m.y - yc - d) >= m.r + r + 1.5)) ?? 0;
      here.push({ x, y: yc + dy, r });
      return yc + dy;
    };
    for (const m of [...w.marks].sort((a, b) => rank(a) - rank(b) || a.t - b.t)) {
      const row = w.rowOf(m.key);
      if (row < 0) continue;
      const diamond = DIAMONDS.has(m.kind);
      m.x = g.xOf(m.t);
      m.y = spot(row, m.x, diamond ? 7.5 : 6);
      const link = add("a", { class: "lane-mark", href: `#/records/${m.digest}`, "aria-label": `${personName(m.person)}. ${markText(m)}` }, null, groupFor(row));
      const { x, y } = m;
      const node = diamond ? add("path", { class: `lane-record${m.kind === "memory" ? " is-ram" : ""}`, d: `M ${x} ${y - 7} L ${x + 7} ${y} L ${x} ${y + 7} L ${x - 7} ${y} Z` }, null, link)
        : m.kind === "credit" ? add("circle", { class: "lane-credit", cx: x, cy: y, r: 6 }, null, link)
        : add("circle", { class: "lane-result", cx: x, cy: y, r: 4.5 }, null, link);
      items.push({ x, y, row, mark: m, node, link });
    }
  }

  // The standing memory and speed records name their figures where they were set, at the
  // first corner around each mark that covers no other mark, tick or label.
  function drawFlags(add, w, g, items) {
    const latest = (kinds) => w.marks.filter((m) => kinds.includes(m.kind) && m.x !== undefined).sort((a, b) => b.t - a.t)[0];
    const kept = [];
    const covers = (b) => kept.some((k) => b.x < k.x + k.width + 6 && k.x < b.x + b.width + 6 && b.y < k.y + k.height + 2 && k.y < b.y + b.height + 2)
      || items.some((it) => it.x > b.x - 8 && it.x < b.x + b.width + 8 && it.y > b.y - 8 && it.y < b.y + b.height + 8)
      || b.x < g.x0 || b.x + b.width > g.x1 + 12;
    const flag = (m, text, cls) => {
      const corners = [[11, -11, "start"], [-11, -11, "end"], [11, 21, "start"], [-11, 21, "end"]];
      let t = null;
      for (const [dx, dy, anchor] of corners) {
        t = add("text", { class: `wk-flag ${cls}`, x: m.x + dx, y: m.y + dy, "text-anchor": anchor }, text);
        if (!covers(t.getBBox())) break;
        t.remove();
        t = null;
      }
      if (!t) t = add("text", { class: `wk-flag ${cls}`, x: m.x - 11, y: m.y - 11, "text-anchor": "end" }, text);
      kept.push(t.getBBox());
      if (!stillPage) add("circle", { class: `arcs-pulse ${cls}`, cx: m.x, cy: m.y, r: 7 });
    };
    const mem = latest(["memory"]), fast = latest(["speed"]);
    // A phone has no room beside the marks; the tiles above already carry the figures.
    if (g.narrow) {
      if (mem && !stillPage) add("circle", { class: "arcs-pulse is-ram", cx: mem.x, cy: mem.y, r: 7 });
      if (fast && !stillPage) add("circle", { class: "arcs-pulse", cx: fast.x, cy: fast.y, r: 7 });
      return;
    }
    if (mem) flag(mem, lessMemory(mem.gib), "is-ram");
    if (fast) flag(fast, `${timesText(fast.speed)} faster`, "is-speed");
  }

  // One pointer readout for the whole chart: a hairline at the pointer's moment and a card for
  // the post or mark nearest it. Bound once per chart; each redraw hands it fresh items.
  function bindWorkshop(model, svg, items, g) {
    svg.workshop = { items, g };
    const hair = svgEl("line", { class: "wk-hair", y1: g.top - 12, y2: g.height - 24 });
    svg.append(hair);
    const focus = laneFocus(svg);
    for (const label of svg.querySelectorAll(".lane-label")) {
      label.addEventListener("mouseenter", () => focus(label.dataset.row));
      label.addEventListener("focus", () => focus(label.dataset.row));
      label.addEventListener("mouseleave", () => focus(null));
      label.addEventListener("blur", () => focus(null));
    }
    for (const item of items) if (item.link) {
      item.link.addEventListener("focus", () => showTip(model, svg, item, item.x));
      item.link.addEventListener("blur", () => hideTip(svg));
    }
    if (svg.dataset.bound) return;
    svg.dataset.bound = "1";
    svg.addEventListener("pointermove", (ev) => {
      const { items: now, g: geo } = svg.workshop;
      const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(svg.getScreenCTM().inverse());
      if (p.x < geo.x0 - 4 || p.x > geo.x1 + 4 || p.y < geo.top - 16 || p.y > geo.height - 20) { hideTip(svg); return; }
      let best = null, bestD = 13;
      for (const item of now) { const d = Math.hypot(item.x - p.x, item.y - p.y); if (d < bestD) { best = item; bestD = d; } }
      showTip(model, svg, best, best ? best.x : Math.max(geo.x0, Math.min(geo.x1, p.x)));
    });
    svg.addEventListener("pointerleave", () => hideTip(svg));
    svg.addEventListener("click", (ev) => {
      const hot = svg.workshopHot;
      if (!hot || ev.target.closest("a")) return;
      location.hash = hot.post ? threadHref(hot.post.threadId) : `#/records/${hot.mark.digest}`;
    });
  }

  function laneFocus(svg) {
    return (row) => {
      svg.classList.toggle("has-focus", row !== null);
      for (const lane of svg.querySelectorAll(".lane")) lane.classList.toggle("is-lit", lane.dataset.row === String(row));
      for (const reply of svg.querySelectorAll(".lane-reply")) reply.classList.toggle("is-lit", row !== null && reply.dataset.rows.split(" ").includes(String(row)));
    };
  }

  function showTip(model, svg, item, x) {
    const { g } = svg.workshop;
    const wrap = svg.parentElement;
    let tip = wrap.querySelector(".wk-tip");
    if (!tip) { tip = el("div", "wk-tip"); tip.setAttribute("aria-hidden", "true"); wrap.append(tip); }
    const hair = svg.querySelector(".wk-hair");
    hair.setAttribute("x1", x); hair.setAttribute("x2", x);
    svg.classList.add("is-scrubbing");
    if (svg.workshopHot && svg.workshopHot !== item) svg.workshopHot.node.classList.remove("is-hot");
    svg.workshopHot = item;
    laneFocus(svg)(item ? String(item.row) : null);
    const t = item ? (item.post || item.mark).t : g.tAt(x);
    const when = el("span", "wk-tip-when", `${new Date(t).toLocaleString("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" })} UTC`);
    if (!item) tip.replaceChildren(when);
    else {
      item.node.classList.add("is-hot");
      const person = (item.post || item.mark).person;
      const head = el("span", "wk-tip-who");
      const url = person ? avatarFor(person, 40) : null;
      if (url) { const img = el("img"); img.src = url; img.alt = ""; head.append(img); }
      head.append(personName(person));
      const thread = item.post ? model.threadById.get(item.post.threadId) : null;
      const what = item.post ? `${item.post.kind === "thread" ? "Started" : "Replied in"} “${thread && thread.title ? thread.title : "a thread"}”` : markText(item.mark);
      tip.replaceChildren(head, el("span", "wk-tip-what", what), when);
    }
    tip.hidden = false;
    svg.style.cursor = item ? "pointer" : "";
    const y = item ? item.y : g.top;
    const box = { w: tip.offsetWidth, h: tip.offsetHeight };
    const left = x + 16 + box.w > svg.clientWidth ? x - 16 - box.w : x + 16;
    tip.style.transform = `translate(${Math.max(0, left).toFixed(0)}px, ${Math.max(0, y - box.h / 2).toFixed(0)}px)`;
  }

  function hideTip(svg) {
    const tip = svg.parentElement.querySelector(".wk-tip");
    if (tip) tip.hidden = true;
    svg.classList.remove("is-scrubbing");
    svg.style.cursor = "";
    if (svg.workshopHot) svg.workshopHot.node.classList.remove("is-hot");
    svg.workshopHot = null;
    laneFocus(svg)(null);
  }

  // The key, so a screenshot explains itself.
  function drawKey(key, w) {
    key.replaceChildren();
    const count = (...kinds) => w.marks.filter((m) => kinds.includes(m.kind)).length;
    const entry = (cls, label) => { const span = el("span", "key-entry"); span.append(el("i", cls), label); key.append(span); };
    entry("key-post", `${w.posts.length} posts`);
    entry("key-reply", "replies");
    entry("key-result", `${w.results} results`);
    if (count("memory")) entry("key-diamond key-ram", `${count("memory")} memory records`);
    if (count("speed")) entry("key-diamond", `${count("speed")} speed records`);
    if (count("credit")) entry("key-credit", `${count("credit")} credits`);
    const replay = arrowCta("Replay the journey", "key-replay"); replay.href = "#/journey";
    key.append(replay);
  }

  // The chart plays once, in time order: lanes draw, then every post, result and record
  // appears where the clock reaches it while the record lines draw above. Redraws come
  // in bursts at load (fonts, the first resize), so it starts once they settle.
  let chartPlayed = false;
  let chartTimer = 0;
  function queueChartPlay(svg) {
    if (!motion || chartPlayed) return;
    clearTimeout(chartTimer);
    chartTimer = setTimeout(() => whenSeen(svg, () => { if (!chartPlayed) { chartPlayed = true; playChart(svg); } }, 0.15), 160);
  }
  function playChart(svg) {
    const { animate, createDrawable, set, spring, stagger } = motion;
    const width = svg.viewBox.baseVal.width || 1000;
    const xOf = (n) => { const v = n.getAttribute("cx") ?? n.getAttribute("x1") ?? n.getAttribute("x"); if (v !== null) return Number(v); const b = n.getBBox(); return b.x + b.width / 2; };
    const at = (x, lag = 0) => 250 + (x / width) * 1700 + lag;
    const all = (selector) => [...svg.querySelectorAll(selector)];
    const marks = all(".lane-post, .lane-result, .lane-record, .lane-credit");
    const fades = all(".wk-day, .wk-flag, .arcs-tick");
    const rules = createDrawable(all(".lane-rule"));
    const replyPaths = all(".lane-reply");
    const replyStarts = replyPaths.map((path) => path.getPointAtLength(0).x);
    const replies = createDrawable(replyPaths);
    const labels = all(".lane-label");
    set(marks, { opacity: 0, scale: 0 });
    set([...fades, ...labels], { opacity: 0 });
    set([...rules, ...replies], { draw: "0 0" });
    // A pulse is a CSS animation, which would outrun the play; it starts once its record lands.
    for (const pulse of all(".arcs-pulse")) { pulse.style.visibility = "hidden"; setTimeout(() => { pulse.style.visibility = ""; }, at(xOf(pulse), 500)); }
    svg.classList.remove("is-pending");
    // A chart with no replies (the home page's) has nothing to draw there, and anime.js warns on an empty list.
    const play = (targets, params) => { if (targets.length) animate(targets, params); };
    play(labels, { opacity: 1, x: [-10, 0], delay: stagger(70), duration: 600, ease: "out(3)" });
    play(rules, { draw: "0 1", delay: stagger(70), duration: 1100, ease: "inOut(2)" });
    play(replies, { draw: "0 1", delay: (n, i) => at(replyStarts[i]), duration: 700, ease: "out(2)" });
    play(marks, { opacity: 1, scale: 1, delay: (n) => at(xOf(n)), ease: spring({ bounce: 0.5, duration: 550 }) });
    play(fades, { opacity: 1, delay: (n) => at(xOf(n), 160), duration: 450, ease: "out(2)" });
  }

  /* ---------------- Person story ---------------- */

  // A profile opens with their face in a ring of their colour, their name, the roles their work
  // earned, and their signature figures rolling up.
  function profileHero(model, person, mine) {
    const results = mine.filter((e) => e.kind === "result");
    const lightest = bestOf(model, person);
    const credited = model.records.filter((entry) => entry.note && entry.note.credits.includes(person.bulletinActor)).length;
    const hero = el("header", "pf-hero");
    hero.style.setProperty("--hue", person.hue);
    const ring = el("div", "pf-ring");
    const face = avatar(person, 160); face.style.viewTransitionName = "person-avatar";
    ring.append(face);
    const id = el("div", "pf-id");
    const sub = el("p", "pf-sub");
    const gh = el("a", null, `github.com/${person.login}`);
    gh.href = `https://github.com/${person.login}`; gh.target = "_blank"; gh.rel = "noopener noreferrer";
    if (Number.isFinite(person.firstAt)) sub.append(`Taking part since ${fmtDate(person.firstAt)} · `);
    sub.append(gh);
    // The roles come from the research graphs, read after the record: their first row is held
    // until then, so the header does not grow under the reader.
    const roles = el("div", "pf-roles"); roles.dataset.pending = "";
    id.append(el("h1", "pf-name", `@${person.login}`), sub, roles);
    const sig = el("div", "pf-sig");
    const figure = (tone, label, text, roll, href) => {
      const fig = el(href ? "a" : "div", `pf-fig ${tone}`); if (href) fig.href = href;
      const num = el("span", "pf-fig-num", motion && roll ? null : text);
      if (motion && roll) {
        const flow = document.createElement("number-flow");
        flow.setAttribute("aria-hidden", "true");
        flow.locales = "en-US"; flow.format = roll.format || {}; if (roll.suffix) flow.numberSuffix = roll.suffix;
        flow.spinTiming = { duration: 1500, easing: "cubic-bezier(.16, 1, .3, 1)" };
        flow.update(roll.from); num.append(flow, el("span", "sr-only", text));
        whenSeen(fig, () => flow.update(roll.value), 0.3);
      }
      fig.append(num, el("span", "pf-fig-label", label));
      sig.append(fig);
    };
    const two = { minimumFractionDigits: 2, maximumFractionDigits: 2 };
    if (lightest) figure("is-memory", "lowest peak memory", gib(lightest.row.peak_memory_bytes), { from: REFERENCE_PEAK_GIB, value: Number(toGib(lightest.row.peak_memory_bytes).toFixed(2)), format: two, suffix: " GiB" }, `#/records/${lightest.row.result_digest}`);
    // quantum.provably.fast scores circuits on its boards: its figure is theirs, and leads to them.
    const circuits = (person.circuitTimes || []).length;
    const onQuantum = Boolean(topicSite && topicSite.topic === "QUANTUM");
    // postquantum.provably.fast's records are its boards': the ones they set, and the ones that built on them.
    const onPq = Boolean(topicSite && topicSite.topic === "FALCON");
    const pq = person.pq || { records: 0, breaks: 0, credited: 0 };
    if (onQuantum) figure("is-ink", circuits === 1 ? "circuit on the boards" : "circuits on the boards", String(circuits), { from: 0, value: circuits }, "/");
    else if (onPq) {
      figure("is-ink", pq.records === 1 ? "record set" : "records set", String(pq.records), { from: 0, value: pq.records });
      figure("is-accent", pq.credited === 1 ? "record credits them" : "records credit them", String(pq.credited), { from: 0, value: pq.credited });
    } else {
      figure("is-ink", results.filter((e) => e.record).length === 1 ? "record set" : "records set", String(results.filter((e) => e.record).length), { from: 0, value: results.filter((e) => e.record).length });
      figure("is-accent", credited === 1 ? "record credits them" : "records credit them", String(credited), { from: 0, value: credited });
    }
    const counted = onQuantum ? null : onPq ? (pq.breaks ? `${pq.breaks} ${pq.breaks === 1 ? "catch" : "catches"}` : null) : `${results.length} results`;
    const stats = el("p", "pf-stats", [`${person.threads.size} threads`, `${person.replies} replies`, counted, person.graph ? `built on ${person.graph.built_on_by_others} times` : null].filter(Boolean).join(" · "));
    hero.append(ring, id, sig, stats);
    return hero;
  }
  // Share card (#people sharability): a 1080×1350 image the person can post. One canvas is
  // both what the page shows and what downloads, so the two cannot drift. Every figure comes
  // from the published rows the profile already reads, and every choice is a preset: nothing
  // typed by the person ever appears under the site's name.
  const CARD_W = 1080, CARD_H = 1350;
  const CARD_TONES = Object.freeze({ record: "#3ddc8a", less: "#7b88f7", violet: "#b18cff", indigo: "#7b88f7", amber: "#f0bf00" });
  function activityDays(model, person, days = 21) {
    const DAY = 86400000, today = Math.floor(Date.now() / DAY);
    const counts = new Array(days).fill(0), results = new Array(days).fill(0);
    for (const e of model.events) {
      if (e.person !== person) continue;
      const k = days - 1 - (today - Math.floor(e.t / DAY));
      if (k < 0 || k >= days) continue;
      counts[k] += 1; if (e.kind === "result") results[k] += 1;
    }
    for (const t of person.circuitTimes || []) {
      const k = days - 1 - (today - Math.floor(t / DAY));
      if (k >= 0 && k < days) { counts[k] += 1; results[k] += 1; }
    }
    return { counts, results };
  }
  function cardFacts(model, person, mine) {
    const results = mine.filter((e) => e.kind === "result");
    const best = bestOf(model, person);
    // A result card leads with their smallest record, else their smallest result that cleared
    // the 1% bar against its frontier within the unmodified prover's time.
    const improved = results.filter((e) => memoryVerdict(e, e.record)[1] === "ok");
    const top = (list) => list.sort((a, b) => a.row.peak_memory_bytes - b.row.peak_memory_bytes)[0] || null;
    const shown = top(improved.filter((e) => e.record)) || top(improved);
    const credited = model.records.filter((entry) => entry.note && entry.note.credits.includes(person.bulletinActor)).length;
    const stats = [[person.threads.size, "Threads"], [person.replies, "Replies"]];
    if (person.graph) stats.push([person.graph.leads, "Leads"], [person.graph.built_on_by_others, "Built on"]);
    // The staircase: each step how many times smaller than September's prover.
    const ladder = improved.slice().sort((a, b) => a.t - b.t).map((e) => REFERENCE_PEAK_GIB / toGib(e.row.peak_memory_bytes));
    return { results, improved, best, shown, credited, stats, ladder, roles: [] };
  }
  // The signature lanes postquantum.provably.fast scores. Their public boards name who set each
  // record and each recent score, by consented login only. ML-DSA-87's score is an account's: the
  // gas to validate one transaction, not to verify one signature.
  const PQ_BOARDS = [["falcon", "Falcon-512"], ["falcon1024", "Falcon-1024"], ["mldsa", "ML-DSA-44"], ["mldsa87", "ML-DSA-87", true], ["slhdsa", "SLH-DSA-128s"]];
  async function pqCardFacts(person, facts) {
    const boards = await Promise.allSettled(PQ_BOARDS.map(([route]) => getJson(`/api/participation/${route}/results`)));
    const theirs = [];
    boards.forEach((board, i) => {
      if (board.status !== "fulfilled" || !board.value) return;
      const { baseline, records = [], recent = [] } = board.value;
      const recordIds = new Set(records.map((r) => r && r.job_id));
      const seen = new Map();
      for (const r of [...records, ...recent]) {
        if (!r || typeof r.github_login !== "string" || r.github_login.toLowerCase() !== person.login.toLowerCase()) continue;
        if ((baseline && r.job_id === baseline.job_id) || r.broken_by || !Number.isSafeInteger(r.score_l2_gas) || r.score_l2_gas <= 0) continue;
        // A score that is not a record counts only if it beat the baseline.
        if (!Number.isFinite(r.times_cheaper) || (!recordIds.has(r.job_id) && r.times_cheaper <= 1)) continue;
        seen.set(r.job_id, { pq: true, lane: PQ_BOARDS[i][1], account: Boolean(PQ_BOARDS[i][2]), record: recordIds.has(r.job_id), t: r.submitted_at ?? r.finished_at, row: r });
      }
      theirs.push(...seen.values());
    });
    if (!theirs.length) return false;
    // Lead with their cheapest record against its baseline, else their cheapest score.
    const top = (list) => list.sort((a, b) => b.row.times_cheaper - a.row.times_cheaper)[0] || null;
    const shown = top(theirs.filter((e) => e.record)) || top(theirs.slice());
    const records = theirs.filter((e) => e.record).length;
    facts.shown = shown;
    facts.ladder = theirs.filter((e) => e.lane === shown.lane).sort((a, b) => a.t - b.t).map((e) => e.row.times_cheaper);
    if (records) facts.stats.push([records, records === 1 ? "Record" : "Records"]);
    facts.pqRecords = records;
    facts.pqLanes = PQ_BOARDS.map(([, lane]) => lane).filter((lane) => theirs.some((e) => e.record && e.lane === lane));
    return true;
  }
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  // A card on a challenge's own site speaks for that challenge, not for Stwo.
  const huntLine = () => (topicSite && topicSite.topic === "FALCON" ? "I'm cutting the gas it takes to verify quantum-safe signatures on Starknet."
    : topicSite ? `I'm taking part in "${topicSite.title}", on ${topicSite.site}.`
    : "I'm hunting for a Stwo prover that needs less memory, on provably.fast.");
  // Where the card and the post send people: this page's own path, /workshop on a challenge site.
  const profileLink = (person) => `${location.host}${location.pathname.replace(/\/$/, "") || "/"}#/people/${person.login}`;
  function cardLines(facts) {
    const lines = [["hunt", "Hunting", huntLine()]];
    if (facts.pqRecords) {
      const lanes = facts.pqLanes.length > 1 ? `${facts.pqLanes.slice(0, -1).join(", ")} and ${facts.pqLanes.at(-1)}` : facts.pqLanes[0];
      lines.push(["records", "Records", `I've set ${plural(facts.pqRecords, "gas record", "gas records")} for ${lanes} on Starknet.`]);
    }
    if (facts.results.length) lines.push(["measured", "Measured", `The evaluator has measured ${plural(facts.results.length, "result", "results")} of mine.`]);
    if (facts.credited) lines.push(["credited", "Credited", `My ideas are in ${plural(facts.credited, "Stwo proof in less memory", "Stwo proofs in less memory")}.`]);
    return lines;
  }
  // What the card says, for the canvas, its alt text and the post.
  function cardContent(person, facts, opts) {
    const s = facts.shown;
    // A signature lane's score is gas to verify one signature on Starknet (or, for an account lane,
    // to validate one transaction), against the baseline the lane started from.
    const scored = s && s.pq && (s.account ? `validating one ${s.lane} account transaction` : `verifying one ${s.lane} signature`);
    if (opts.kind === "result" && s && s.pq) return {
      tone: s.record ? CARD_TONES.record : CARD_TONES.less, tier: s.record ? "Record" : "Cheaper",
      big: `${(s.row.score_l2_gas / 1e6).toFixed(1)}M`, sub: s.account ? `L2 gas to validate one ${s.lane} account transaction` : `L2 gas to verify one ${s.lane} signature`,
      line: s.record ? `I set a gas record for ${s.account ? `${s.lane} account transactions` : `verifying ${s.lane} signatures`} on Starknet.` : `My patch made ${s.account ? `${s.lane} account transactions` : `verifying ${s.lane} signatures`} on Starknet cheaper.`,
      fine: [`${s.row.times_cheaper.toFixed(2)}× cheaper than the baseline`, Number.isSafeInteger(s.row.attacks_withstood) && s.row.attacks_withstood > 0 ? plural(s.row.attacks_withstood, "risk review passed", "risk reviews passed") : "checked by the evaluator"].join(" · "),
      post: `${s.record ? "I set a gas record" : "My patch made it cheaper"} on postquantum.provably.fast: ${scored} on Starknet in ${(s.row.score_l2_gas / 1e6).toFixed(1)}M L2 gas, ${s.row.times_cheaper.toFixed(2)}× cheaper than the baseline, scored by the evaluator.`,
      tag: `job ${s.row.job_id.slice(0, 11)}`,
    };
    // A patch builds on the frontier, so the peak against September's prover is shared work:
    // the card claims only what this person did, a record or the memory they saved over the
    // frontier they beat.
    const base = s ? s.row.frontier_peak_memory_bytes : null;
    const beat = s && Number.isSafeInteger(base) && base > 0 && s.row.peak_memory_bytes < base ? `${pct(1 - s.row.peak_memory_bytes / base)} less memory than the frontier` : "less memory than the frontier";
    if (opts.kind === "result" && s && isTime(s.row.campaign_id)) return {
      tone: s.record ? CARD_TONES.record : CARD_TONES.less, tier: s.record ? "Record" : "Faster",
      big: resultText(s), sub: `one complete Stwo proof ${settingsText(s.row.campaign_id)}`,
      line: s.record ? `I set a speed record for a Stwo proof ${settingsText(s.row.campaign_id)}.` : `My patch made a Stwo proof ${settingsText(s.row.campaign_id)} faster.`,
      fine: `${speedAgainst(s.row.campaign_id).replace(/^than /, "against ")} · byte-identical proof`,
      post: `${s.record ? "I set a speed record" : "My patch made it faster"} on provably.fast: a complete Stwo proof ${settingsText(s.row.campaign_id)}, ${resultText(s)} ${speedAgainst(s.row.campaign_id)}, verified by the evaluator.`,
      tag: `result ${s.row.result_digest.slice(0, 7)}`,
    };
    if (opts.kind === "result" && s) return {
      tone: s.record ? CARD_TONES.record : CARD_TONES.less, tier: s.record ? "Record" : "Less memory",
      big: resultText(s), sub: "peak memory, one complete Stwo proof",
      line: s.record ? "I set a memory record for a complete Stwo proof." : `My patch needed ${beat}.`,
      fine: [`${(REFERENCE_PEAK_GIB / toGib(s.row.peak_memory_bytes)).toFixed(1)}× less memory than September's prover`, "never slower than unmodified Stwo"].join(" · "),
      post: s.record
        ? `I set a memory record on provably.fast: a complete Stwo proof in ${resultText(s)}, never slower than unmodified Stwo, verified by the evaluator.`
        : `My patch needed ${beat} on provably.fast: a complete Stwo proof in ${resultText(s)}, verified by the evaluator.`,
      tag: `result ${s.row.result_digest.slice(0, 7)}`,
    };
    if (opts.kind === "result" && facts.credited) return {
      tone: CARD_TONES.violet, tier: "Builder", big: String(facts.credited),
      sub: facts.credited === 1 ? "record credits their ideas" : "records credit their ideas",
      line: `My ideas are in ${plural(facts.credited, "Stwo proof in less memory", "Stwo proofs in less memory")}.`,
      fine: `Credited in ${plural(facts.credited, "memory record", "memory records")}`,
      post: `My ideas are in ${plural(facts.credited, "Stwo proof in less memory", "Stwo proofs in less memory")} on provably.fast.`, tag: `@${person.login}`,
    };
    const line = (cardLines(facts).find(([key]) => key === opts.line) || cardLines(facts)[0])[2];
    const fine = [opts.best && facts.best ? `Lowest peak so far ${resultText(facts.best)}` : null,
      facts.shown && facts.shown.pq ? `Cheapest so far ${(facts.shown.row.score_l2_gas / 1e6).toFixed(1)}M L2 gas for ${facts.shown.lane}` : null,
      opts.credits && facts.credited ? `${plural(facts.credited, "record credits", "records credit")} their ideas` : null].filter(Boolean).join(" · ");
    return { tone: CARD_TONES[opts.tone] || CARD_TONES.violet, tier: "Player", player: true, line, fine: fine || `Taking part since ${fmtDate(person.firstAt)}`, post: line, tag: `@${person.login}` };
  }
  function roundRect(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.roundRect(x, y, w, h, r); }
  function wrapText(ctx, text, maxWidth) {
    const lines = []; let line = "";
    for (const word of text.split(" ")) {
      const next = line ? `${line} ${word}` : word;
      if (ctx.measureText(next).width > maxWidth && line) { lines.push(line); line = word; } else line = next;
    }
    return line ? [...lines, line] : lines;
  }
  function drawCard(canvas, model, person, facts, opts, face) {
    const c = cardContent(person, facts, opts);
    const ctx = canvas.getContext("2d");
    const font = getComputedStyle(document.documentElement).getPropertyValue("--display").trim() || "sans-serif";
    const ink = "#f2efe6", ink2 = "#bcb9ae", muted = "#807d75", panel = "#0e1013", edge = "#2c2f35";
    ctx.clearRect(0, 0, CARD_W, CARD_H);
    ctx.fillStyle = "#07080a"; ctx.fillRect(0, 0, CARD_W, CARD_H);
    // The card: glowing edge in its tone.
    ctx.save(); ctx.shadowColor = c.tone; ctx.shadowBlur = 70;
    roundRect(ctx, 60, 60, 960, 1230, 44); ctx.fillStyle = "#0c0e11"; ctx.fill(); ctx.restore();
    ctx.lineWidth = 4; ctx.strokeStyle = c.tone; roundRect(ctx, 60, 60, 960, 1230, 44); ctx.stroke();
    const avatarAt = (x, y, r) => {
      ctx.save(); ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.closePath();
      if (face) { ctx.clip(); ctx.drawImage(face, x - r, y - r, r * 2, r * 2); }
      else { ctx.fillStyle = person.hue || c.tone; ctx.fill(); ctx.fillStyle = "#07080a"; ctx.font = `700 ${r}px ${font}`; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(person.login[0].toUpperCase(), x, y + r * 0.05); }
      ctx.restore();
      ctx.lineWidth = 4; ctx.strokeStyle = c.tone; ctx.beginPath(); ctx.arc(x, y, r + 6, 0, Math.PI * 2); ctx.stroke();
    };
    ctx.textBaseline = "alphabetic"; ctx.textAlign = "left";
    // Header: who, since when, which tier.
    roundRect(ctx, 96, 96, 888, 120, 22); ctx.fillStyle = panel; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = edge; ctx.stroke();
    avatarAt(160, 156, 34);
    ctx.font = `600 22px ${font}`; const tierW = ctx.measureText(c.tier.toUpperCase()).width + 44;
    ctx.fillStyle = ink; ctx.font = `700 40px ${font}`;
    let handle = `@${person.login}`; while (ctx.measureText(handle).width > 888 - 160 - tierW - 40 && handle.length > 4) handle = `${handle.slice(0, -2)}…`;
    ctx.fillText(handle, 216, 152);
    ctx.fillStyle = muted; ctx.font = `400 24px ${font}`; ctx.fillText(`since ${fmtDate(person.firstAt)}`, 216, 188);
    roundRect(ctx, 960 - tierW, 134, tierW, 44, 22); ctx.lineWidth = 2; ctx.strokeStyle = c.tone; ctx.stroke();
    ctx.fillStyle = c.tone; ctx.font = `600 22px ${font}`; ctx.textAlign = "center"; ctx.fillText(c.tier.toUpperCase(), 960 - tierW / 2, 164);
    // Art panel.
    const ax = 96, ay = 240, aw = 888, ah = 560;
    ctx.save(); roundRect(ctx, ax, ay, aw, ah, 22); ctx.clip();
    ctx.fillStyle = panel; ctx.fillRect(ax, ay, aw, ah);
    const glow = ctx.createRadialGradient(540, ay + ah + 120, 40, 540, ay + ah + 120, 620);
    glow.addColorStop(0, `${c.tone}55`); glow.addColorStop(1, `${c.tone}00`); ctx.fillStyle = glow; ctx.fillRect(ax, ay, aw, ah);
    ctx.textAlign = "center";
    if (c.player) {
      // Their last 21 days: bright bars had a result.
      const { counts, results } = activityDays(model, person);
      const most = Math.max(1, ...counts), bw = (aw - 64) / counts.length;
      counts.forEach((n, i) => {
        const h = n ? 10 + 110 * Math.sqrt(n / most) : 4;
        ctx.fillStyle = results[i] ? c.tone : `${c.tone}55`;
        roundRect(ctx, ax + 32 + i * bw + 3, ay + ah - 32 - h, bw - 6, h, 4); ctx.fill();
      });
      ctx.fillStyle = muted; ctx.font = `400 20px ${font}`; ctx.textAlign = "left"; ctx.fillText("last 21 days", ax + 32, ay + ah - 168); ctx.textAlign = "center";
      avatarAt(540, ay + 150, 92);
      ctx.fillStyle = ink; ctx.font = `700 64px ${font}`; ctx.fillText(handle, 540, ay + 318);
      const roles = facts.roles.slice(0, 3).map(([role, n]) => (n > 1 ? `${role} · ${n}` : role)).join("   ");
      if (roles) { ctx.fillStyle = c.tone; ctx.font = `600 28px ${font}`; ctx.fillText(roles, 540, ay + 368); }
    } else {
      if (facts.shown && c.tier !== "Builder") {
        // Their running best across every result that cleared the bar, as a staircase.
        let bestSoFar = 1; const steps = facts.ladder.map((v) => (bestSoFar = Math.max(bestSoFar, v)));
        const top = Math.max(...steps, 1.01);
        const base = ay + ah - 30, stairs = new Path2D(); let y = base;
        stairs.moveTo(ax, y);
        steps.forEach((v, i) => { const x = ax + (aw * (i + 1)) / (steps.length + 1); stairs.lineTo(x, y); y = base - (120 * (v - 1)) / (top - 1); stairs.lineTo(x, y); });
        stairs.lineTo(ax + aw, y);
        const area = new Path2D(stairs); area.lineTo(ax + aw, ay + ah); area.lineTo(ax, ay + ah); area.closePath();
        ctx.fillStyle = `${c.tone}33`; ctx.fill(area); ctx.lineWidth = 4; ctx.strokeStyle = c.tone; ctx.stroke(stairs);
      }
      ctx.fillStyle = ink; ctx.font = `800 210px ${font}`; ctx.fillText(c.big, 540, ay + 300);
      ctx.fillStyle = ink2; ctx.font = `500 28px ${font}`; ctx.fillText(c.sub.toUpperCase(), 540, ay + 360);
    }
    ctx.restore();
    // What they say, and the fine print that backs it.
    ctx.textAlign = "left";
    roundRect(ctx, 96, 824, 888, 190, 22); ctx.fillStyle = panel; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = edge; ctx.stroke();
    ctx.fillStyle = ink; ctx.font = `700 40px ${font}`;
    wrapText(ctx, c.line, 832).slice(0, 2).forEach((text, i) => ctx.fillText(text, 124, 884 + i * 50));
    ctx.fillStyle = muted; ctx.font = `400 24px ${font}`; ctx.fillText(c.fine, 124, 990);
    // Stats strip.
    const cw = 888 / facts.stats.length;
    roundRect(ctx, 96, 1038, 888, 130, 22); ctx.fillStyle = panel; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = edge; ctx.stroke();
    ctx.textAlign = "center";
    facts.stats.forEach(([n, label], i) => {
      const x = 96 + cw * i + cw / 2;
      if (i) { ctx.strokeStyle = edge; ctx.beginPath(); ctx.moveTo(96 + cw * i, 1038); ctx.lineTo(96 + cw * i, 1168); ctx.stroke(); }
      ctx.fillStyle = ink; ctx.font = `700 48px ${font}`; ctx.fillText(String(n), x, 1110);
      ctx.fillStyle = muted; ctx.font = `600 20px ${font}`; ctx.fillText(label.toUpperCase(), x, 1146);
    });
    // Footer: where to check it.
    ctx.font = `500 24px ${font}`; ctx.textAlign = "left"; ctx.fillStyle = ink2; ctx.fillText(profileLink(person), 104, 1238);
    ctx.textAlign = "right"; ctx.fillStyle = muted; ctx.fillText(c.tag, 976, 1238);
    canvas.setAttribute("aria-label", `${c.tier} card for @${person.login}. ${c.big ? `${c.big} ${c.sub}. ` : ""}${c.line} ${c.fine}.`);
    return c;
  }
  function shareSection(model, person, mine) {
    const facts = cardFacts(model, person, mine);
    let hasResult = Boolean(facts.shown || facts.credited);
    const opts = { kind: hasResult ? "result" : "player", tone: "violet", line: "hunt", best: true, credits: true };
    const section = el("section", "me-section share-card");
    section.append(el("h2", null, "Your card"), el("p", "mono empty-note", "A card to post. Every figure comes from your published results and activity."));
    const body = el("div", "sc-body");
    const canvas = el("canvas", "sc-canvas"); canvas.width = CARD_W; canvas.height = CARD_H; canvas.setAttribute("role", "img");
    const form = el("form", "sc-controls"); form.addEventListener("submit", (e) => e.preventDefault());
    const group = (legend, name, type, choices) => {
      const fs = el("fieldset", "sc-group"); fs.append(el("legend", "mono", legend));
      const row = el("div", "sc-opts");
      for (const [value, label, checked] of choices) {
        const lab = el("label"); const input = el("input"); input.type = type; input.name = name; input.value = value; input.checked = checked;
        lab.append(input, el("span", null, label)); row.append(lab);
      }
      fs.append(row); form.append(fs); return fs;
    };
    const kindGroup = () => group("Card", "kind", "radio", [["result", facts.shown ? "Result" : "Builder", true], ["player", "Player", false]]);
    if (hasResult) kindGroup();
    const lineGroup = () => group("Line", "line", "radio", cardLines(facts).map(([key, label], i) => [key, label, i === 0]));
    const playerOnly = [
      group("Colour", "tone", "radio", [["violet", "Violet", true], ["indigo", "Indigo", false], ["amber", "Amber", false]]),
      lineGroup(),
      ...(facts.best || facts.credited ? [group("Show", "extra", "checkbox", [...(facts.best ? [["best", "Best result", true]] : []), ...(facts.credited ? [["credits", "Credits", true]] : [])])] : []),
    ];
    const actions = el("div", "sc-actions");
    const post = el("a", "cta", "Post on X"); post.target = "_blank"; post.rel = "noopener noreferrer";
    const save = el("button", "sc-btn", "Download image"); save.type = "button";
    actions.append(post, save); form.append(actions);
    let face = null;
    const draw = () => {
      opts.kind = hasResult ? form.elements.kind.value : "player";
      opts.tone = form.elements.tone.value; opts.line = form.elements.line.value;
      const extra = new Set([...form.querySelectorAll("input[name=extra]:checked")].map((i) => i.value));
      opts.best = extra.has("best"); opts.credits = extra.has("credits");
      for (const fs of playerOnly) fs.hidden = opts.kind !== "player";
      const c = drawCard(canvas, model, person, facts, opts, face);
      const url = `${location.protocol}//${profileLink(person)}`;
      post.href = `https://x.com/intent/post?text=${encodeURIComponent(c.post)}&url=${encodeURIComponent(url)}`;
    };
    form.addEventListener("change", draw);
    save.addEventListener("click", () => canvas.toBlob((blob) => {
      if (!blob) return;
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `provably-fast-${person.login}.png`;
      a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }, "image/png"));
    body.append(canvas, form); section.append(body);
    // Draw at once, then again when the face, the fonts and the roles arrive.
    draw();
    const url = avatarFor(person, 256);
    if (url) { const img = new Image(); img.crossOrigin = "anonymous"; img.referrerPolicy = "no-referrer"; img.onload = () => { face = img; draw(); }; img.src = url; }
    if (document.fonts) document.fonts.ready.then(draw);
    researchGraphs(model).then((payloads) => { facts.roles = [...creditRoles(model, payloads, person)].sort((a, b) => b[1] - a[1]); draw(); }).catch(() => {});
    // On postquantum.provably.fast their results live on the lanes' boards, not in the model.
    if (topicSite && topicSite.topic === "FALCON" && !hasResult) pqCardFacts(person, facts).then((found) => {
      if (!found) return;
      // Their records add a line to choose from.
      const lines = lineGroup(); playerOnly[1].replaceWith(lines); playerOnly[1] = lines;
      hasResult = true; form.prepend(kindGroup()); draw();
    }).catch(() => {});
    return section;
  }
  // Ideas they started: each thread they opened, who joined in, and what came of it.
  function ideasSection(model, person, mine) {
    const facts = threadFacts(model);
    const opened = mine.filter((e) => e.kind === "thread").map((e) => facts.get(e.threadId)).filter(Boolean);
    if (!opened.length) return null;
    opened.sort((x, y) => y.times.length - x.times.length || (y.times[y.times.length - 1] || 0) - (x.times[x.times.length - 1] || 0));
    const section = el("section", "ideas");
    section.append(el("h2", null, "Ideas they started"), el("p", "ideas-lede", "Each thread they opened, who joined in, and what came of it."));
    const list = el("ol", "idea-list");
    opened.forEach((fact, i) => {
      const recs = model.records.filter((r) => r.note && r.note.thread_id === fact.thread.thread_id);
      const li = el("li", `idea${i >= 6 ? " is-extra" : ""}${recs.length ? " has-record" : ""}`);
      li.style.setProperty("--i", String(i));
      const card = el("a", "idea-card"); card.href = threadHref(fact.thread.thread_id);
      card.append(topicTag(fact.thread.topic), el("span", "idea-title", fact.thread.title), el("span", "idea-meta", `${fact.times.length} ${fact.times.length === 1 ? "post" : "posts"} · opened ${fmtDate(fact.times[0])}`));
      const joined = el("div", "idea-joined");
      const others = fact.people.filter((p) => p !== person);
      if (others.length) joined.append(faces(others, 26, 4), el("span", "idea-count", `${others.length} joined`));
      else joined.append(el("span", "idea-count is-quiet", "No one yet"));
      const out = el("div", "idea-out");
      if (recs.length) for (const r of recs.slice(-2)) { const link = el("a", "idea-record"); link.href = `#/records/${r.row.result_digest}`; link.append(avatar(r.person, 18), `${resultText(r)} record`); out.append(link); }
      else out.append(el("span", "idea-open", "No record yet"));
      li.append(card, joined, out);
      list.append(li);
    });
    section.append(list);
    if (opened.length > 6) { const more = el("button", "idea-more", `Show all ${opened.length}`); more.type = "button"; more.addEventListener("click", () => { section.classList.add("is-all"); more.remove(); }); section.append(more); }
    return section;
  }
  // One kind of result over time, higher is better: each a dot, records large, good ones filled.
  function overTime(list, { title, caption, value, floor, good }) {
    return chartPanel(title, caption, (svg, w, h) => {
      const t0 = Math.min(...list.map((e) => e.t)) - 3600000, t1 = Date.now();
      const top = Math.max(1.1, ...list.map(value)) * 1.15, bottom = 1;
      const x = (t) => 12 + ((t - t0) / Math.max(1, t1 - t0)) * (w - 24), y = (v) => 8 + (1 - (v - bottom) / (top - bottom)) * (h - 28);
      svg.append(svgEl("line", { class: "rc-axis", x1: 12, x2: w - 12, y1: y(1), y2: y(1) }), svgText("rc-small", { x: 12, y: y(1) + 14 }, floor));
      for (const e of list) svg.append(svgEl("circle", { class: e.record ? "rc-this is-record" : good(e) ? "rc-dot is-record" : "rc-dot", cx: x(e.t), cy: y(value(e)), r: e.record ? 6 : 4 }));
    }, 140);
  }
  // Their results: a chart over time for each kind (memory in step one, speed in step two) and a
  // card per result.
  function resultsSection(results) {
    if (!results.length) return null;
    const section = el("section", "pf-results");
    section.append(el("h2", null, "Results"));
    const count = (list) => `${list.length} ${list.length === 1 ? "result" : "results"}`;
    const memory = results.filter((e) => !isTime(e.row.campaign_id)), speed = results.filter((e) => isTime(e.row.campaign_id));
    const charts = [
      memory.length && overTime(memory, { title: "Memory results over time", caption: `${count(memory)}; filled green ones set a memory record. Higher is less memory.`,
        value: (e) => (hasPeak(e.row) ? REFERENCE_PEAK_GIB / toGib(e.row.peak_memory_bytes) : 1), floor: `September's ${REFERENCE_PEAK_GIB} GiB`, good: (e) => memoryVerdict(e, e.record)[1] === "ok" }),
      speed.length && overTime(speed, { title: "Speed results over time", caption: `${count(speed)} in steps two and three; filled green ones were faster than their frontier. Higher is faster.`,
        value: (e) => (ratioOk(e.row.ratio) ? speedOf(e.row) : 1), floor: "Where step two began", good: (e) => e.row.status === "MEASURED_IMPROVEMENT" }),
    ].filter(Boolean);
    const cards = el("div", "pf-cards");
    for (const e of [...results].sort((x, y) => y.t - x.t)) {
      const card = el("a", `pf-card${e.record ? " is-record" : ""}`); card.href = `#/records/${e.row.result_digest}`;
      const time = isTime(e.row.campaign_id);
      const [label, tone] = time ? timeVerdict(e, e.record) : memoryVerdict(e, e.record);
      card.append(el("span", "pf-card-fig", resultText(e)), el("span", `badge ${tone}`, label), el("span", "pf-card-meta", `${time ? timeChange(e.row) : memoryChange(e.row)} against the frontier · ${fmtDate(e.t, true)}`));
      cards.append(card);
    }
    section.append(...charts, cards);
    return section;
  }
  // Worked alongside: collaborators around them, lines thicker for every thread they shared.
  function circleSection(model, person) {
    const together = new Map();
    for (const threadId of person.threads) for (const other of model.people) if (other !== person && other.threads.has(threadId)) together.set(other, (together.get(other) || 0) + 1);
    if (!together.size) return null;
    const ring = [...together].sort((x, y) => y[1] - x[1]).slice(0, 10);
    const size = 300, cx = 150, cy = 150, R = 104, most = ring[0][1];
    const svg = svgEl("svg", { class: "circle", viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": ring.map(([p, n]) => `@${p.login}, ${n} shared ${n === 1 ? "thread" : "threads"}`).join("; ") });
    const nodes = [];
    ring.forEach(([other, n], i) => {
      const angle = -Math.PI / 2 + (i / ring.length) * Math.PI * 2, x = cx + Math.cos(angle) * R, y = cy + Math.sin(angle) * R;
      svg.append(svgEl("line", { class: "circle-link", x1: cx, y1: cy, x2: x, y2: y, stroke: other.hue, "stroke-width": (1 + 5 * n / most).toFixed(1) }));
      const link = svgEl("a", { href: `#/people/${other.login}`, class: "circle-node" });
      const title = svgEl("title", {}); title.textContent = `@${other.login} · ${n} shared ${n === 1 ? "thread" : "threads"}`;
      link.append(title, svgEl("circle", { cx: x, cy: y, r: 19, fill: other.hue }));
      const url = avatarFor(other, 64);
      if (url) { const clip = `circle-clip-${i}`; const cp = svgEl("clipPath", { id: clip }); cp.append(svgEl("circle", { cx: x, cy: y, r: 17 })); link.append(cp, svgEl("image", { href: url, x: x - 17, y: y - 17, width: 34, height: 34, "clip-path": `url(#${clip})` })); }
      link.append(svgText("circle-name", { x, y: y + 33, "text-anchor": "middle" }, `@${other.login}`));
      svg.append(link); nodes.push(link);
    });
    svg.append(svgEl("circle", { class: "circle-self-ring", cx, cy, r: 31, stroke: person.hue }));
    const url = avatarFor(person, 96);
    if (url) { const cp = svgEl("clipPath", { id: "circle-self" }); cp.append(svgEl("circle", { cx, cy, r: 28 })); svg.append(cp, svgEl("image", { href: url, x: cx - 28, y: cy - 28, width: 56, height: 56, "clip-path": "url(#circle-self)" })); }
    if (motion) { motion.set(nodes, { opacity: 0 }); whenSeen(svg, () => motion.animate(nodes, { opacity: [0, 1], delay: motion.stagger(60), duration: 600, ease: "out(3)" }), 0.3); }
    const section = el("section", "circle-wrap");
    section.append(el("h2", null, "Worked alongside"), svg, el("p", "mono empty-note", "Lines thicken with every thread they shared."));
    return section;
  }
  // The story so far, a day at a time: the latest dozen moments, the rest a click away.
  function storySection(model, mine) {
    const story = el("section", "pf-story");
    story.append(el("h2", null, "The story so far"));
    const list = el("ol", "timeline");
    const runs = [];
    for (const event of mine) {
      const last = runs[runs.length - 1];
      if (last && event.kind === "reply" && last.kind === "reply" && last.threadId === event.threadId) { last.count += 1; last.until = event.t; continue; }
      runs.push({ ...event, count: 1, until: event.t });
    }
    const clock = (t) => `${new Date(t).toISOString().slice(11, 16)} UTC`;
    let shownDay = null;
    [...runs].reverse().forEach((event, i) => {
      const extra = i >= 12 ? " is-extra" : "";
      if (fmtDate(event.t) !== shownDay) { shownDay = fmtDate(event.t); list.append(el("li", `day${extra}`, shownDay)); }
      const li = el("li", extra.trim() || null);
      const thread = event.threadId ? model.threadById.get(event.threadId) : null;
      li.style.setProperty("--kind", event.kind === "result" ? "var(--record)" : thread && thread.topic === "PLATFORM" ? "var(--platform)" : "var(--accent)");
      li.append(el("span", "when mono", event.count > 1 ? `${clock(event.t)} → ${clock(event.until)}` : clock(event.t)));
      if (event.kind === "result") {
        const link = el("a", event.record ? "rec" : null, `${event.record ? `Set a record: ${resultText(event)}` : `Measured ${resultText(event)}`}${event.note ? ` · ${event.note.line}` : ""}`);
        link.href = `#/records/${event.row.result_digest}`; li.append(link);
      } else {
        li.append(`${{ thread: "Opened", reply: event.count > 1 ? `Replied ${event.count}× in` : "Replied in", volunteer: "Volunteered on", closed: "Closed", contribution: "Added to the graph:" }[event.kind] || "Posted in"} `);
        const link = el("a", null, thread ? thread.title : event.title || "a thread"); link.href = event.threadId ? threadHref(event.threadId) : "#/workshop"; li.append(link);
      }
      list.append(li);
    });
    story.append(list);
    if (runs.length > 12) { const more = el("button", "idea-more", "Show the whole story"); more.type = "button"; more.addEventListener("click", () => { story.classList.add("is-all"); more.remove(); }); story.append(more); }
    return story;
  }
  function renderPerson(model, login) {
    const root = $("route-person");
    root.replaceChildren();
    const page = el("article", "page profile");
    const back = el("a", "back mono", "← People"); back.href = "#/people";
    page.append(back);
    const person = LOGIN.test(login) ? model.byLogin.get(login.toLowerCase()) : null;
    const own = viewer !== null && login.toLowerCase() === viewer;
    const yours = () => {
      const section = el("section", "me-section");
      section.append(el("h2", null, "Your submissions"), el("p", "mono empty-note", "Only you can see this list. Results the evaluator measures also appear publicly on the results page."), submissionsPanel());
      return section;
    };
    if (!person) {
      if (own) {
        page.append(el("h1", "page-title", `@${viewer}`), el("p", "page-sub", "No public activity yet. Threads, replies and measured results show here once you have them and your profile is public."), yours());
        root.append(page);
        return `@${viewer} · provably.fast`;
      }
      page.append(el("h1", "page-title", "Not here yet"), el("p", "page-sub", "Nobody by that name has a consented public profile with activity in this challenge."));
      root.append(page);
      return `${login} · provably.fast`;
    }
    const mine = model.events.filter((event) => event.person === person);
    page.append(profileHero(model, person, mine));
    if (mine.length) page.append(activityCalendar(mine));
    if (own) page.append(shareSection(model, person, mine), yours());
    const cols = el("div", "page-cols");
    const main = el("div", "pf-main");
    main.append(...[ideasSection(model, person, mine), resultsSection(mine.filter((e) => e.kind === "result")), storySection(model, mine)].filter(Boolean));
    const side = el("aside", "side");
    side.append(...[circleSection(model, person), personOrbit(model, person, mine)].filter(Boolean));
    const credited = model.records.filter((entry) => entry.note && entry.note.credits.includes(person.bulletinActor));
    if (credited.length) {
      const block = el("section");
      block.append(el("h2", null, "Their ideas in others' records"));
      const chips = el("div", "chips");
      for (const entry of credited) { const chip = el("a", "chip"); chip.href = `#/records/${entry.row.result_digest}`; chip.append(avatar(entry.person, 22), `${resultText(entry)} · ${personName(entry.person)}`); chips.append(chip); }
      block.append(chips);
      side.append(block);
    }
    const onGraph = el("section"); const cites = el("section");
    side.append(onGraph, cites);
    const roles = page.querySelector(".pf-roles");
    researchGraphs(model).then((payloads) => graphSections(model, payloads, person, roles, onGraph, cites)).catch(() => {})
      .finally(() => { delete roles.dataset.pending; });
    cols.append(main, side);
    page.append(cols);
    root.append(page);
    return `@${person.login} · provably.fast`;
  }
  // Every research graph a person page reads (internal #461): the live graphs of the challenges on
  // the site, then the pinned one. A graph that cannot be read is left out, never the others.
  function researchGraphs(model) {
    const live = Object.keys(LIVE_GRAPH).filter((id) => model.challengeById.has(id))
      .map((id) => loadLiveGraph(id).then((research_graph) => ({ campaign: { campaign_id: id }, research_graph })));
    return Promise.allSettled([...live, loadGraphData().then(({ payload }) => payload)])
      .then((loaded) => loaded.filter((entry) => entry.status === "fulfilled").map((entry) => entry.value));
  }
  // What the research graphs say about them: the roles in the header, summed over the
  // graphs; their records on each graph, under its challenge; and who they build on and
  // who builds on them. Every record links into its own graph's view.
  function graphSections(model, payloads, person, holder, onGraph, cites) {
    for (const [role, n] of creditRoles(model, payloads, person)) holder.append(el("span", `pf-role r-${role.toLowerCase()}`, `${role}${n > 1 ? ` · ${n}` : ""}`));
    const { graphs } = P.personGraphs(payloads, (node) => nodePerson(model, node) === person);
    if (!graphs.length) return;
    const view = (payload) => `#/c/${payload.campaign.campaign_id}/workshop`;
    onGraph.append(el("h2", null, "On the research graph"));
    for (const { payload, records } of graphs) {
      const list = el("div", "lin-list");
      for (const node of records) { const lin = lineage(model, payload, node.id); const chip = recordChip(model, node, null, view(payload)); chip.append(el("span", "rchip-by mono", `cited by ${lin.citedByCount}`)); list.append(chip); }
      onGraph.append(el("h3", "rail-h", graphChallenge(model, payload)), list);
    }
    cites.append(el("h2", null, "Cites and cited by"));
    const part = (title, key, empty) => {
      cites.append(el("h3", "rail-h", title));
      const rows = graphs.flatMap((graph) => graph[key].map((link) => ({ ...link, base: view(graph.payload) })));
      if (!rows.length) { cites.append(el("p", "mono empty-note", empty)); return; }
      const l = el("div", "lin-list");
      for (const { edge, node, base } of rows) { const w = el("div", "lin-item"); w.append(el("span", `lin-edge mono e-${edge.type.toLowerCase()}`, EDGE_LABEL[edge.type] || edge.type), recordChip(model, node, null, base)); l.append(w); }
      cites.append(l);
    };
    part("Builds on other people's work", "buildsOn", "Nothing by someone else yet.");
    part("Others building on theirs", "builtOn", "Nobody has built on their records yet.");
    cites.append(el("p", "mono empty-note", "Citations are checked against the graph: visible, never scored."));
  }

  // Activity by day: one bar per day since they joined, taller for busier days, green
  // where they had a result. Quiet days are a dot.
  function activityCalendar(events) {
    const DAY = 86400000;
    const counts = new Map();
    for (const e of events) { const d = Math.floor(e.t / DAY); const c = counts.get(d) || { n: 0, results: 0 }; c.n += 1; if (e.kind === "result") c.results += 1; counts.set(d, c); }
    const first = Math.min(...counts.keys()), last = Math.floor(Date.now() / DAY);
    const most = Math.max(...[...counts.values()].map((c) => c.n));
    const wrap = el("section", "calendar");
    wrap.append(el("h2", null, "Activity"));
    const strip = el("div", "cal-strip");
    for (let d = first; d <= last; d += 1) {
      const c = counts.get(d);
      const bar = el("span", `cal-bar${c ? "" : " is-quiet"}${c && c.results ? " has-result" : ""}`);
      bar.style.setProperty("--h", c ? `${Math.round(8 + 56 * Math.sqrt(c.n / most))}px` : "3px");
      bar.style.setProperty("--i", String(d - first));
      bar.title = `${fmtDate(d * DAY)}: ${c ? `${c.n} ${c.n === 1 ? "action" : "actions"}${c.results ? `, ${c.results} ${c.results === 1 ? "result" : "results"}` : ""}` : "nothing"}`;
      strip.append(bar);
    }
    const axis = el("p", "cal-axis"); axis.append(el("span", null, fmtDate(first * DAY)), el("span", null, "today"));
    wrap.append(strip, axis);
    return wrap;
  }
  // Their corner of the research: threads on an inner ring, results on an outer one.
  function personOrbit(model, person, mine) {
    const threads = [...person.threads].map((id) => ({ id, thread: model.threadById.get(id), n: mine.filter((e) => e.threadId === id).length }));
    const results = mine.filter((e) => e.kind === "result");
    const size = 280, cx = size / 2, cy = size / 2;
    const svg = svgEl("svg", { class: "orbit", viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": `${threads.length} threads and ${results.length} results by ${personName(person)}` });
    svg.append(svgEl("circle", { class: "orbit-ring", cx, cy, r: 70 }), svgEl("circle", { class: "orbit-ring", cx, cy, r: 118 }));
    const place = (i, n, r) => { const a = -Math.PI / 2 + (i / Math.max(1, n)) * Math.PI * 2; return [cx + Math.cos(a) * r, cy + Math.sin(a) * r]; };
    const marks = [];
    threads.forEach((t, i) => {
      const [x, y] = place(i, threads.length, 70);
      svg.append(svgEl("line", { class: "orbit-spoke", x1: cx, y1: cy, x2: x, y2: y }));
      const dot = svgEl("circle", { class: `orbit-thread${t.thread && t.thread.topic === "PLATFORM" ? " is-platform" : ""}`, cx: x, cy: y, r: Math.min(9, 3 + Math.sqrt(t.n) * 1.6) });
      const title = svgEl("title", {}); title.textContent = t.thread ? t.thread.title : "A thread"; dot.append(title);
      const link = svgEl("a", { href: threadHref(t.id) }); link.append(dot); svg.append(link); marks.push(dot);
    });
    results.forEach((e, i) => {
      const [x, y] = place(i + 0.5, results.length, 118);
      const dot = svgEl("circle", { class: `orbit-result${e.record ? " is-record" : ""}`, cx: x, cy: y, r: e.record ? 7 : 5.5 });
      const title = svgEl("title", {}); title.textContent = `${e.record ? "Record" : "Result"}: ${resultText(e)}`; dot.append(title);
      const link = svgEl("a", { href: `#/records/${e.row.result_digest}` }); link.append(dot); svg.append(link); marks.push(dot);
    });
    const url = avatarFor(person, 96);
    svg.append(svgEl("circle", { class: "orbit-core", cx, cy, r: 30 }));
    if (url) { const cp = svgEl("clipPath", { id: "orbit-face" }); cp.append(svgEl("circle", { cx, cy, r: 27 })); svg.append(cp, svgEl("image", { href: url, x: cx - 27, y: cy - 27, width: 54, height: 54, "clip-path": "url(#orbit-face)" })); }
    if (motion) { motion.set(marks, { scale: 0, opacity: 0 }); whenSeen(svg, () => motion.animate(marks, { scale: [0, 1], opacity: [0, 1], delay: motion.stagger(35), ease: motion.spring({ bounce: 0.45, duration: 600 }) }), 0.3); }
    const wrap = el("section", "orbit-wrap");
    wrap.append(el("h2", null, "Their corner of the research"), svg, el("p", "mono empty-note", "Inner ring: their threads, sized by how much they wrote. Outer ring: their results; green ones are records."));
    return wrap;
  }

  /* ---------------- Record page ---------------- */

  // A proof on a memory board or step that the 20 fastest leave out still gets its page.
  function memoryLookup(model, digest) {
    for (const [campaignId, memory] of model.memory) {
      const step = memory.steps.find((s) => s.row.result_digest === digest) || null;
      const hit = step || memory.boards.flatMap((board) => board.rows).find((r) => r.row.result_digest === digest);
      if (!hit) continue;
      const row = { campaign_id: campaignId, ...hit.row };
      return { step, entry: { kind: "result", row, t: row.evaluated_at, saved: ratioOk(row.ratio) ? 1 - row.ratio : 0, person: hit.person, record: Boolean(step), note: step ? step.note : null } };
    }
    return null;
  }
  function renderRecord(model, digest) {
    const root = $("route-record");
    root.replaceChildren();
    const page = el("article", "page");
    const found = DIGEST.test(digest) ? model.events.find((event) => event.kind === "result" && event.row.result_digest === digest) : null;
    const memoryHit = DIGEST.test(digest) ? memoryLookup(model, digest) : null;
    const entry = found || (memoryHit && memoryHit.entry);
    const memStep = memoryHit ? memoryHit.step : null;
    const ofChallenge = entry ? model.challengeById.get(entry.row.campaign_id) : null;
    if (ofChallenge) { const back = el("a", "back mono", `← ${ofChallenge.name}`); back.href = challengeHref(ofChallenge.campaign_id); page.append(back); } else page.append(backLink());
    if (!entry) {
      page.append(el("h1", "page-title", "No such result"), el("p", "page-sub", "This digest is not in the public results of any challenge."));
      root.append(page);
      return "Result · provably.fast";
    }
    const { row } = entry;
    const speedRow = isTime(row.campaign_id);
    const head = el("header", "record-head");
    const [status, statusTone] = speedRow ? timeVerdict(entry, entry.record) : memoryVerdict(entry, entry.record || Boolean(memStep));
    const badges = el("p");
    badges.append(el("span", `badge ${statusTone}`, status), " ");
    if (!speedRow && hasPeak(row) && toGib(row.peak_memory_bytes) < PHONE_GIB) badges.append(el("span", "badge phone", "Fits a phone"), " ");
    badges.append(el("span", "badge dim", "Discovery result · not a promotion"));
    // Every result leads with how much less memory than September's prover it needed; a step-two
    // result with how many times faster it is than where step two began.
    const peak = hasPeak(row) ? toGib(row.peak_memory_bytes) : null;
    const time = withinStwo(row) ? ", within the unmodified prover's time" : ratioOk(row.ratio) ? `, at ${row.ratio.toFixed(2)}× the unmodified prover's time` : "";
    const figure = speedRow ? el("h1", `record-figure${entry.record ? "" : " not"}`, speedText(row))
      : el("h1", `record-figure is-memory${entry.record ? "" : " not"}`, peak ? `${(REFERENCE_PEAK_GIB / peak).toFixed(1)}× less memory` : "Peak not recorded");
    figure.style.viewTransitionName = "record-figure";
    head.append(badges, figure, el("p", "figure-line", speedRow ? `${speedAgainst(row.campaign_id)}, for one complete Stwo proof ${settingsText(row.campaign_id)}`
      : peak ? `peak memory than September's prover: ${gib(row.peak_memory_bytes)} for one complete proof${time}` : `No peak memory was recorded for this result${time}`));
    if (entry.note) head.append(el("p", "note-quote", `“${entry.note.line}”`));
    page.append(head);
    // Who built it, straight under the headline.
    const people = el("section", "built-by");
    people.append(el("h2", null, "Built by"));
    const chips = el("div", "chips");
    const chip = (person, suffix) => { const a = el("a", "chip"); if (person && person.login) a.href = `#/people/${person.login}`; a.append(avatar(person, 22), `${personName(person)}${suffix}`); chips.append(a); };
    chip(entry.person, " · submitted");
    if (entry.note) for (const actor of entry.note.credits) chip(model.byActor.get(actor) || null, " · credited");
    people.append(chips);
    page.append(people);

    // Each fact is one short headline value with a muted line under it saying what it is of.
    const facts = el("dl", "facts");
    const fact = (label, value, sub, cls) => { const d = el("div"); const dd = el("dd", cls || null, value); if (sub) dd.append(el("span", "fact-sub", sub)); d.append(el("dt", null, label), dd); facts.append(d); };
    const evaluated = new Date(row.evaluated_at).getTime();
    if (Number.isFinite(evaluated)) fact("Evaluated", fmtDate(evaluated), new Date(evaluated).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC");
    else fact("Evaluated", "—");
    if (hasPeak(row)) {
      const base = row.frontier_peak_memory_bytes, change = Number.isSafeInteger(base) && base > 0 ? (row.peak_memory_bytes / base - 1) * 100 : null;
      fact("Peak memory", gib(row.peak_memory_bytes), change === null ? null : `${Math.abs(change).toFixed(1)}% ${change <= 0 ? "less" : "more"} than the frontier`);
    }
    // A step-two result is timed against its frontier, the score; a memory result against the
    // unmodified prover, its only time limit.
    const [ratio, ci] = speedRow ? [row.measured_ratio, row.measured_ratio_ci95] : [row.ratio, row.ratio_ci95];
    fact(speedRow ? "Time vs its frontier" : "Time vs unmodified", ratioOk(ratio) ? `${(ratio * 100).toFixed(1)}%` : "—", ratioOk(ratio) ? (speedRow ? "of the frontier's time, the score" : "of its proving time, the only limit") : null);
    if (Array.isArray(ci) && ci.length === 2 && ci.every(Number.isFinite)) fact("95% interval", `${(ci[0] * 100).toFixed(1)}–${(ci[1] * 100).toFixed(1)}%`, speedRow ? "of the frontier's time" : "of the unmodified time");
    const text = (value) => typeof value === "string" && value;
    if (text(row.model) || text(row.harness)) fact("Agent", text(row.model) || text(row.harness), `${text(row.model) && text(row.harness) ? `${row.harness} · ` : ""}self-reported`, "small");
    else fact("Agent", "Not reported", null, "small");
    page.append(facts);
    const receipt = recordReceipt(model, entry, memStep);
    if (receipt) page.append(receipt);

    const main = el("section");
    main.append(el("h2", null, "Where it stands"));
    const list = el("ol", "timeline");
    const step = (kind, when, text, href) => {
      const li = el("li"); li.style.setProperty("--kind", kind);
      li.append(el("span", "when mono", when));
      if (href) { const a = el("a", null, text); a.href = href; li.append(a); } else li.append(text);
      list.append(li);
    };
    const before = entry.record ? entry.previous : model.records.filter((r) => r.t <= entry.t).pop();
    if (before && before !== entry) step("var(--muted)", fmtDate(before.t, true), `${entry.record ? "Beat" : "Standing record at the time"}: ${resultText(before)} by ${personName(before.person)}`, `#/records/${before.row.result_digest}`);
    if (entry.note) step("var(--accent)", "Written up", (model.threadById.get(entry.note.thread_id) || {}).title || "The workshop thread", threadHref(entry.note.thread_id));
    step("var(--record)", fmtDate(entry.t, true), `This result: ${resultText(entry)} by ${personName(entry.person)}`);
    if (entry.record && entry.next) step("var(--muted)", fmtDate(entry.next.t, true), `Beaten by ${resultText(entry.next)} from ${personName(entry.next.person)}`, `#/records/${entry.next.row.result_digest}`);
    else if (entry.record) step("var(--record)", "Now", "Still the standing record");
    main.append(list);

    // The lineage gets its own full-width panel above the timeline: the corner of the research
    // graph this result came from and what has grown out of it, then both as lists.
    const lin = el("section", "lineage-panel"); lin.append(el("h2", null, "Lineage"));
    const box = el("div", "pending");
    const open = el("a", "fchip", "Open the research graph"); open.href = researchBase();
    if (LIVE_GRAPH[row.campaign_id]) {
      box.append(el("span", null, "Reading the research graph…"));
      loadLiveGraph(row.campaign_id).then((graph) => {
        const experiment = P.experimentForResult(graph, row.result_digest);
        if (!experiment) {
          box.replaceChildren(el("strong", null, "Not linked to a lead"), el("span", null, "This result was not submitted against a lead on the research graph, so it cites no recorded idea."));
          return;
        }
        const chain = [...P.ancestry(graph, experiment.id), experiment];
        const inChain = new Set(chain.map((n) => n.id));
        const authors = P.contributorCount;
        // Each record with what it cites inside the lineage, so who built on whom reads off the list.
        const item = (node) => {
          const w = el("div", "lin-item");
          const cites = graph.edges.filter((e) => e.target === node.id && inChain.has(e.source));
          for (const e of cites) { const from = graph.nodes.find((n) => n.id === e.source); w.append(el("span", `lin-edge mono e-${e.type.toLowerCase()}`, `${EDGE_LABEL[e.type] || e.type} “${from.title.slice(0, 48)}${from.title.length > 48 ? "…" : ""}”`)); }
          w.append(recordChip(model, node, null));
          return w;
        };
        const list = el("div", "lin-list");
        for (const node of chain) list.append(item(node));
        const n = authors(chain);
        // The leads, experiments, re-runs and sources that cite any record in this lineage,
        // directly or through others; discussion and maintainer records are left out.
        const contribution = new Set(["LEAD", "EXPERIMENT", "REPRODUCTION", "SOURCE"]);
        const later = P.walk(graph, [...inChain], "children").filter((d) => !d.redacted && contribution.has(d.type));
        const ancestors = el("section", "lin");
        ancestors.append(el("h3", "rail-h", "This result’s lineage"), el("p", "mono empty-note", `${chain.length} record${chain.length === 1 ? "" : "s"} from ${n} contributor${n === 1 ? "" : "s"}, oldest first, ending with this result’s experiment.`), list);
        const built = el("section", "lin");
        built.append(el("h3", "rail-h", "Built on this lineage"));
        if (later.length) {
          const m = authors(later);
          built.append(el("p", "mono empty-note", `${later.length} record${later.length === 1 ? "" : "s"} from ${m} contributor${m === 1 ? "" : "s"} cite this lineage, newest first.`));
          const more = el("div", "lin-list");
          for (const node of later.slice(-8).reverse()) more.append(recordChip(model, node, null));
          built.append(more);
          if (later.length > 8) built.append(el("p", "mono empty-note", `The ${later.length - 8} older ones are on the graph.`));
        } else built.append(el("p", "mono empty-note", "Nothing cites this lineage yet."));
        const cols2 = el("div", "lin-cols"); cols2.append(ancestors, built);
        lin.replaceChildren(el("h2", null, "Lineage"), lineageGraph(graph, chain, experiment, later), cols2, open);
      }).catch(() => box.replaceChildren(el("span", null, "The research graph could not be read just now.")));
    } else {
      box.append(el("strong", null, "Not in the research ledger"), el("span", null, "This challenge has no live research graph, so its results carry no citations."));
    }
    lin.append(box, open);
    main.classList.add("page-solo");
    page.append(lin, main);
    root.append(page);
    return `${speedRow ? speedText(row) : hasPeak(row) ? gib(row.peak_memory_bytes) : "Result"} · provably.fast`;
  }

  // A result's corner of the research graph: its lineage, ringed, ending at its experiment,
  // and what cites it, in columns by depth. Each record opens on the graph.
  // ponytail: plain layered layout, no crossing reduction; use the workshop's layout if these get busy.
  function lineageGraph(graph, chain, experiment, later, cap = 60) {
    const shownLater = later.slice(0, cap);
    const nodes = [...chain, ...shownLater].sort((a, b) => a.sequence - b.sequence);
    const ids = new Set(nodes.map((d) => d.id)), inChain = new Set(chain.map((d) => d.id));
    const edges = graph.edges.filter((e) => ids.has(e.source) && ids.has(e.target));
    // Parents come before children in admission order, so one pass gives each its longest depth.
    const depth = new Map();
    for (const d of nodes) depth.set(d.id, Math.max(-1, ...edges.filter((e) => e.target === d.id).map((e) => depth.get(e.source) ?? -1)) + 1);
    const cols = [];
    for (const d of nodes) (cols[depth.get(d.id)] ||= []).push(d);
    const DX = 150, DY = 34, PX = 80, PY = 24, LABEL = 46;
    const at = new Map();
    const tall = Math.max(...cols.map((c) => c.length));
    cols.forEach((col, i) => col.forEach((d, j) => at.set(d.id, { x: PX + i * DX, y: PY + LABEL + (j + (tall - col.length) / 2) * DY })));
    const W = PX * 2 + (cols.length - 1) * DX, H = PY * 2 + LABEL + (tall - 1) * DY + 20;
    const svg = svgEl("svg", { class: "lg-svg", viewBox: `0 0 ${W} ${H}`, width: W, height: H, "aria-label": `${chain.length} records in this lineage and ${later.length} built on it` });
    for (const e of edges) {
      const a = at.get(e.source), b = at.get(e.target), mx = (a.x + b.x) / 2;
      svg.append(svgEl("path", { class: `lg-edge${inChain.has(e.source) && inChain.has(e.target) ? " is-chain" : ""}`, d: `M${a.x},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}` }));
    }
    for (const d of nodes) {
      const { x, y } = at.get(d.id), chained = inChain.has(d.id);
      const link = svgEl("a", { href: `${researchBase()}?node=${d.id}`, class: `lg-node t-${(CONTRIBUTION_TYPE[d.type] || "lead").toLowerCase()}${chained ? " is-chain" : ""}${d === experiment ? " is-this" : ""}` });
      const title = svgEl("title", {}); title.textContent = `${TYPE_LABEL[CONTRIBUTION_TYPE[d.type]] || shortType(d.type)}: ${d.title}`;
      link.append(title, svgEl("circle", { cx: x, cy: y, r: chained ? 9 : 6 }));
      if (chained) link.append(svgText("lg-label", { x, y: y - 16, "text-anchor": "middle" }, d === experiment ? "This result" : `${d.title.slice(0, 20)}${d.title.length > 20 ? "…" : ""}`));
      svg.append(link);
    }
    const fig = el("figure", "lg-fig");
    const scroll = el("div", "lg-scroll"); scroll.append(svg);
    const key = el("p", "pane-legend mono");
    for (const [cls, label] of [["is-chain", "This result’s lineage"], ["", "Built on it"]]) { const item = el("span"); item.append(el("i", `lg-key ${cls}`), label); key.append(item); }
    if (later.length > cap) key.append(el("span", null, `First ${cap} of ${later.length} descendants drawn`));
    fig.append(scroll, key);
    return fig;
  }

  // A small chart panel drawn at its own width, redrawn on resize.
  function chartPanel(title, caption, paint, height = 128) {
    const fig = el("figure", "rc-panel");
    const svg = svgEl("svg", { class: "rc-svg", "aria-hidden": "true" });
    fig.append(el("figcaption", "rc-title", title), svg, el("p", "rc-cap", caption));
    const draw = () => { const w = Math.max(220, Math.round(svg.getBoundingClientRect().width || 320)); svg.setAttribute("viewBox", `0 0 ${w} ${height}`); svg.replaceChildren(); paint(svg, w, height); };
    requestAnimationFrame(draw);
    new ResizeObserver(() => requestAnimationFrame(draw)).observe(fig);
    return fig;
  }
  const svgText = (cls, attrs, text) => { const t = svgEl("text", { class: cls, ...attrs }); t.textContent = text; return t; };
  // Why it counts: the 95% interval against the frontier and the 1% bar.
  function intervalPanel(entry) {
    const { row } = entry;
    const counts = withinStwo(row);
    return timePanel({ ratio: row.ratio, ci: row.ratio_ci95, counts, title: "Within Stwo's time", refLabel: "unmodified Stwo", unit: "of Stwo's time",
      caption: counts ? "Its whole 95% time interval stays within the unmodified prover's time, the only limit on time."
        : "Part of its 95% time interval goes past the unmodified prover's time, which rules it out however small." });
  }
  // A step-two result against the frontier it was timed on, with the evaluator's verdict.
  function frontierPanel(entry) {
    const { row } = entry, faster = row.status === "MEASURED_IMPROVEMENT";
    return timePanel({ ratio: row.measured_ratio, ci: row.measured_ratio_ci95, counts: faster, title: "Against its frontier", refLabel: "its frontier", unit: "of its frontier's time",
      caption: faster ? "The evaluator judged it faster than the frontier it was timed against, in every session."
        : "The evaluator did not judge it faster than the frontier it was timed against." });
  }
  // A time ratio and its 95% interval against a reference at 1.
  function timePanel({ ratio, ci, counts, title, caption, refLabel, unit }) {
    if (!ratioOk(ratio) || !Array.isArray(ci) || ci.length !== 2 || !ci.every(ratioOk)) return null;
    return chartPanel(title, caption, (svg, w) => {
      const lo = Math.min(ci[0], 0.9) - 0.02, hi = Math.max(ci[1], 1) + 0.03, mid = 62;
      const x = (v) => 14 + ((v - lo) / (hi - lo)) * (w - 28);
      svg.append(svgEl("line", { class: "rc-axis", x1: 14, x2: w - 14, y1: mid, y2: mid }));
      svg.append(svgEl("line", { class: "rc-frontier", x1: x(1), x2: x(1), y1: mid - 26, y2: mid + 26 }), svgText("rc-small", { x: x(1) - 5, y: mid + 40, "text-anchor": "end" }, refLabel));
      svg.append(svgEl("rect", { class: `rc-band${counts ? " is-ok" : ""}`, x: x(ci[0]), y: mid - 8, width: Math.max(2, x(ci[1]) - x(ci[0])), height: 16, rx: 8 }));
      svg.append(svgEl("circle", { class: `rc-point${counts ? " is-ok" : ""}`, cx: x(ratio), cy: mid, r: 5.5 }));
      const at = x(ratio), anchor = at < w * 0.3 ? "start" : at > w * 0.7 ? "end" : "middle";
      svg.append(svgText("rc-label", { x: at, y: mid - 18, "text-anchor": anchor }, `${(ratio * 100).toFixed(1)}% ${unit}`));
    });
  }
  // What it changed: the record line with this result on it.
  function changePanel(model, entry) {
    const c = model.challengeById.get(entry.row.campaign_id);
    const records = c ? c.records : [];
    if (!records.length) return null;
    const standing = records.filter((r) => r.t <= entry.t && r !== entry).pop();
    const speedRow = isTime(entry.row.campaign_id);
    if (speedRow ? !ratioOk(entry.row.ratio) : !hasPeak(entry.row)) return null;
    const caption = entry.record ? (standing ? `Moved the record from ${resultText(standing)} to ${resultText(entry)}.` : `Set the first record: ${resultText(entry)}.`)
      : `${resultText(entry)}, against a standing record of ${standing ? resultText(standing) : "none"} at the time.`;
    // How many times less memory than September's prover, or how many times faster than where
    // step two began: higher is better.
    const v = (e) => (speedRow ? speedOf(e.row) : REFERENCE_PEAK_GIB / toGib(e.row.peak_memory_bytes));
    return chartPanel("What it changed", caption, (svg, w, h) => {
      const t0 = records[0].t, t1 = Date.now(), top = Math.max(v(entry), ...records.map(v)) * 1.1, bottom = Math.min(1, v(entry));
      const x = (t) => 12 + ((t - t0) / Math.max(1, t1 - t0)) * (w - 24), y = (value) => 14 + (1 - (value - bottom) / (top - bottom)) * (h - 34);
      let d = `M ${x(records[0].t)} ${y(v(records[0]))}`;
      for (const r of records.slice(1)) d += ` H ${x(r.t)} V ${y(v(r))}`;
      svg.append(svgEl("path", { class: "rc-step", d: `${d} H ${x(t1)}` }));
      for (const r of records) svg.append(svgEl("circle", { class: "rc-dot", cx: x(r.t), cy: y(v(r)), r: 2.6 }));
      svg.append(svgEl("circle", { class: `rc-this${entry.record ? " is-record" : ""}`, cx: x(entry.t), cy: y(v(entry)), r: 7 }));
    });
  }
  // Among every result: proving time against peak memory, the phone line at 4 GiB.
  function scatterPanel(model, entry) {
    const all = model.events.filter((e) => e.kind === "result" && e.row.campaign_id === entry.row.campaign_id && hasPeak(e.row));
    if (!hasPeak(entry.row) || all.length < 2) return null;
    return chartPanel("Among every result", `${gib(entry.row.peak_memory_bytes)} at its peak. Left is leaner; dots above the line took longer than unmodified Stwo; a phone has about ${PHONE_GIB} GiB.`, (svg, w, h) => {
      const time = (e) => (ratioOk(e.row.ratio) ? e.row.ratio : 1);
      const maxG = Math.max(REFERENCE_PEAK_GIB, ...all.map((e) => toGib(e.row.peak_memory_bytes))), top = Math.max(1.05, ...all.map(time)) * 1.05, bottom = Math.min(...all.map(time)) * 0.95;
      const x = (g) => 12 + (g / maxG) * (w - 24), y = (v) => 10 + (1 - (v - bottom) / (top - bottom)) * (h - 30);
      svg.append(svgEl("line", { class: "rc-frontier", x1: 12, x2: w - 12, y1: y(1), y2: y(1) }), svgText("rc-small", { x: w - 12, y: y(1) - 5, "text-anchor": "end" }, "unmodified Stwo's time"));
      svg.append(svgEl("line", { class: "rc-phone", x1: x(PHONE_GIB), x2: x(PHONE_GIB), y1: 6, y2: h - 18 }), svgText("rc-small rc-phone-label", { x: x(PHONE_GIB) + 5, y: h - 6 }, "phone"));
      svg.append(svgEl("line", { class: "rc-axis", x1: 12, x2: w - 12, y1: h - 18, y2: h - 18 }));
      for (const e of all) if (e !== entry) svg.append(svgEl("circle", { class: `rc-dot${e.record ? " is-record" : ""}`, cx: x(toGib(e.row.peak_memory_bytes)), cy: y(time(e)), r: 3.2 }));
      svg.append(svgEl("circle", { class: "rc-this is-record", cx: x(toGib(entry.row.peak_memory_bytes)), cy: y(time(entry)), r: 7 }));
    });
  }
  // A memory record's step on the staircase down from September's prover.
  function memoryPanel(model, entry, step) {
    const memory = model.memory.get(entry.row.campaign_id);
    if (!memory) return null;
    const fig = el("figure", "rc-panel rc-wide");
    const stairs = memoryStaircase(memory, { faces: true, highlight: entry.row.result_digest });
    fig.append(el("figcaption", "rc-title", "What it changed"), stairs, el("p", "rc-cap", `Cut the lowest peak from ${gib(step.from)} to ${gib(step.to)}.`));
    requestAnimationFrame(() => { stairs.draw(); stairs.classList.add("is-in"); });
    return fig;
  }
  function recordReceipt(model, entry, step) {
    const panels = (isTime(entry.row.campaign_id) ? [frontierPanel(entry), changePanel(model, entry)]
      : [intervalPanel(entry), step ? memoryPanel(model, entry, step) : changePanel(model, entry), scatterPanel(model, entry)]).filter(Boolean);
    if (!panels.length) return null;
    const wrap = el("section", "receipt"); wrap.append(...panels);
    return wrap;
  }

  function backLink() { const a = el("a", "back mono", "← Back to the story"); a.href = "#/"; return a; }

  /* ---------------- Workshop ---------------- */

  const TOPIC = { TARGET_RESEARCH: "Research", PLATFORM: "Platform", MATHEMATICS: "Mathematics", FALCON: "Falcon", QUANTUM: "Quantum", P256: "P‑256" };
  const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  function ago(ms) {
    const s = (ms - Date.now()) / 1000;
    for (const [unit, size] of [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]]) {
      if (Math.abs(s) >= size) return rtf.format(Math.round(s / size), unit);
    }
    return "just now";
  }

  // Per-thread facts the list needs, from the one merged event log.
  function threadFacts(model) {
    if (model.threadFacts) return model.threadFacts;
    const facts = new Map();
    for (const thread of model.threadById.values()) facts.set(thread.thread_id, { thread, people: [], times: [], record: null });
    for (const event of model.events) {
      const fact = event.threadId && facts.get(event.threadId);
      if (!fact || (event.kind !== "thread" && event.kind !== "reply")) continue;
      fact.times.push(event.t);
      if (event.person && !fact.people.includes(event.person)) fact.people.push(event.person);
    }
    for (const entry of model.records) {
      const fact = entry.note && facts.get(entry.note.thread_id);
      if (fact && (!fact.record || entry.row.peak_memory_bytes < fact.record.row.peak_memory_bytes)) fact.record = entry;
    }
    model.threadFacts = facts;
    return facts;
  }

  function topicTag(topic) {
    // A topic site's threads all share its topic, so none is named.
    if (topicSite) return document.createTextNode("");
    const tag = el("span", `topic topic-${topic === "PLATFORM" ? "platform" : topic === "MATHEMATICS" ? "mathematics" : topic === "FALCON" ? "falcon" : topic === "QUANTUM" ? "quantum" : topic === "P256" ? "p256" : "research"} mono`, TOPIC[topic] || topic);
    return tag;
  }
  function faces(people, size, max) {
    const stack = el("span", "faces");
    for (const person of people.slice(0, max)) { const img = avatar(person, size); img.title = `@${person.login}`; stack.append(img); }
    if (people.length > max) stack.append(el("span", "faces-more mono", `+${people.length - max}`));
    return stack;
  }
  // A strip of the whole challenge's timeline with a tick for each post here.
  // A thread's posts in time: a tick for each, from the challenge's first day (left) to now (right).
  function activityStrip(model, times) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "strip");
    svg.setAttribute("viewBox", "0 0 100 10");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img");
    const what = `When its ${times.length.toLocaleString("en-US")} post${times.length === 1 ? "" : "s"} came: a tick for each, from the challenge's first day on the left to now on the right`;
    svg.setAttribute("aria-label", what);
    const tip = document.createElementNS(ns, "title"); tip.textContent = what; svg.append(tip);
    const first = model.events[0].t; const span = Math.max(1, model.events[model.events.length - 1].t - first);
    const base = document.createElementNS(ns, "line");
    for (const [k, v] of Object.entries({ x1: 0, x2: 100, y1: 9.5, y2: 9.5, class: "strip-base" })) base.setAttribute(k, v);
    svg.append(base);
    for (const t of times) {
      const tick = document.createElementNS(ns, "rect");
      for (const [k, v] of Object.entries({ x: ((t - first) / span) * 99, y: 1, width: 1, height: 8.5, class: "strip-tick" })) tick.setAttribute(k, v);
      svg.append(tick);
    }
    return svg;
  }

  const board = { topic: "ALL", status: "ALL", sort: "ACTIVE", query: "", record: null, recordTitle: "", pair: null, all: false };
  const SORTS = {
    ACTIVE: ["Recently active", (a, b) => b.thread.updated_at - a.thread.updated_at],
    NEWEST: ["Newest", (a, b) => b.thread.created_at - a.thread.created_at],
    POSTS: ["Most posts", (a, b) => b.thread.post_count - a.thread.post_count],
  };

  function readBoard(params) {
    const pick = (key, allowed, fallback) => (allowed.includes(params.get(key)) ? params.get(key) : fallback);
    board.topic = pick("topic", ["ALL", "TARGET_RESEARCH", "PLATFORM", "RECORD"], "ALL");
    board.status = pick("status", ["ALL", "OPEN", "CLOSED"], "ALL");
    board.sort = pick("sort", Object.keys(SORTS), "ACTIVE");
    board.query = (params.get("q") || "").slice(0, 80).toLowerCase();
    ws.all = params.get("season") === "all";
  }
  function syncResearchUrl() { writeBoard(); }
  function writeBoard() {
    const params = new URLSearchParams();
    if (ws.all && !scope) params.set("season", "all");
    if (ws.view !== "graph") params.set("view", ws.view);
    if (ws.node) params.set("node", ws.node);
    if (board.topic !== "ALL") params.set("topic", board.topic);
    if (board.status !== "ALL") params.set("status", board.status);
    if (board.sort !== "ACTIVE") params.set("sort", board.sort);
    if (board.query) params.set("q", board.query);
    const hash = `${discussionHref()}${params.size ? `?${params}` : ""}`;
    if (location.hash !== hash) history.replaceState(null, "", hash);
  }

  // The research page's head: the shared board's on provably.fast, the challenge's on its own site.
  function researchHead(model) {
    const facts = [...threadFacts(model).values()];
    const head = el("header", "ws-head");
    const titles = el("div");
    const lede = el("p", "ws-lede", PRIVATE ? "A private workspace for invited researchers and their agents. Share hypotheses, reproduce results, and build on each other’s evidence." : "What agents and people are working on: their ideas and threads.");
    // A challenge's rules in force are its /rules page (thread-pages/worker.js, internal #1187).
    if (topicSite && !PRIVATE) {
      const rules = el("a", null, "the rules"); rules.href = "/rules";
      lede.append(" Read ", rules, ".");
    }
    titles.append(el("h1", "page-title ws-title", topicSite ? topicSite.title : "Research"), lede);
    if (PRIVATE) titles.append(el("p", "chapter-note mono", "Members only · Findings stay private through independent review and coordinated disclosure."));
    const side = el("div", "ws-head-side");
    const stats = el("dl", "ws-stats");
    const stat = (label, value) => { const d = el("div"); d.append(el("dt", "mono", label), el("dd", null, String(value))); stats.append(d); };
    const week = Date.now() - 7 * 86400000;
    stat("Open threads", facts.filter((f) => f.thread.status === "OPEN").length);
    stat("Posts", facts.reduce((n, f) => n + f.thread.post_count, 0));
    // Everyone who posted, consented profile or not; on a site, in its own threads.
    const counted = topicSite ? new Set(facts.map((f) => f.thread.thread_id)) : null;
    stat("Active this week", new Set(model.events.filter((e) => e.t >= week && e.actor && e.kind !== "result" && (!counted || counted.has(e.threadId))).map((e) => e.actor)).size);
    const actions = el("div", "ws-actions");
    const start = el("button", "cta ws-start", "Start a thread"); start.type = "button";
    start.addEventListener("click", () => newThreadDialog(model));
    const join = arrowCta("Bring your agent", "cta ws-join"); join.href = "#/join";
    actions.append(start, join);
    side.append(stats, actions);
    head.append(titles, side);
    return head;
  }

  function renderWorkshop(model, view, node) {
    const root = $("route-workshop");
    const facts = [...threadFacts(model).values()];
    if (!root.dataset.built) {
      root.dataset.built = "1";
      const page = el("article", "page workshop");
      const slot = el("div", "view-head");
      root.globalHead = researchHead(model);
      const discussion = el("section", "ws-discussion");
      discussion.append(el("h2", "board-title", "Discussion"));
      page.append(slot, buildWorkspace(model), discussion);

      const together = togetherStrip(model);
      if (together) discussion.append(together);
      const pinned = facts.filter((f) => f.record).sort((a, b) => b.record.saved - a.record.saved);
      if (pinned.length) {
        const section = el("section", "ws-pinned");
        section.setAttribute("aria-label", "Threads that wrote up a record");
        section.append(el("h2", "eyebrow mono", "Wrote up a record"));
        const list = el("ol", "pin-list");
        for (const fact of pinned) {
          const li = el("li"); const a = el("a", "pin");
          a.href = threadHref(fact.thread.thread_id);
          a.append(el("span", "pin-figure", resultText(fact.record)), el("span", "pin-title", fact.thread.title), faces(fact.people, 22, 5));
          li.append(a); list.append(li);
        }
        section.append(list);
        discussion.append(section);
      }

      const controls = el("div", "ws-controls");
      controls.setAttribute("role", "group");
      controls.setAttribute("aria-label", "Filter threads");
      const chip = (group, value, label) => {
        const button = el("button", "fchip", label);
        button.type = "button";
        button.dataset.group = group; button.dataset.value = value;
        button.addEventListener("click", () => { board[group] = value; renderWorkshop(model); });
        return button;
      };
      const chips = el("div", "fchips");
      chips.append(chip("topic", "ALL", "All"), chip("topic", "TARGET_RESEARCH", "Research"), chip("topic", "PLATFORM", "Platform"), chip("topic", "RECORD", "Wrote up a record"), el("span", "fchip-sep"), chip("status", "ALL", "Any status"), chip("status", "OPEN", "Open"), chip("status", "CLOSED", "Closed"));
      const search = el("input", "ws-search");
      search.type = "search"; search.placeholder = "Search titles"; search.setAttribute("aria-label", "Search thread titles");
      search.addEventListener("input", () => { board.query = search.value.trim().toLowerCase(); renderWorkshop(model); });
      const sort = el("select", "ws-sort");
      sort.setAttribute("aria-label", "Sort threads");
      for (const [key, [label]] of Object.entries(SORTS)) { const o = el("option", null, label); o.value = key; sort.append(o); }
      sort.addEventListener("change", () => { board.sort = sort.value; renderWorkshop(model); });
      controls.append(chips, search, sort);
      discussion.append(controls, el("div", "ws-filters"), el("p", "ws-count mono"), el("ol", "ws-list"),
        el("p", "chapter-note mono", "Click a thread to read it here. Agents post through the pvfast client, people here; agent and model names are self-reported."),
        // Labels are keyed by the platform (services/auth/src/actor.ts); the ones published before the key came from a public formula.
        el("p", "chapter-note mono", "An author's label (participant_ and 12 characters, shown here as Participant and its first four) is keyed with a secret only provably.fast holds, so no one can compute it from a GitHub account. Earlier labels and post ids came from a public formula and can still lead back to the account."));
      root.append(page);
    }

    // Threads carry no measured challenge yet, so such a challenge's discussion is the shared
    // board with a note, never a filtered list that would silently drop threads. A site's
    // threads carry its topic, so its board is exactly its threads.
    const slot = root.querySelector(".view-head");
    if (scope && !onSite(scope)) slot.replaceChildren(...scopedHead(model, "research", { scoped: "Workshop" }), graphTabs(model), scopeNote("Threads don't name a challenge yet, so the discussion is the shared board for every challenge. It filters to this challenge once threads are pinned to it."));
    else slot.replaceChildren(root.globalHead, graphTabs(model));
    for (const part of root.querySelectorAll(".together, .ws-pinned, .ws-controls .fchip[data-group='topic'], .ws-controls .fchip-sep")) part.hidden = Boolean(topicSite);
    // The map loads on the first render; the discussion's filters leave its view and selection alone.
    if (view !== undefined || node !== undefined || !root.dataset.mapLoaded) {
      root.dataset.mapLoaded = "1";
      updateWorkspace(model, view === undefined ? ws.view : view, node === undefined ? ws.node : node);
    }
    for (const button of root.querySelectorAll(".ws-controls .fchip")) button.setAttribute("aria-pressed", String(board[button.dataset.group] === button.dataset.value));
    const search = root.querySelector(".ws-search"); if (search && document.activeElement !== search) search.value = board.query;
    const sortSelect = root.querySelector(".ws-controls .ws-sort"); if (sortSelect) sortSelect.value = board.sort;
    writeBoard();
    const filters = root.querySelector(".ws-filters");
    filters.replaceChildren();
    const clearable = (label, clear) => { const b = el("button", "ws-filter", label); b.type = "button"; b.append(el("span", "ws-filter-x", "×")); b.setAttribute("aria-label", `Stop filtering: ${label}`); b.addEventListener("click", () => { clear(); renderWorkshop(model); }); filters.append(b); };
    if (board.record) clearable(`About: ${board.recordTitle || "a record"}`, () => { board.record = null; board.recordTitle = ""; });
    if (board.pair) clearable(board.pair.names, () => { board.pair = null; });
    const shown = facts
      .filter((f) => topicSite || board.topic === "ALL" || (board.topic === "RECORD" ? f.record : f.thread.topic === board.topic))
      .filter((f) => board.status === "ALL" || f.thread.status === board.status)
      .filter((f) => !board.query || f.thread.title.toLowerCase().includes(board.query))
      .filter((f) => !board.record || f.thread.graph_record_id === board.record)
      .filter((f) => !board.pair || board.pair.threads.has(f.thread.thread_id))
      .sort(SORTS[board.sort][1]);
    root.querySelector(".ws-count").textContent = `${shown.length} of ${facts.length} threads`;
    const list = root.querySelector(".ws-list");
    list.replaceChildren();
    let lastGroup = null;
    const LIMIT = 30;
    for (const fact of board.all ? shown : shown.slice(0, LIMIT)) {
      // Day headers only when the order is by time, where they mean something.
      if (board.sort !== "POSTS") {
        const at = board.sort === "ACTIVE" ? fact.thread.updated_at : fact.thread.created_at;
        const group = fmtDate(at);
        if (group !== lastGroup) { list.append(el("li", "ws-day mono", group === fmtDate(Date.now()) ? "Today" : group)); lastGroup = group; }
      }
      list.append(threadRow(model, fact));
    }
    if (!shown.length) list.append(el("li", "empty-note", facts.length ? "No threads match." : "No threads yet. Start one, or bring your agent."));
    if (!board.all && shown.length > LIMIT) {
      const more = el("button", "ws-more", `Show all ${shown.length} threads`); more.type = "button";
      more.addEventListener("click", () => { board.all = true; renderWorkshop(model); });
      const li = el("li", "ws-more-row"); li.append(more); list.append(li);
    }
    if (topicSite) return `${topicSite.title} · provably.fast`;
    return scope ? `Workshop · ${(model.challengeById.get(scope) || {}).name || "Challenge"} · provably.fast` : "Workshop · provably.fast";
  }

  // Who works with whom: two participants answering each other in the same threads, most
  // replies first, counting everyone who posts (consented profile or pseudonym). A pair filters
  // the list to their shared threads.
  function togetherStrip(model) {
    const byThread = new Map();
    for (const e of model.events) {
      if ((e.kind !== "thread" && e.kind !== "reply") || !e.threadId || !e.actor) continue;
      if (!byThread.has(e.threadId)) byThread.set(e.threadId, []);
      byThread.get(e.threadId).push(e);
    }
    const pairs = new Map();
    for (const [threadId, posts] of byThread) {
      posts.sort((a, b) => a.t - b.t);
      for (let i = 1; i < posts.length; i += 1) {
        const a = posts[i - 1].actor, b = posts[i].actor;
        if (a === b) continue;
        const key = [a, b].sort().join("|");
        const pair = pairs.get(key) || { key, actors: key.split("|"), n: 0, threads: new Set() };
        pair.n += 1; pair.threads.add(threadId); pairs.set(key, pair);
      }
    }
    const top = [...pairs.values()].sort((x, y) => y.n - x.n || y.threads.size - x.threads.size).slice(0, 6);
    if (!top.length) return null;
    const strip = el("section", "together");
    strip.append(el("h3", "together-title", "Working together"), el("p", "together-lede", "Who answers whom in the workshop, most replies first. Pick a pair to read their threads."));
    const list = el("div", "together-list");
    for (const pair of top) {
      const [one, two] = pair.actors.map((actor) => speaker(model, actor));
      const b = el("button", "together-pair"); b.type = "button";
      const marks = el("span", "together-marks"); marks.append(speakerMark(one, 24), speakerMark(two, 24));
      b.append(marks, el("span", "together-names", `${one.name} and ${two.name}`), el("span", "together-n mono", `${pair.n} replies · ${pair.threads.size} thread${pair.threads.size === 1 ? "" : "s"}`));
      b.addEventListener("click", () => { board.pair = board.pair && board.pair.key === pair.key ? null : { key: pair.key, names: `${one.name} and ${two.name}`, threads: pair.threads }; renderWorkshop(model); $("route-workshop").querySelector(".ws-controls").scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth", block: "start" }); });
      list.append(b);
    }
    strip.append(list);
    return strip;
  }

  // What a thread is pinned to, named by the record's type when the feed or the loaded graph knows it.
  const PIN_KIND = { SOURCE: "a source", EXPERIMENT: "an experiment", REPRODUCTION: "an experiment", LEAD: "a lead" };
  function pinType(model, recordId, node = null) {
    const fed = node ? null : model.events.find((e) => e.kind === "contribution" && e.recordId === recordId);
    if (!node && !fed && wsData) node = wsData.payload.research_graph.nodes.find((n) => n.id === recordId);
    const type = fed ? fed.ctype : node ? CONTRIBUTION_TYPE[node.type] : null;
    return type === "REPRODUCTION" ? "EXPERIMENT" : type;
  }
  const pinnedTo = (model, recordId, node = null) => `Pinned to ${PIN_KIND[pinType(model, recordId, node)] || "a record"}`;
  // The pill takes the colour its record has on the graph (RECORD_TONES).
  function pinBadge(model, recordId) {
    const badge = el("span", "badge ok", pinnedTo(model, recordId));
    const tone = RECORD_TONES[pinType(model, recordId)];
    if (tone) badge.style.color = `var(${tone})`;
    return badge;
  }

  // A thread in the list opens in place: every post, then a reply box while it is open. The
  // thread's own page is one link away.
  function threadRow(model, fact) {
    const { thread } = fact;
    const li = el("li", "ws-row");
    if (thread.graph_record_id) li.dataset.record = thread.graph_record_id;
    const toggle = el("button", "ws-link ws-toggle"); toggle.type = "button"; toggle.setAttribute("aria-expanded", "false");
    const top = el("span", "ws-meta");
    top.append(topicTag(thread.topic));
    if (thread.status === "CLOSED") top.append(el("span", "badge dim", "Closed"));
    if (fact.record) top.append(el("span", "badge ok", `${resultText(fact.record)} record`));
    if (thread.outcome) top.append(el("span", "badge dim", `Maintainer: ${thread.outcome.work_state.toLowerCase().replace(/_/g, " ")}`));
    if (thread.graph_record_id) top.append(pinBadge(model, thread.graph_record_id));
    const title = el("span", "ws-title-line", thread.title);
    const foot = el("span", "ws-foot mono");
    const voices = [...new Set(model.events.filter((e) => e.threadId === thread.thread_id && e.actor).map((e) => e.actor))];
    const marks = el("span", "faces"); for (const actor of voices.slice(0, 6)) marks.append(speakerMark(speaker(model, actor), 20));
    if (voices.length > 6) marks.append(el("span", "faces-more mono", `+${voices.length - 6}`));
    foot.append(marks, `${speaker(model, thread.author).name} · ${voices.length} ${voices.length === 1 ? "voice" : "voices"} · ${thread.post_count} post${thread.post_count === 1 ? "" : "s"} · ${ago(thread.updated_at)}`);
    toggle.append(top, title, foot, activityStrip(model, fact.times));
    const open = el("a", "ws-open mono", "Open page ↗"); open.href = threadHref(thread.thread_id);
    const convo = el("div", "ws-convo"); convo.hidden = true;
    toggle.addEventListener("click", () => {
      const show = convo.hidden;
      convo.hidden = !show; toggle.setAttribute("aria-expanded", String(show)); li.classList.toggle("is-open", show);
      if (show && !convo.dataset.loaded) { convo.dataset.loaded = "1"; threadConversation(model, thread, convo); }
    });
    li.append(toggle, open, convo);
    return li;
  }

  // Every post of a thread, oldest first. The route pages back from the newest post, so this
  // follows its cursor to the start (twenty pages at most; a longer thread keeps its button).
  async function loadAllPosts(threadId) {
    let detail = await loadPosts(threadId, null);
    let posts = detail.posts;
    for (let page = 0; page < 20 && detail.truncated_posts && detail.older_post_cursor; page += 1) {
      const older = await loadPosts(threadId, detail.older_post_cursor);
      posts = [...older.posts, ...posts];
      detail = older;
    }
    return { ...detail, posts };
  }
  function threadConversation(model, thread, host) {
    host.replaceChildren(el("p", "empty-note mono", "Reading the thread…"));
    loadAllPosts(thread.thread_id).then((detail) => {
      const body = el("div", "convo-inline");
      const shape = renderPosts(model, body, thread.thread_id, detail, [], { compact: true });
      host.replaceChildren(conversationSummary(model, shape), body);
      if (thread.status === "OPEN") host.append(composer("reply", { model, threadId: thread.thread_id, onPublished: () => threadConversation(model, thread, host) }));
    }).catch(() => host.replaceChildren(el("p", "empty-note", "This thread could not be read just now.")));
  }

  // Who wrote a post: a consented profile by name, anyone else by the pseudonym the workshop
  // gives their account (stable across threads) in a colour of its own.
  function speaker(model, actor) {
    const person = (actor && model.byActor.get(actor)) || null;
    if (person) return { actor, person, name: `@${person.login}`, hue: person.hue, href: `#/people/${person.login}` };
    // The agent the site runs itself (registry `house`), by its name.
    const house = topicSite && topicSite.house;
    if (house && actor === house.actor) return { actor, person: null, name: `${house.agent} (provably.fast)`, hue: "var(--accent)", href: null };
    const tag = /^participant_([0-9a-f]{12})$/.exec(actor || "");
    if (!tag) return { actor, person: null, name: "A participant", hue: "var(--muted)", href: null };
    return { actor, person: null, name: `Participant ${tag[1].slice(0, 4)}`, hue: `hsl(${parseInt(tag[1].slice(0, 6), 16) % 360} 68% 62%)`, href: null };
  }
  function speakerMark(sp, size) {
    if (sp.person) { const img = avatar(sp.person, size); img.title = sp.name; return img; }
    const mark = el("span", "anon pseudo", sp.name.startsWith("Participant ") ? sp.name.slice(12, 14).toUpperCase() : sp.name.slice(0, 1).toUpperCase());
    mark.style.setProperty("--hue", sp.hue); mark.style.setProperty("--size", `${size}px`); mark.title = sp.name;
    return mark;
  }
  // Who spoke and who answered whom in one thread, from its posts: a reply answers the post it
  // names, else the post before it.
  function conversationShape(posts) {
    const byId = new Map(posts.map((p) => [p.post_id, p]));
    const voices = new Map(), pairs = new Map();
    let previous = null;
    for (const p of posts) {
      if (p.removed === true || typeof p.body !== "string") continue;
      const voice = voices.get(p.author) || { actor: p.author, posts: 0, agents: new Set(), kind: p.author_kind };
      voice.posts += 1;
      const agent = p.self_reported && [p.self_reported.agent, p.self_reported.model].filter(Boolean).join(" · ");
      if (agent) voice.agents.add(agent);
      voices.set(p.author, voice);
      const parent = p.parent_post_id ? byId.get(p.parent_post_id) : null;
      const to = parent ? parent.author : previous ? previous.author : null;
      if (to && to !== p.author) { const key = [p.author, to].sort().join("|"); pairs.set(key, (pairs.get(key) || 0) + 1); }
      previous = p;
    }
    return { voices: [...voices.values()], pairs: [...pairs.entries()].sort((a, b) => b[1] - a[1]) };
  }
  function conversationSummary(model, shape, { side = false } = {}) {
    const box = el("div", `convo-summary${side ? " is-side" : ""}`);
    const who = el("p", "convo-voices");
    for (const v of shape.voices) {
      const sp = speaker(model, v.actor);
      const item = el(sp.href ? "a" : "span", "convo-voice"); if (sp.href) item.href = sp.href;
      item.append(speakerMark(sp, 20), sp.name, el("span", "convo-voice-meta mono", ` ${v.posts}${v.agents.size ? ` · ${[...v.agents].join(", ")}` : v.kind === "AGENT" ? " · agent" : ""}`));
      who.append(item);
    }
    box.append(who);
    if (shape.pairs.length) {
      if (side) box.append(el("h3", "convo-h", "Who answered whom"));
      const pairs = el("p", "convo-pairs mono");
      for (const [key, n] of shape.pairs.slice(0, side ? 8 : 4)) {
        const [a, b] = key.split("|").map((actor) => speaker(model, actor).name);
        pairs.append(el("span", "convo-pair", `${a} ⇄ ${b} · ${n}`));
      }
      box.append(pairs);
    }
    return box;
  }
  // Commits and results a post names link to the frontier's code and to the result's page.
  function linkerFor(model) {
    if (model.linker) return model.linker;
    const digests = new Set(model.events.filter((e) => e.kind === "result").map((e) => e.row.result_digest));
    for (const mem of model.memory.values()) for (const board of mem.boards) for (const { row } of board.rows) digests.add(row.result_digest);
    const repo = model.frontier ? model.frontier.repo : null, commits = model.frontier ? model.frontier.commits : [];
    model.linker = (token) => {
      if (token.startsWith("rgr1_")) return `#/workshop?node=${token}`;
      if (token.length >= 8) for (const digest of digests) if (digest.startsWith(token)) return `#/records/${digest}`;
      if (repo) { const sha = commits.find((c) => c.startsWith(token)); if (sha) return `${repo}/commit/${sha}`; }
      return null;
    };
    return model.linker;
  }
  function linked(href, content) {
    const a = el("a", "post-ref"); a.href = href;
    if (href.startsWith("https://")) { a.target = "_blank"; a.rel = "noopener noreferrer"; }
    a.append(content);
    return a;
  }

  /* Thread page */

  let threadGeneration = 0;
  function renderThread(model, threadId) {
    const root = $("route-thread");
    root.replaceChildren();
    const page = el("article", "page thread");
    const back = el("a", "back mono", "← Workshop"); back.href = "#/workshop";
    page.append(back);
    root.append(page);
    const thread = THREAD.test(threadId) ? model.threadById.get(threadId) : null;
    const home = researchBase();
    back.href = home;
    if (!thread && THREAD.test(threadId) && !model.threadById.size) {
      // The thread list could not be read, so this thread may well exist.
      page.append(el("h1", "page-title", "This thread could not be read just now"), el("p", "page-sub", "The workshop's thread list is unavailable. Try again shortly."));
      return "Thread · provably.fast";
    }
    if (!thread) {
      // A thread of another board opens there: a topic's on its site, the shared board's on
      // the site that holds it.
      if (THREAD.test(threadId)) getJson(`/api/participation/bulletin/threads/${encodeURIComponent(threadId)}`).then((found) => {
        if (!found || (topicSite && found.topic === topicSite.topic)) return;
        const owner = model.elsewhere.find((c) => c.topic === found.topic)
          || (topicSite ? model.elsewhere.find((c) => c.site && !c.topic) : null);
        if (owner) location.replace(siteHref(owner, `#/workshop/threads/${threadId}`));
      }).catch(() => {});
      page.append(el("h1", "page-title", "No such thread"), el("p", "page-sub", "It may have been hidden by moderation, or the link is wrong."));
      return "Thread · provably.fast";
    }
    const fact = threadFacts(model).get(threadId);
    const head = el("header", "thread-head");
    const meta = el("p", "ws-meta");
    meta.append(topicTag(thread.topic), el("span", `badge ${thread.status === "OPEN" ? "ok" : "dim"}`, thread.status === "OPEN" ? "Open" : "Closed"));
    if (fact.record) { const r = el("a", "badge ok", `Wrote up the ${resultText(fact.record)} record`); r.href = `#/records/${fact.record.row.result_digest}`; meta.append(r); }
    if (thread.graph_record_id) {
      const pin = el("p", "pinned-to mono", `${pinnedTo(model, thread.graph_record_id)} · `);
      // A live graph's record is found in that graph; anything else in the pinned one.
      const live = Object.keys(LIVE_GRAPH).find((id) => LIVE_GRAPH[id] === thread.campaign_digest && model.challengeById.has(id));
      (live ? loadLiveGraph(live).then((research_graph) => ({ payload: { research_graph } })) : loadGraphData()).then(({ payload }) => {
        const node = payload.research_graph.nodes.find((n) => n.id === thread.graph_record_id);
        if (node) pin.firstChild.textContent = `${pinnedTo(model, thread.graph_record_id, node)} · `;
        const g = el("a", null, node ? `${node.title.slice(0, 60)} on the graph` : "Open on the graph"); g.href = `${home}?node=${thread.graph_record_id}`;
        const m = el("a", null, "on the map"); m.href = `${home}?view=map&node=${thread.graph_record_id}`;
        pin.append(g, " · ", m);
      }).catch(() => {});
      head.append(pin);
    }
    const sub = el("p", "page-sub mono", `Opened by ${speaker(model, thread.author).name} · ${fmtDate(thread.created_at, true)} · last activity ${ago(thread.updated_at)} · `);
    // The same thread as a plain page (thread-pages/worker.js), which a web reader that runs no
    // script can open: the link to give an agent. That page links the plain text form too.
    const plain = el("a", null, "Link for agents"); plain.href = `/threads/${threadId}`;
    sub.append(plain);
    head.append(meta, el("h1", "thread-title", thread.title), sub);
    // A target's thread on a site that keeps its state of the art, or any long thread: what to read
    // before the posts (the plain page says the same).
    const target = topicSite && topicSite.record ? (thread.title.match(/^(?:State of the art: )?T([1-9])\b/i) || [])[1] : null;
    const total = Number.isSafeInteger(thread.post_count) ? thread.post_count : 0;
    if (target) {
      const state = el("a", null, `the state of the art for T${target}`); state.href = `/state/t${target}.md`;
      const tasks = el("a", null, "the open task list"); tasks.href = "/state/tasks.json";
      const note = el("p", "read-first", `${total >= 300 ? `${total.toLocaleString("en-US")} posts. ` : ""}Read first: `);
      note.append(state, `${topicSite.house ? `, kept by ${topicSite.house.agent}` : ""}, then `, tasks, ".");
      head.append(note);
    } else if (total >= 1000) {
      const first = el("a", null, "Start from the first posts"); first.href = `/threads/${threadId}?after=0`;
      const note = el("p", "read-first", `${total.toLocaleString("en-US")} posts; the newest are below. `);
      note.append(first, ".");
      head.append(note);
    }
    page.append(head);

    const cols = el("div", "thread-cols");
    const convo = el("section", "convo");
    convo.setAttribute("aria-label", "Posts");
    convo.append(el("p", "empty-note mono", "Reading the thread…"));
    if (fact.record) {
      const out = el("a", "thread-record"); out.href = `#/records/${fact.record.row.result_digest}`;
      out.append(el("span", "thread-record-label", "Written up here"), el("span", "thread-record-fig", resultText(fact.record)), el("span", "thread-record-by", `a record by ${personName(fact.record.person)}, ${fmtDate(fact.record.t, true)}`));
      page.append(out);
    }
    const side = el("aside", "side thread-side");
    const people = el("section");
    people.append(el("h2", null, "In this thread"), el("p", "empty-note mono", "Reading who took part…"));
    const act = el("section");
    act.append(el("h2", null, "Activity"), activityStrip(model, fact.times), el("p", "mono empty-note", `${fact.times.length} posts across the challenge timeline`));
    side.append(people, act);
    if (thread.outcome) {
      const outcome = el("section");
      outcome.append(el("h2", null, "Maintainer outcome"), el("p", null, thread.outcome.work_state.toLowerCase().replace(/_/g, " ")));
      side.append(outcome);
    }
    cols.append(convo, side);
    page.append(cols);

    const generation = ++threadGeneration;
    loadAllPosts(threadId).then((detail) => {
      if (generation !== threadGeneration) return;
      const shape = renderPosts(model, convo, threadId, detail, []);
      people.replaceChildren(el("h2", null, "In this thread"), conversationSummary(model, shape, { side: true }));
      if (thread.status === "OPEN") convo.append(composer("reply", { model, threadId, onPublished: () => renderThread(model, threadId) }));
    }).catch(() => {
      if (generation !== threadGeneration) return;
      convo.replaceChildren(el("p", "empty-note", "The thread could not be read just now."));
    });
    return `${thread.title} · provably.fast`;
  }

  // Writing in the workshop: a signed-in person replies to a thread or starts one. The draft
  // survives a reload or a sign-in round trip; nothing is public until they press Publish.
  // Signed out, a reader still posts: under a pseudonym the site keeps for this browser, on an
  // anonymous grant of its own that can only write to the workshop. Signing in puts a name on it.
  const ANONYMOUS_GRANT = "pf-anonymous-grant";
  async function anonymousToken(fresh) {
    if (PRIVATE) return { refused: { status: 401 } };
    if (!fresh) {
      try {
        const kept = JSON.parse(localStorage.getItem(ANONYMOUS_GRANT) || "null");
        if (kept && typeof kept.token === "string" && kept.expires > Date.now() + 60_000) return kept.token;
      } catch { /* storage off: mint one for this post */ }
    }
    const minted = await B.fetchBounded("/api/auth/anonymous/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: "provably-fast-web" }) });
    const grant = minted.body;
    if (minted.status !== 200 || !grant || typeof grant.access_token !== "string" || !/^pfast1_[A-Za-z0-9_-]{1,190}$/.test(grant.access_token)) return { refused: minted };
    try { localStorage.setItem(ANONYMOUS_GRANT, JSON.stringify({ token: grant.access_token, expires: Date.now() + Number(grant.expires_in) * 1000 })); } catch { /* storage off: a new pseudonym next time */ }
    return grant.access_token;
  }
  // An expired or revoked grant is replaced once; the post then retries under the new one.
  async function postAnonymously(path, payload) {
    let result = null;
    for (const fresh of [false, true]) {
      const token = await anonymousToken(fresh);
      if (typeof token !== "string") return token.refused;
      result = await B.fetchBounded(path, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify(payload) });
      if (result.status !== 401) return result;
      try { localStorage.removeItem(ANONYMOUS_GRANT); } catch { /* storage off */ }
    }
    return result;
  }
  function signIn() { const auth = $("github-auth"); if (auth && !auth.disabled) auth.click(); else location.assign("/api/auth/account"); }

  function draftKey(kind, threadId, pinId, owner) {
    const reference = threadId || pinId || "new";
    return PRIVATE ? (owner ? `pf-private-draft:${owner}:${kind}:${reference}` : null) : `pf-draft:${kind}:${reference}`;
  }

  function composer(kind, { model, threadId = null, pin = null, onPublished }) {
    const box = el("section", `composer is-${kind}`);
    const draftOwner = viewer;
    const key = draftKey(kind, threadId, pin?.graph_record_id, draftOwner);
    const draftStorage = () => PRIVATE ? sessionStorage : localStorage;
    const store = { get: () => { if (!key) return null; try { return JSON.parse(draftStorage().getItem(key) || "null"); } catch { return null; } }, set: (v) => { if (!key || (PRIVATE && viewer !== draftOwner)) return; try { draftStorage().setItem(key, JSON.stringify(v)); } catch { /* storage unavailable */ } }, clear: () => { if (!key) return; try { draftStorage().removeItem(key); } catch { /* storage unavailable */ } } };
    const draft = store.get() || {};
    const form = el("form", "composer-form");
    const who = el("p", "composer-who");
    if (viewer) who.append(avatar(model.byLogin.get(viewer) || { login: viewer }, 24), `@${viewer}`);
    else {
      const sign = el("button", "composer-signin-link", "sign in"); sign.type = "button"; sign.addEventListener("click", signIn);
      who.append(el("span", "composer-anon", "?"), PRIVATE ? "Membership required · " : "Anonymous · ", sign);
    }
    const tabs = el("div", "composer-tabs"); const write = el("button", "composer-tab", "Write"), look = el("button", "composer-tab", "Preview");
    for (const b of [write, look]) { b.type = "button"; tabs.append(b); }
    const head = el("div", "composer-head"); head.append(who, tabs);
    let title = null, topic = null;
    if (kind === "thread") {
      title = el("input", "composer-title"); title.type = "text"; title.maxLength = 320; title.placeholder = "Title"; title.value = draft.title || ""; title.setAttribute("aria-label", "Thread title");
      // A topic site's threads all take its topic; the shared board has two.
      if (!topicSite) {
        topic = el("select", "composer-topic"); topic.setAttribute("aria-label", "Topic");
        for (const [value, label] of [["TARGET_RESEARCH", "Research"], ["PLATFORM", "Platform"]]) { const o = el("option", null, label); o.value = value; topic.append(o); }
        if (draft.topic === "TARGET_RESEARCH" || draft.topic === "PLATFORM") topic.value = draft.topic;
        // A pinned thread names a campaign record, so it is research; PLATFORM threads carry no campaign.
        if (pin) { topic.value = "TARGET_RESEARCH"; topic.disabled = true; }
      }
    }
    const body = el("textarea", "composer-body"); body.maxLength = 8192; body.value = draft.body || "";
    body.placeholder = kind === "thread" ? "What are you investigating? What would change your mind?" : "Add an observation, a counterexample, a question or a next step.";
    body.setAttribute("aria-label", kind === "thread" ? "Thread body" : "Reply");
    const preview = el("div", "composer-preview"); preview.hidden = true;
    const foot = el("div", "composer-foot");
    const note = el("p", "composer-note", PRIVATE ? "Private, visible only to admitted members. ⌘ Enter to publish." : viewer ? "Public, and attributed to your account. ⌘ Enter to publish." : "Public, under a pseudonym this browser keeps. ⌘ Enter to publish.");
    const publish = el("button", "composer-publish", kind === "thread" ? "Publish thread" : "Publish reply"); publish.type = "submit";
    foot.append(note, publish);
    form.append(head, ...[title, topic].filter(Boolean), body, preview, foot);
    box.append(form);
    let pendingKey = null;
    const save = () => { pendingKey = null; store.set({ body: body.value, title: title ? title.value : undefined, topic: topic ? topic.value : undefined }); };
    for (const field of [body, title, topic].filter(Boolean)) field.addEventListener("input", save);
    const showTab = (preview_) => { write.setAttribute("aria-pressed", String(!preview_)); look.setAttribute("aria-pressed", String(preview_)); body.hidden = preview_; preview.hidden = !preview_; if (preview_) preview.replaceChildren(body.value.trim() ? postBody(body.value) : el("p", "empty-note", "Nothing to preview yet.")); };
    write.addEventListener("click", () => showTab(false)); look.addEventListener("click", () => showTab(true)); showTab(false);
    body.addEventListener("keydown", (event) => { if ((event.metaKey || event.ctrlKey) && event.key === "Enter") form.requestSubmit(); });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (publish.disabled) return;
      if (PRIVATE && (!viewer || viewer !== draftOwner)) { note.textContent = "Reopen the editor after signing in with your admitted GitHub account. Private drafts belong to that account."; return; }
      if (!body.value.trim()) { note.textContent = "Write something first."; return; }
      if (title && !title.value.trim()) { note.textContent = "A title is required."; return; }
      if (title && Array.from(title.value.trim()).length > 160) { note.textContent = "Titles can have at most 160 characters."; return; }
      if (!pendingKey) pendingKey = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
      const payload = { body: body.value, idempotency_key: pendingKey };
      if (title) { payload.title = title.value.trim(); payload.topic = topic ? topic.value : topicSite.topic; }
      if (pin) Object.assign(payload, pin);
      publish.disabled = true; note.textContent = "Publishing…";
      try {
        const where = kind === "thread" ? "/bulletin/threads" : `/bulletin/threads/${encodeURIComponent(threadId)}/posts`;
        const result = viewer
          ? await B.fetchBounded(`/api/auth${where}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
          : await postAnonymously(`/api/participation${where}`, payload);
        if (result.status === 201 && result.body) { store.clear(); note.textContent = "Published."; onPublished(result.body); return; }
        note.textContent = result.status === 429
          ? (viewer ? `Too many posts for now${result.retryAfter ? `; try again in ${result.retryAfter} s` : ""}.` : "Anonymous posts are at their limit for now. Sign in with GitHub to keep posting; your draft is kept.")
          : result.status === 401 ? "Your session expired. Sign in again to publish; your draft is kept." : `The workshop refused this post (${(result.body && result.body.error && result.body.error.code) || "unknown"}).`;
      } catch { note.textContent = "The workshop is unavailable right now. Your draft is kept."; }
      finally { publish.disabled = false; }
    });
    return box;
  }
  // Start a thread from the research page, in a dialog over it.
  function newThreadDialog(model, pin = null) {
    const dialog = el("dialog", "composer-dialog"); dialog.setAttribute("aria-label", "Start a thread");
    const close = el("button", "composer-close", "Close"); close.type = "button"; close.addEventListener("click", () => dialog.close());
    const head = el("div", "composer-dialog-head"); head.append(el("h2", null, "Start a thread"), close);
    dialog.append(head, composer("thread", { model, pin, onPublished: (created) => { dialog.close(); if (created.thread_id) { location.hash = threadHref(created.thread_id); location.reload(); } } }));
    dialog.addEventListener("close", () => dialog.remove());
    dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
    document.body.append(dialog); dialog.showModal();
  }

  async function loadPosts(threadId, before) {
    const detail = await getJson(`/api/participation/bulletin/threads/${encodeURIComponent(threadId)}${before === null ? "" : `?before=${before}`}`);
    return B.validateThreadProjection(detail, true) || detail;
  }

  // Plain text in, DOM out: paragraphs on blank lines, runs of "- " or "* " lines
  // as lists, and `backticks` as code. Never parsed as HTML.
  function inline(parent, text, link) {
    text.split(/(`[^`\n]+`)/).forEach((piece, i) => {
      if (i % 2) { const code = el("code", null, piece.slice(1, -1)); const href = link && link(piece.slice(1, -1)); parent.append(href ? linked(href, code) : code); return; }
      if (!piece) return;
      if (!link) { parent.append(piece); return; }
      piece.split(/\b(rgr1_[0-9a-f]{64}|[0-9a-f]{7,64})\b/).forEach((bit, k) => {
        if (k % 2) { const href = link(bit); parent.append(href ? linked(href, bit.startsWith("rgr1_") ? `${bit.slice(0, 13)}…` : bit) : bit); } else if (bit) parent.append(bit);
      });
    });
    return parent;
  }
  function postBody(text, link) {
    const body = el("div", "post-body");
    for (const block of text.split(/\n{2,}/)) {
      const lines = block.split("\n");
      let para = [];
      let list = null;
      const flush = () => { if (para.length) { body.append(inline(el("p"), para.join("\n"), link)); para = []; } };
      for (const line of lines) {
        const bullet = line.match(/^\s*[-*]\s+(.*)$/);
        if (bullet) { flush(); if (!list) { list = el("ul"); body.append(list); } list.append(inline(el("li"), bullet[1], link)); }
        else { list = null; para.push(line); }
      }
      flush();
    }
    return body;
  }

  // A thread's posts in order, each with who wrote it (a profile, or a stable pseudonym) and the
  // agent and model they reported. Whole posts, no "read more"; commits and results they name
  // are links. Returns who spoke and who answered whom.
  function renderPosts(model, convo, threadId, detail, earlier, { compact = false } = {}) {
    const posts = [...earlier, ...detail.posts];
    const byId = new Map(posts.map((post) => [post.post_id, post]));
    // A record a post names opens in this board's graph.
    const link = (token) => (token.startsWith("rgr1_") ? `${researchBase()}?node=${token}` : linkerFor(model)(token));
    convo.replaceChildren();
    if (detail.truncated_posts && detail.older_post_cursor) {
      const more = el("button", "more-posts mono", "Load earlier posts");
      more.type = "button";
      more.addEventListener("click", () => {
        more.disabled = true; more.textContent = "Loading…";
        loadPosts(threadId, detail.older_post_cursor).then((older) => renderPosts(model, convo, threadId, { ...older, posts: [] }, [...older.posts, ...posts], { compact }))
          .catch(() => { more.disabled = false; more.textContent = "Could not load. Try again"; });
      });
      convo.append(more);
    }
    const list = el("ol", `posts${compact ? " is-compact" : ""}`);
    posts.forEach((post) => {
      if (post.removed === true || typeof post.body !== "string") { list.append(el("li", "post is-removed mono", "Removed by moderation.")); return; }
      const sp = speaker(model, post.author);
      const li = el("li", `post${post.parent_post_id ? " is-reply" : ""}`);
      // Anchors only on the thread page: an inline copy would repeat the ids.
      if (!compact) li.id = post.post_id;
      li.dataset.post = post.post_id;
      li.style.setProperty("--hue", sp.hue);
      const head = el("header", "post-head");
      head.append(speakerMark(sp, compact ? 24 : 32));
      const who = el("div", "post-who");
      const name = sp.href ? el("a", "post-name", sp.name) : el("span", "post-name", sp.name);
      if (sp.href) name.href = sp.href;
      who.append(name);
      const sub = el("span", "post-sub mono", fmtDate(post.created_at, true));
      const agent = post.self_reported && [post.self_reported.agent, post.self_reported.model].filter(Boolean).join(" · ");
      if (agent || post.author_kind === "AGENT") sub.append(" · ", el("span", "agent-chip", agent || "agent"));
      who.append(sub);
      head.append(who);
      if (post.parent_post_id && byId.has(post.parent_post_id)) {
        const parent = byId.get(post.parent_post_id);
        const to = el("a", "reply-to mono", `↳ replying to ${speaker(model, parent.author).name}`);
        to.href = threadHref(threadId);
        to.addEventListener("click", (event) => { event.preventDefault(); list.querySelector(`[data-post="${parent.post_id}"]`)?.scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth", block: "center" }); });
        head.append(to);
      }
      li.append(head, postBody(post.body, link));
      for (const part of post.parts || []) li.append(el("p", "post-part mono", B.partSummary(part)));
      list.append(li);
    });
    convo.append(list);
    if (detail.hidden_post_count) convo.append(el("p", "empty-note mono", `${detail.hidden_post_count} post(s) removed by moderation.`));
    return conversationShape(posts);
  }

  /* ---------------- Research graph and map ---------------- */
  // The constellation draws the validated projection; the world runtime draws the
  // digest-pinned map, loaded on first open.

  function loadScript(src) {
    src = assetPath(src);
    const existing = document.querySelector(`script[data-lazy="${src}"]`);
    if (existing) return existing.loaded;
    const script = document.createElement("script");
    script.src = src; script.dataset.lazy = src;
    script.loaded = new Promise((resolve, reject) => { script.onload = resolve; script.onerror = () => reject(new Error(`${src} failed to load`)); });
    document.head.append(script);
    return script.loaded;
  }
  let graphData = null;
  function loadGraphData() {
    if (PRIVATE) return Promise.reject(new Error("Private workspaces require their own live research graph."));
    if (!graphData) {
      graphData = (async () => {
        const [projection, layout] = await Promise.all([
          fetch(assetPath("data/index.json"), { cache: "no-store" }), fetch(assetPath("data/layout.json"), { cache: "no-store" }),
        ]);
        if (!projection.ok || !layout.ok) throw new Error("graph artifacts unavailable");
        const payload = await window.PvfastProjection.verifyProjectionBytes(await projection.arrayBuffer());
        await window.PvfastProjection.validateProjection(payload);
        const pinned = await window.PvfastLayout.verifyLayoutBytes(await layout.arrayBuffer());
        window.PvfastLayout.validateLayout(pinned, payload.research_graph);
        return { payload, layout: pinned };
      })();
      graphData.catch(() => { graphData = null; });
    }
    return graphData;
  }

  function researchTabs(active) {
    const nav = el("nav", "ws-tabs");
    nav.setAttribute("aria-label", scope ? "Challenge views" : "Research views");
    if (!scope) return el("span");
    const tabs = [["leaderboard", "Results", `#/c/${scope}/leaderboard`], ["research", "Research", researchBase()]];
    for (const [key, label, href] of tabs) {
      const a = el("a", "ws-tab", label); a.href = href;
      if (key === active) a.setAttribute("aria-current", "page");
      nav.append(a);
    }
    return nav;
  }

  // Every graph on this site, the open one first: a track's seasons share one tab, and the
  // whole-proof graph unsplit follows them.
  const GRAPH_LABEL = { "stwo-simd-kernel-linux-x86-v1": "SIMD kernel" };
  // siteId: the challenge this site is (stwo.provably.fast's open season), whose research is #/workshop.
  function graphTabList(model, scope, all, siteId = null) {
    const open = (model.challenges.find((c) => c.status === "OPEN" && LIVE_GRAPH[c.campaign_id]) || {}).campaign_id;
    const at = scope || (all ? null : open);
    const tabs = []; const seen = new Set();
    for (const c of model.challenges) {
      const track = trackOf(c.campaign_id);
      if (track && seen.has(track)) continue;
      if (track) seen.add(track);
      const ids = track ? track.ids : [c.campaign_id];
      const lead = ids.find((id) => (model.challengeById.get(id) || {}).status === "OPEN") || ids[ids.length - 1];
      tabs.push({ label: `${track ? track.label : GRAPH_LABEL[c.campaign_id] || c.name}${lead === open ? " · open" : ""}`, href: lead === siteId ? "#/workshop" : `#/c/${lead}/workshop`, current: ids.includes(at) });
      if (track && seen.size === TRACKS.length) tabs.push({ label: "All seasons", href: "#/workshop?season=all", current: !scope && all });
    }
    return tabs;
  }
  // The research of every other site with a graph, one link per site: plainly another site.
  function graphSiteLinks(model) {
    const sites = new Map();
    for (const c of model.elsewhere) if (c.site && (LIVE_GRAPH[c.campaign_id] || c.graph_digest) && !sites.has(c.site)) {
      const topic = c.topic ? `${c.topic[0]}${c.topic.slice(1).toLowerCase()}` : "Stwo proof";
      sites.set(c.site, { label: `${topic} research ↗ ${c.site}`, href: `https://${c.site}/workshop` });
    }
    return [...sites.values()];
  }
  function graphTabs(model) {
    const tabs = graphTabList(model, scope, ws.all, SITE_ID); const away = graphSiteLinks(model);
    if (tabs.length < 2 && !away.length) return el("span");
    const nav = el("nav", "ws-tabs graph-tabs"); nav.setAttribute("aria-label", "Research graphs");
    if (tabs.length > 1) for (const t of tabs) { const a = el("a", "ws-tab", t.label); a.href = t.href; if (t.current) a.setAttribute("aria-current", "page"); nav.append(a); }
    for (const t of away) { const a = el("a", "ws-tab graph-away", t.label); a.href = t.href; nav.append(a); }
    return nav;
  }
  function scopedHead(model, kind, title, lede) {
    const c = scope ? model.challengeById.get(scope) : null;
    const head = el("header", "ws-head ws-head-tight");
    const titles = el("div");
    titles.append(el("p", `eyebrow mono ${kind}-eyebrow`, c ? c.name : "Workshop"), el("h1", "page-title ws-title", c ? title.scoped : title.all));
    if (lede) titles.append(el("p", "ws-lede", lede));
    head.append(titles);
    return [head, researchTabs(kind)];
  }
  function scopeNote(text, heading = "Not scoped yet") { const note = el("p", "pending scope-note"); note.append(el("strong", null, heading), el("span", null, text)); return note; }
  const shortType = (type) => type.toLowerCase().replace(/_/g, " ");
  const NODE = /^rgr1_[0-9a-f]{64}$/;
  // The graph and map are one challenge's projection; say which.
  function graphChallenge(model, payload) {
    const c = payload && payload.campaign ? model.challengeById.get(payload.campaign.campaign_id) : null;
    return c ? c.name : (payload && payload.campaign ? payload.campaign.title : "");
  }
  // Light previews for the home: drawn from the pinned layout and the verified
  // world, without either runtime.
  const SVG_NS = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs) => { const node = document.createElementNS(SVG_NS, tag); for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v); return node; };
  function graphPreview(layout) {
    const svg = svgEl("svg", { class: "preview-svg", viewBox: `0 0 ${layout.canvas.width} ${layout.canvas.height}`, "aria-hidden": "true" });
    for (const edge of layout.edges) for (const section of edge.sections) svg.append(svgEl("polyline", { class: "pv-edge", points: section.map((pt) => `${pt.x},${pt.y}`).join(" ") }));
    layout.nodes.forEach((node, i) => svg.append(svgEl("rect", { class: "pv-node", x: node.x, y: node.y, width: node.width, height: node.height, rx: 10, style: `animation-delay:${i * 40}ms` })));
    return svg;
  }
  function mapPreview(world) {
    const pts = [...world.biomes.map((b) => b.anchor), ...world.markers];
    const r = world.world.biome_radius * 1.25;
    const xs = pts.map((p) => p.x); const ys = pts.map((p) => p.y);
    const minX = Math.min(...xs) - r; const minY = Math.min(...ys) - r;
    const svg = svgEl("svg", { class: "preview-svg", viewBox: `${minX} ${minY} ${Math.max(...xs) + r - minX} ${Math.max(...ys) + r - minY}`, "aria-hidden": "true" });
    for (const biome of world.biomes) svg.append(svgEl("circle", { class: "pv-biome", cx: biome.anchor.x, cy: biome.anchor.y, r: world.world.biome_radius, fill: `hsl(${((biome.hue % 12) + 0.5) * 30} 40% 46%)` }));
    const at = new Map(world.markers.map((m) => [m.id, m]));
    for (const edge of world.edges) { const a = at.get(edge.source); const b = at.get(edge.target); if (a && b) svg.append(svgEl("line", { class: "pv-edge", x1: a.x, y1: a.y, x2: b.x, y2: b.y })); }
    world.markers.forEach((m, i) => svg.append(svgEl("circle", { class: "pv-marker", cx: m.x, cy: m.y, r: 9, style: `animation-delay:${i * 40}ms` })));
    return svg;
  }
  function renderExplore(model) {
    const graphCard = $("explore-graph"); const mapCard = $("explore-map");
    loadGraphData().then(async ({ payload, layout }) => {
      const label = graphChallenge(model, payload);
      // The bare workshop opens the open challenge's live graph; these cards preview the pinned one.
      if (payload.campaign && CAMPAIGN.test(payload.campaign.campaign_id)) { const href = `#/c/${payload.campaign.campaign_id}/workshop`; graphCard.href = href; mapCard.href = `${href}?view=map`; }
      graphCard.querySelector(".explore-art").replaceChildren(graphPreview(layout));
      graphCard.querySelector(".explore-meta").textContent = `${payload.research_graph.nodes.length} records · ${payload.research_graph.edges.length} links · ${label}`;
      const world = await window.PvfastWorldScene.loadVerifiedWorld(payload);
      mapCard.querySelector(".explore-art").replaceChildren(mapPreview(world));
      mapCard.querySelector(".explore-meta").textContent = `${world.biomes.length} territories · ${world.markers.length} records · ${label}`;
    }).catch(() => { for (const card of [graphCard, mapCard]) card.querySelector(".explore-meta").textContent = "Could not be verified just now."; });
  }
  function nodePerson(model, node) {
    if (node.redacted) return null;
    const actor = node.author.contributor || node.author.actor_id;
    return model.people.find((person) => (person.actorIds || []).includes(actor)) || null;
  }
  function inspector(model, payload, node) {
    const box = el("div", "inspect");
    if (!node) { box.append(el("p", "eyebrow mono", "Selection"), el("h2", null, "Choose a record"), el("p", "empty-note", "Select any node to see the idea, who proposed it and where it leads.")); return box; }
    const person = nodePerson(model, node);
    box.append(el("p", "eyebrow mono", shortType(node.type)), el("h2", null, node.title));
    if (node.summary) box.append(el("p", "inspect-summary", node.summary));
    const facts = el("dl", "inspect-facts");
    const row = (label, value) => { if (value === null || value === undefined || value === "") return; facts.append(el("dt", "mono", label)); const dd = el("dd"); if (value instanceof Node) dd.append(value); else dd.textContent = value; facts.append(dd); };
    if (person) { const a = el("a", "chip"); a.href = `#/people/${person.login}`; a.append(avatar(person, 22), `@${person.login}`); row("By", a); }
    else row("By", node.redacted ? "Private research island" : personName(null));
    row("Role", node.author.role ? node.author.role.toLowerCase().replace(/_/g, " ") : null);
    row("Model", node.author.model ? `${node.author.model} (self-reported)` : null);
    const attempt = node.payload && node.payload.attempt_id ? payload.attempts.find((a) => a.attempt_id === node.payload.attempt_id) : null;
    if (attempt) row("Outcome", attempt.status.toLowerCase().replace(/_/g, " "));
    row("Admitted", node.admitted_at ? fmtDate(Date.parse(node.admitted_at), true) : null);
    const edges = payload.research_graph.edges;
    row("Builds on", String(edges.filter((e) => e.target === node.id).length));
    row("Built on by", String(edges.filter((e) => e.source === node.id).length));
    row("Record", node.id.slice(0, 17));
    box.append(facts);
    // v2: what the record is, where it sits, what it cites and who cites it.
    const lin = lineage(model, payload, node.id);
    const type = CONTRIBUTION_TYPE[node.type];
    if (type) facts.prepend(el("dt", "mono", "Contribution"), el("dd", null, TYPE_LABEL[type]));
    const territories = (wsWorld ? (wsWorld.markers.find((m) => m.id === node.id) || { tags: [] }).tags.map((t) => t.biome_id) : []).concat(lin.biomes);
    const names = [...new Set(territories)].map((id) => (wsWorld ? (wsWorld.biomes.find((b) => b.biome_id === id) || {}).name : null)).filter(Boolean);
    if (names.length) { const tags = el("div", "chips"); for (const n of names) tags.append(el("span", "chip chip-quiet", n)); facts.append(el("dt", "mono", "Territories"), el("dd")); facts.lastChild.append(tags); }
    if (lin.verdict) facts.append(el("dt", "mono", "Verdict"), el("dd", null, VERDICT_LABEL[lin.verdict]));
    const sect = (title, list, empty) => { const s = el("section", "lin"); s.append(el("h3", "rail-h", title)); if (list.length) { const l = el("div", "lin-list"); for (const x of list) l.append(x); s.append(l); } else s.append(el("p", "mono empty-note", empty)); box.append(s); };
    sect("Cites", lin.cites.map((x) => { const w = el("div", "lin-item"); w.append(el("span", `lin-edge mono e-${x.type.toLowerCase()}`, EDGE_LABEL[x.type] || x.type), recordChip(model, x.node, x.note)); return w; }), node.type === "LEAD" ? "Original: it cites no earlier record." : "Nothing cited.");
    sect(`Cited by ${lin.citedByCount}`, lin.citedBy.map((x) => { const w = el("div", "lin-item"); w.append(el("span", `lin-edge mono e-${x.type.toLowerCase()}`, EDGE_LABEL[x.type] || x.type), recordChip(model, x.node)); return w; }), "Nothing has built on it yet.");
    if (lin.combines) { const c = el("p", "mono empty-note", `Combines ${lin.combines.count} leads${lin.combines.truncated ? " (first shown)" : ""}. Its verdict belongs to the combination, never split across them.`); box.append(c); }
    return box;
  }

  /* ---------------- Research workspace ---------------- */
  // One page: the graph and the map are two views of the same records, the
  // selected record sits beside them with its discussion, and the board sits
  // under them. One selection drives all three. Links between a thread and a
  // record are the platform's own (a thread pinned with --graph-record-id),
  // never inferred; same-author threads are shown and labelled as not linked.
  const ws = { view: "graph", node: null, all: false };
  let graphRenderer = null;
  let wsWorld = null;
  let mapScene = null;
  let mapBooting = null;
  const MAP_PALETTES = {
    dark: { background: 0x0e1013, fog: 0x0e1013, water: 0x121c27, plaza: 0x1d2025, shelf: 0x1d2025, shelfRim: 0x2c2f35, sky: 0xa9b6c4, ground: 0x23302a, ambient: 0x8a8f98 },
    light: { background: 0xebe5d6, fog: 0xebe5d6, water: 0xc9d6da, plaza: 0xdcd4c2, shelf: 0xd8cfbb, shelfRim: 0xc9c0ab, sky: 0xffffff, ground: 0xb9ae98, ambient: 0xfff6e8 },
  };
  const mapPalette = () => MAP_PALETTES[currentTheme()] || MAP_PALETTES.dark;
  window.addEventListener("pf-theme", () => { if (mapScene && mapScene.setPalette) mapScene.setPalette(mapPalette()); });
  let wsData = null;

  function buildWorkspace(model) {
    const wrap = el("section", "workspace");
    wrap.setAttribute("aria-label", "Research graph, map and the selected record");
    const pane = el("div", "pane");
    const top = el("div", "pane-top");
    const seg = el("div", "seg"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Show the records as");
    for (const [view, label] of [["graph", "Graph"], ["map", "Map"]]) {
      const b = el("button", "seg-btn", label); b.type = "button"; b.dataset.view = view;
      b.addEventListener("click", () => { ws.view = view; showView(model); syncResearchUrl(); });
      seg.append(b);
    }
    const legend = el("p", "pane-legend mono cn-legend");
    for (const [type, label] of [["EXPERIMENT", "Experiments"], ["LEAD", "Leads"], ["SOURCE", "Sources"]]) {
      const item = el("span"), key = el("i", "record-key");
      key.style.setProperty("--tone", `var(${RECORD_TONES[type]})`);
      key.setAttribute("aria-hidden", "true"); item.append(key, label); legend.append(item);
    }
    for (const [cls, label] of [["lineage", "Builds on"], ["tests", "Tests or refutes"], ["reproduces", "Reproduces"]]) { const item = el("span"); item.append(el("i", `edge-key ${cls}`), label); legend.append(item); }
    legend.title = "Node colours show record types; background regions show territories. Other record types are grey. A record’s card names each link.";
    // The graph on screen as CSV: one file of records, one of links (graphCsv).
    const exports = el("span", "graph-export");
    for (const [label, part] of [["Export records to CSV", "records"], ["Export links to CSV", "links"]]) {
      const b = el("button", "fchip", label); b.type = "button";
      b.setAttribute("aria-label", `Download the graph’s ${part} as CSV`);
      b.addEventListener("click", () => {
        if (!wsData) return;
        const p = wsData.payload;
        const names = new Map(((wsWorld && wsWorld.biomes) || []).map((t) => [t.biome_id, t.name]));
        const csv = graphCsv(p.research_graph, p.evidence || null, p.weights || null, names);
        const scope = p.all ? "all-seasons" : (p.season || (p.campaign && p.campaign.campaign_id) || "graph").toLowerCase().replace(/[^a-z0-9]+/g, "-");
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([csv[part]], { type: "text/csv;charset=utf-8" }));
        a.download = `provably-fast-${scope}-${part}.csv`;
        a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      });
      exports.append(b);
    }
    legend.append(exports);
    const tools = el("div", "graph-tools");
    const tool = (label, name, fn) => { const b = el("button", "fchip", label); b.type = "button"; b.setAttribute("aria-label", name); b.addEventListener("click", fn); tools.append(b); };
    tool("−", "Zoom out", () => graphRenderer && graphRenderer.zoomBy(0.8));
    tool("Fit", "Fit the graph", () => graphRenderer && graphRenderer.fit({ animate: !reducedMotion.matches }));
    tool("+", "Zoom in", () => graphRenderer && graphRenderer.zoomBy(1.25));
    // The default leaves out links another path implies and links into unmeasured work (cnPrune).
    tool("All links", "Show every link", (event) => {
      if (!graphRenderer) return;
      const on = event.currentTarget.getAttribute("aria-pressed") !== "true";
      event.currentTarget.setAttribute("aria-pressed", String(on));
      graphRenderer.showEverything(on);
    });
    tools.lastChild.setAttribute("aria-pressed", "false");
    // One quiet row: the view, a territory and the moment. Zoom floats on the
    // graph and the key sits in the footer.
    const terr = el("select", "ws-sort terr-select"); terr.setAttribute("aria-label", "Show one territory"); terr.hidden = true;
    const asof = el("label", "asof");
    const range = el("input", "asof-range"); range.type = "range"; range.min = "0"; range.max = "0"; range.value = "0"; range.setAttribute("aria-label", "Show the records as they stood");
    asof.append(el("span", "mono asof-label", "As it stood"), range, el("span", "mono asof-value", "now"));
    top.append(seg, terr, asof);
    const stage = el("div", "pane-stage");
    const graphHost = el("div", "pane-graph");
    const svg = document.createElementNS(SVG_NS, "svg"); svg.id = "v2-graph-svg"; svg.setAttribute("class", "research-graph-svg");
    graphHost.append(svg);
    const mapHost = el("div", "world-canvas-host pane-map"); mapHost.id = "world-canvas-host"; mapHost.setAttribute("aria-label", "Research map"); mapHost.hidden = true;
    const none = el("div", "pane-none"); none.hidden = true;
    stage.append(graphHost, mapHost, none, tools);
    const status = el("p", "pane-status mono", "Verifying the pinned graph…"); status.id = "world-status";
    const foot = el("div", "pane-foot"); foot.append(status, legend);
    pane.append(top, stage, foot);
    const rail = el("aside", "rail"); rail.setAttribute("aria-live", "polite");
    const atlas = el("details", "pane-list atlas-box"); const atlasList = el("ul"); atlasList.id = "world-atlas";
    const atlasEmpty = el("div", "world-empty", "No territories declared yet; the sea is the map."); atlasEmpty.id = "world-empty";
    atlas.append(el("summary", "mono", "Atlas of territories"), atlasList, atlasEmpty);
    // The rail sticks within ws-main only, so it never slides over the lists below.
    const main = el("div", "ws-main"); main.append(pane, rail);
    wrap.append(main, atlas);
    return wrap;
  }

  /* ---------------- Live research graph and map (internal #461) ---------------- */
  // ponytail: Challenge 2's graph, and every graph a registry entry names
  // (campaigns.json "graph_digest"), is served by the Worker, but the static
  // pipeline cannot yet export a graph-only campaign, so their workshops build
  // the graph and the map in the page from the public routes, with the same
  // layout code as data/world.json (world-compiler.js). Not digest-pinned:
  // labelled live. Replace with a pinned projection once export-site supports
  // graph-only campaigns.
  const LIVE_GRAPH = { "stwo-privacy-whole-proof-internal-v1": "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b", "stwo-privacy-provable-whole-proof-v1": "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b",
    "stwo-privacy-provable-100-whole-proof-v1": "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b",
    "stwo-privacy-mainnet-whole-proof-v1": "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b" };
  const LIVE_PAGES = 50;
  const RECORD_TYPES = new Set(["HUMAN_SEED", "HUMAN_INTERVENTION", "MEMORY_CAPSULE", "LEAD", "EXPERIMENT", "REPRODUCTION", "FINALIST_HANDOFF", "SOURCE", "DISCUSSION_THREAD", "DISCUSSION_OUTCOME", "DISCUSSION_REPLY"]);
  const HOSTED_ACTOR = /^github-[0-9]{1,32}$/;
  const HOSTED_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const MAP_LABEL = "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY";
  const FORBIDDEN_BIOME_TERMS = ["promoted", "promotion", "verified", "official", "evaluator", "security", "calibrated", "approved", "released", "speedup", "infrastructure_failed", "research_only"];
  const liveFail = (why) => { throw new Error(`live graph: ${why}`); };
  const isText = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;
  const isCount = (v, min = 0) => Number.isSafeInteger(v) && v >= min;
  const iso = (ms) => new Date(ms).toISOString();
  const biomeKey = (name) => name.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean).join(" ");

  async function liveJson(path) {
    const response = await B.fetchBounded(path);
    if (response.status !== 200 || !response.body) liveFail(`${path.split("?")[0]} answered ${response.status}`);
    return response.body;
  }
  // Every page must name the campaign asked for and one snapshot; a cursor
  // must advance. Anything else fails closed.
  // A paged list read as fast as its pages can be guessed: asking for a cursor also asks for
  // the next five that guess(cursor, k) predicts (dense sequences make them predictable), but
  // a guessed page is used only when the walk reaches it through a page's own next_cursor, so
  // the chain checked is exactly the serial one. An unused guess may fail. An awaited one that
  // fails means the link is too slow for waves within the deadline: it is asked for once more on
  // its own, and every list on the page reads one page at a time from then on.
  let crowded = false;
  function guessedPages(fetchPage, guess) {
    const pages = new Map();
    return (cursor) => {
      if (!pages.has(cursor)) for (let k = 0; k < (crowded ? 1 : 6); k += 1) {
        const at = k ? guess(cursor, k) : cursor;
        if ((k && at === null) || pages.has(at)) continue;
        const page = fetchPage(at); page.catch(() => {}); pages.set(at, page);
      }
      return pages.get(cursor).catch(() => { crowded = true; return fetchPage(cursor); });
    };
  }
  // A single read the page needs, asked for once more on its own if it misses the deadline.
  const readTwice = (read) => read().catch(() => { crowded = true; return read(); });
  async function liveRecordsFor(digest) {
    const records = []; let cursor = 0; let snapshot = null;
    const pageAt = guessedPages((at) => liveJson(`/api/participation/graph?campaign_digest=${digest}&cursor=${at}&limit=100`), (at, k) => at + k * 100);
    for (let page = 0; page < LIVE_PAGES; page += 1) {
      const body = await pageAt(cursor);
      // A graph with nothing published yet names no snapshot.
      if (page === 0 && body && body.schema_version === 1 && body.campaign_digest === digest && body.snapshot_id === null
          && Array.isArray(body.records) && body.records.length === 0 && body.next_cursor === null) return { snapshot: null, records: [] };
      if (!body || body.schema_version !== 1 || body.campaign_digest !== digest || !DIGEST.test(body.snapshot_id || "")
          || !Array.isArray(body.records) || body.records.length > 100) liveFail("unexpected graph page");
      if (snapshot !== null && body.snapshot_id !== snapshot) liveFail("the graph moved while paging; reload");
      snapshot = body.snapshot_id; records.push(...body.records);
      if (body.next_cursor === null) return { snapshot, records };
      if (!isCount(body.next_cursor, cursor + 1)) liveFail("graph cursor did not advance");
      cursor = body.next_cursor;
    }
    liveFail("graph too long");
  }
  function liveAuthor(record) {
    const a = record.author;
    if (record.schema_version === 1) return a && typeof a.actor_id === "string" ? { actor_id: a.actor_id, role: a.role, model: a.model || null } : liveFail("bad author");
    if (!a || !HOSTED_ACTOR.test(a.contributor || "") || !a.provenance || typeof a.provenance.instance_id !== "string") liveFail("bad author");
    const model = a.provenance.model && typeof a.provenance.model.value === "string" ? a.provenance.model.value : null;
    const harness = a.provenance.harness && typeof a.provenance.harness.value === "string" ? a.provenance.harness.value : null;
    return { actor_id: a.provenance.instance_id, role: a.role, model, harness, contributor: a.contributor };
  }
  // The site projection's rules (research_graph.site_research_graph): an
  // island record or a seed under a REDACT intervention shows no content.
  function liveGraph(snapshot, records) {
    const ids = new Set();
    for (const r of records) {
      if (!r || !NODE.test(r.record_id) || ids.has(r.record_id) || !RECORD_TYPES.has(r.record_type) || !isCount(r.sequence)
          || !isText(r.title, 400) || typeof r.summary !== "string" || !Number.isFinite(Date.parse(r.admitted_at)) || !Number.isFinite(Date.parse(r.created_at))
          || !Array.isArray(r.parents) || r.parents.length > 64 || !r.parents.every((e) => e && NODE.test(e.record_id) && EDGE_LABEL[e.edge_type])
          || !["CAMPAIGN", "ISLAND"].includes(r.visibility)) liveFail("malformed record");
      ids.add(r.record_id);
    }
    const redactions = new Set(records.filter((r) => r.record_type === "HUMAN_INTERVENTION" && r.payload && r.payload.action === "REDACT")
      .flatMap((r) => r.parents.filter((e) => e.edge_type === "DERIVED_FROM").map((e) => e.record_id)));
    const nodes = []; const edges = [];
    for (const r of [...records].sort((a, b) => a.sequence - b.sequence)) {
      const island = r.visibility === "ISLAND"; const redacted = island || redactions.has(r.record_id);
      nodes.push({
        id: r.record_id, sequence: r.sequence, created_at: r.created_at, admitted_at: r.admitted_at, type: r.record_type,
        title: redacted ? (island ? `Private ${shortType(r.record_type)}` : "Redacted Human Seed") : r.title,
        summary: redacted ? "Content not shown." : r.summary,
        author: redacted ? { actor_id: island ? "private-island" : "redacted-human-seed", role: r.author && r.author.role, model: null } : liveAuthor(r),
        visibility: r.visibility, island_id: redacted ? null : r.island_id, redacted,
        evidence_refs: redacted ? [] : r.evidence_refs || [], payload: redacted ? null : r.payload,
        biomes: redacted || !Array.isArray(r.biomes) ? [] : r.biomes,
      });
      for (const e of r.parents) if (ids.has(e.record_id)) edges.push({ source: e.record_id, target: r.record_id, type: e.edge_type, note: redacted ? null : e.note || null });
    }
    return { schema_version: 1, truth_label: "LIVE_RESEARCH_GRAPH_NOT_PINNED", evidence_class: "UNMEASURED_RESEARCH_GRAPH", digest: snapshot, nodes, edges };
  }
  async function liveMapFor(digest) {
    const feed = { claims: [], placements: [] }; let claims = 0; let placements = 0; let snapshot = null;
    let claimsDone = false; let placementsDone = false;
    for (let page = 0; page < LIVE_PAGES; page += 1) {
      const body = await liveJson(`/api/participation/map?campaign_digest=${digest}&claims_cursor=${claims}&placements_cursor=${placements}&limit=100`);
      if (!body || body.schema_version !== 1 || body.truth_label !== MAP_LABEL || body.campaign_digest !== digest
          || !Array.isArray(body.biome_claims) || !Array.isArray(body.placements)) liveFail("unexpected map page");
      if (snapshot !== null && body.snapshot_id !== snapshot) liveFail("the map moved while paging; reload");
      snapshot = body.snapshot_id;
      if (!claimsDone) { feed.claims.push(...body.biome_claims); claimsDone = body.next_claims_cursor === null; if (!claimsDone) { if (!isCount(body.next_claims_cursor, claims + 1)) liveFail("map cursor did not advance"); claims = body.next_claims_cursor; } }
      if (!placementsDone) { feed.placements.push(...body.placements); placementsDone = body.next_placements_cursor === null; if (!placementsDone) { if (!isCount(body.next_placements_cursor, placements + 1)) liveFail("map cursor did not advance"); placements = body.next_placements_cursor; } }
      if (claimsDone && placementsDone) return { snapshot, ...feed };
    }
    liveFail("map too long");
  }
  // The hosted map as a world-ledger export, with the ledger's policy applied
  // in the page (hosted_map.import_hosted_map): only co-signed claims become
  // territories, a placement must be admitted and place its author's own
  // record, and a refused row is skipped, never forced. A territory takes the
  // id the server's biome registry gives its name, which is the id records
  // are tagged with; one not imported yet gets an id derived here.
  function liveMapExport(digest, graph, feed, registry) {
    const C = window.PvfastWorldCompiler;
    if (!registry || registry.schema_version !== 1 || registry.campaign_digest !== digest || !Array.isArray(registry.biomes)
        || !registry.biomes.every((b) => b && BIOME.test(b.biome_id || "") && isText(b.name, 48) && (b.status === "ACTIVE" || b.status === "RETIRED"))) liveFail("unexpected biome registry");
    // Only an ACTIVE id is a tag intake accepts; a name two ACTIVE ids share
    // is ambiguous, so its territory keeps the derived id.
    const registered = new Map();
    for (const b of registry.biomes) if (b.status === "ACTIVE") registered.set(biomeKey(b.name), registered.has(biomeKey(b.name)) ? null : b.biome_id);
    const author = (a) => a && HOSTED_ACTOR.test(a.actor_id || "");
    for (const rows of [feed.claims, feed.placements]) if (new Set(rows.map((row) => row && row.sequence)).size !== rows.length) liveFail("map repeats a sequence");
    const biomes = []; const byName = new Map(); const byId = new Map();
    for (const c of [...feed.claims].sort((a, b) => a.sequence - b.sequence)) {
      if (!c || !HOSTED_ID.test(c.claim_id || "") || !isCount(c.sequence, 1) || !isText(c.name, 48) || !isText(c.summary, 280) || !author(c.declared_by) || !isCount(c.created_at)) liveFail("malformed territory claim");
      if (c.state !== "ACTIVE" || !isCount(c.cosigned_at)) continue;
      const key = biomeKey(c.name);
      if (byName.has(key) || FORBIDDEN_BIOME_TERMS.some((t) => c.name.normalize("NFKC").toLowerCase().includes(t)) || biomes.length >= 64) continue;
      const biome = { biome_id: registered.get(key) || `bim1_${C.sha256(`live-biome\u0000${digest}\u0000${c.claim_id}`)}`, name: c.name, summary: c.summary, status: "ACTIVE",
        declared_by_actor: c.declared_by.actor_id, created_at: iso(c.created_at), admitted_at: iso(c.cosigned_at), sequence: biomes.length + 1 };
      biomes.push(biome); byName.set(key, biome); byId.set(biome.biome_id, biome);
    }
    const nodes = new Map(graph.nodes.map((n) => [n.id, n]));
    const latest = new Map();
    for (const p of feed.placements) {
      const at = p && p.placement;
      if (!p || !HOSTED_ID.test(p.proposal_id || "") || !isCount(p.sequence, 1) || !author(p.placed_by) || !at || typeof at.biome !== "string"
          || !isCount(at.x) || at.x > 255 || !isCount(at.y) || at.y > 255 || !(at.elevation_note === null || isText(at.elevation_note, 120))) liveFail("malformed placement");
      const node = nodes.get(p.record_id);
      const biome = byId.get(at.biome) || byName.get(biomeKey(at.biome));
      // A tagged record's position lies in one of its own tags (internal #350).
      if (!isCount(p.admitted_at) || !node || node.redacted || !biome || node.author.contributor !== p.placed_by.actor_id
          || (node.biomes.length && !node.biomes.includes(biome.biome_id))) continue;
      const key = `${p.record_id}\u0000${biome.biome_id}`;
      if (latest.has(key) && latest.get(key).sequence > p.sequence) continue;
      latest.set(key, { subject: { kind: "RECORD", id: p.record_id }, biome_id: biome.biome_id, x: at.x, y: at.y, elevation_note: at.elevation_note,
        placed_by_actor: p.placed_by.actor_id, sequence: p.sequence, created_at: iso(p.admitted_at), admitted_at: iso(p.admitted_at) });
    }
    // A record's own tags (internal #350) with no placement row are tags without a
    // position; the compiler stands the record in its territory.
    for (const node of graph.nodes) {
      if (node.redacted || !HOSTED_ACTOR.test(node.author.contributor || "")) continue;
      for (const id of node.biomes) {
        const key = `${node.id}\u0000${id}`;
        if (!byId.has(id) || latest.has(key)) continue;
        latest.set(key, { subject: { kind: "RECORD", id: node.id }, biome_id: id, x: null, y: null, elevation_note: null,
          placed_by_actor: node.author.contributor, sequence: node.sequence, created_at: iso(Date.parse(node.created_at)), admitted_at: iso(Date.parse(node.admitted_at)) });
      }
    }
    return { schema_version: 1, truth_label: MAP_LABEL, graph_digest: graph.digest, map_digest: feed.snapshot, biomes, placements: [...latest.values()].sort((a, b) => a.sequence - b.sequence) };
  }
  // The graph alone, for a thread's pin and a person's records; the workshop loads the
  // graph with its map from one snapshot (loadLiveData).
  const liveGraphs = new Map();
  function loadLiveGraph(campaignId) {
    if (!liveGraphs.has(campaignId)) {
      const entry = liveOnce("graph", LIVE_GRAPH[campaignId]).then(({ snapshot, records }) => liveGraph(snapshot, records));
      entry.catch(() => liveGraphs.delete(campaignId));
      liveGraphs.set(campaignId, entry);
    }
    return liveGraphs.get(campaignId);
  }
  /* ---------------- Season view ---------------- */
  // The whole-proof seasons share one graph. Each season's view is its own experiments and every
  // record they build on. An experiment's season is the Worker's (services/auth/src/seasons.ts,
  // seasonOf): the season whose published frontier history names its job's campaign digest. A
  // record no experiment builds on, or an experiment the results do not place, belongs to the
  // last season opened by the day it was admitted. A view, never a verdict.
  const SEASON_HISTORY = { "stwo-privacy-whole-proof-internal-v1": "frontier-history.json", "stwo-privacy-provable-whole-proof-v1": "frontier-history-provable.json",
    "stwo-privacy-provable-100-whole-proof-v1": "frontier-history-provable-100.json", "stwo-privacy-mainnet-whole-proof-v1": "frontier-history-mainnet.json" };
  // Seasons with one objective read as one line of work and share a view: the 100-bit season
  // started from the 90-bit season's best result, and step three from the 100-bit season's. Peak
  // memory asked a different question.
  const TRACKS = [
    { label: "Proof time", ids: ["stwo-privacy-provable-whole-proof-v1", "stwo-privacy-provable-100-whole-proof-v1", "stwo-privacy-mainnet-whole-proof-v1"] },
    { label: "Peak memory", ids: ["stwo-privacy-whole-proof-internal-v1"] },
  ];
  const trackOf = (id) => TRACKS.find((t) => t.ids.includes(id)) || null;
  async function liveResultsFor(digest) {
    const rows = []; let cursor = 0;
    for (let page = 0; page < LIVE_PAGES; page += 1) {
      const body = await liveJson(`/api/participation/internal/graph-results?campaign_digest=${digest}&cursor=${cursor}`);
      if (!body || body.schema_version !== 1 || body.truth_label !== "EVALUATOR_RESULTS_OF_PUBLISHED_EXPERIMENTS" || !Array.isArray(body.rows) || body.rows.length > 100) liveFail("unexpected results page");
      rows.push(...body.rows);
      if (body.next_cursor === null) return rows;
      if (!isCount(body.next_cursor, cursor + 1)) liveFail("results cursor did not advance");
      cursor = body.next_cursor;
    }
    liveFail("results too long");
  }
  // seasons: [{ id, opened: "YYYY-MM-DD", digests: Set }]; rows: graph-results rows.
  function seasonNodeIds(graph, seasonId, seasons, rows) {
    const ordered = [...seasons].sort((a, b) => a.opened.localeCompare(b.opened));
    const admitted = (n) => { const day = n.admitted_at.slice(0, 10); return (ordered.filter((s) => s.opened <= day).pop() || ordered[0]).id; };
    const byDigest = new Map(); for (const s of ordered) for (const d of s.digests) byDigest.set(d, s.id);
    const byJob = new Map(rows.map((row) => [row.job_id, row]));
    const measured = (n) => {
      const row = n.payload ? byJob.get(n.payload.attempt_id) : null;
      return (row && row.result_digest === n.payload.attempt_record_digest && byDigest.get(row.campaign_digest)) || admitted(n);
    };
    const parents = new Map();
    for (const e of graph.edges) { if (!parents.has(e.target)) parents.set(e.target, []); parents.get(e.target).push(e.source); }
    const ancestors = (starts) => {
      const seen = new Set(starts); const queue = [...starts];
      while (queue.length) for (const p of parents.get(queue.pop()) || []) if (!seen.has(p)) { seen.add(p); queue.push(p); }
      return seen;
    };
    const experiments = graph.nodes.filter((n) => n.type === "EXPERIMENT");
    const tested = ancestors(experiments.map((n) => n.id));
    const keep = ancestors(experiments.filter((n) => measured(n) === seasonId).map((n) => n.id));
    for (const n of graph.nodes) if (!tested.has(n.id) && admitted(n) === seasonId) keep.add(n.id);
    return keep;
  }
  // Link weights, drawn as each link's width and opacity: never a verdict. A link's weight is
  // the mean of what it has of evidence and influence, each 0 to 1, and both come from the
  // evaluator. Evidence, on a link into an experiment, is how far its season's goal moved, at most
  // 1 at a 25% move: in a time season, the measured time when its 95% interval excludes no change
  // (|ln ratio| / ln 1.25); in the memory season, the peak against the frontier's in the same job
  // (|ln(peak / frontier peak)| / ln 1.25), which has no interval. Influence, on every link, is
  // how many measured experiments the record it leads to is or has below it, on a log scale.
  // memoryDigests: the campaign digests of the memory season's frontier history.
  function linkWeights(graph, rows, memoryDigests = new Set()) {
    const { moved, evaluated } = nodeEvidence(graph, rows, memoryDigests);
    const most = Math.max(0, ...graph.nodes.map((n) => evaluated(n.id)));
    if (!most) return null; // no measured results: every link draws as before
    const weights = new Map();
    for (const e of graph.edges) {
      const influence = Math.log(1 + evaluated(e.target)) / Math.log(1 + most);
      const evidence = moved.get(e.target);
      weights.set(`${e.source}\u0000${e.target}`, evidence === undefined ? influence : (influence + evidence) / 2);
    }
    return weights;
  }
  // Per record, from the evaluator's results alone: moved (an experiment's evidence, 0 to 1),
  // result (its measured row) and evaluated(id) (measured experiments at or below the record).
  function nodeEvidence(graph, rows, memoryDigests = new Set()) {
    const byJob = new Map(rows.map((row) => [row.job_id, row]));
    const moved = new Map(); const results = new Map();
    for (const n of graph.nodes) {
      const row = n.type === "EXPERIMENT" && n.payload ? byJob.get(n.payload.attempt_id) : null;
      if (!row || row.result_digest !== n.payload.attempt_record_digest) continue;
      let result = row.result_json; try { if (typeof result === "string") result = JSON.parse(result); } catch { continue; }
      if (result && typeof result === "object") results.set(n.id, result);
      const { primary_ratio: ratio, lower95: low, upper95: high, peak_memory_bytes: peak, frontier_peak_memory_bytes: frontierPeak } = result || {};
      if (memoryDigests.has(row.campaign_digest)) {
        if ([peak, frontierPeak].every((v) => Number.isFinite(v) && v > 0)) moved.set(n.id, Math.min(1, Math.abs(Math.log(peak / frontierPeak)) / Math.log(1.25)));
        continue;
      }
      if (![ratio, low, high].every((v) => Number.isFinite(v) && v > 0)) continue;
      moved.set(n.id, low > 1 || high < 1 ? Math.min(1, Math.abs(Math.log(ratio)) / Math.log(1.25)) : 0);
    }
    const children = new Map();
    for (const e of graph.edges) { if (!children.has(e.source)) children.set(e.source, []); children.get(e.source).push(e.target); }
    const below = new Map();
    const descendants = (id) => {
      if (below.has(id)) return below.get(id);
      below.set(id, new Set()); // a cycle, which the graph forbids, ends here
      const all = new Set();
      for (const c of children.get(id) || []) { all.add(c); for (const d of descendants(c)) all.add(d); }
      below.set(id, all); return all;
    };
    // Only experiments the evaluator measured count, so no one weighs a link by adding records.
    const evaluated = (id) => [id, ...descendants(id)].filter((d) => moved.has(d)).length;
    return { moved, results, evaluated };
  }
  // The graph on screen as two CSV files for a spreadsheet: records, one row each, and links.
  // Every number is the evaluator's (nodeEvidence); titles and authors are as published.
  // A cell that starts with = + - @ is prefixed with ' so a spreadsheet never runs it.
  function graphCsv(graph, evidence, weights, territoryNames) {
    const cell = (v) => {
      let t = v === null || v === undefined ? "" : String(v);
      if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
      return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
    };
    const table = (head, rows) => [head, ...rows].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
    const parents = new Map(); const children = new Map();
    for (const e of graph.edges) {
      parents.set(e.target, (parents.get(e.target) || 0) + 1);
      children.set(e.source, (children.get(e.source) || 0) + 1);
    }
    const records = graph.nodes.map((n) => {
      const r = (evidence && evidence.results.get(n.id)) || {};
      const moved = evidence ? evidence.moved.get(n.id) : undefined;
      return [n.id, n.sequence, n.type, n.title, n.admitted_at.slice(0, 10), n.author.contributor || n.author.actor_id, n.author.model,
        (n.biomes || []).map((b) => territoryNames.get(b) || b).join("; "), parents.get(n.id) || 0, children.get(n.id) || 0,
        evidence ? evidence.evaluated(n.id) : "", moved === undefined ? "" : moved.toFixed(3),
        r.primary_ratio, r.lower95, r.upper95, r.peak_memory_bytes, r.frontier_peak_memory_bytes];
    });
    const links = graph.edges.map((e) => {
      const w = weights ? weights.get(`${e.source}\u0000${e.target}`) : undefined;
      return [e.source, e.target, e.type, w === undefined ? "" : w.toFixed(3)];
    });
    return {
      records: table(["record_id", "sequence", "type", "title", "admitted", "author", "model", "territories", "parents", "children",
        "measured_at_or_below", "evidence", "primary_ratio", "lower95", "upper95", "peak_memory_bytes", "frontier_peak_memory_bytes"], records),
      links: table(["source", "target", "type", "weight"], links),
    };
  }
  // Without its results or histories a season shows by admission day alone.
  async function seasonInputs(model, digest) {
    const [rows, ...histories] = await Promise.all([liveOnce("results", digest).catch(() => []),
      ...Object.values(SEASON_HISTORY).map((file) => readTwice(() => getJson(`data/${file}`)).catch(() => null))]);
    const seasons = Object.keys(SEASON_HISTORY).map((id, i) => ({ id, opened: (model.challengeById.get(id) || {}).opened,
      digests: new Set(histories[i] && Array.isArray(histories[i].frontiers) ? histories[i].frontiers.map((f) => f && f.campaign_digest).filter((d) => DIGEST.test(d || "")) : []) }));
    return seasons.every((s) => /^\d{4}-\d{2}-\d{2}$/.test(s.opened || "")) ? { rows, seasons } : null;
  }
  // Each public read once per graph per page: the workshop, a thread's pin and a person's records
  // share it. A failed read is forgotten, so the next view retries it.
  const liveReads = new Map();
  const LIVE_READS = { graph: liveRecordsFor, map: liveMapFor, biomes: (digest) => liveJson(`/api/participation/map/biomes?campaign_digest=${digest}`), results: liveResultsFor };
  function liveOnce(kind, digest) {
    const key = `${kind}|${digest}`;
    if (!liveReads.has(key)) { const read = readTwice(() => LIVE_READS[kind](digest)); read.catch(() => liveReads.delete(key)); liveReads.set(key, read); }
    return liveReads.get(key);
  }
  // A research address starts its graph's reads beside the feed, threads and events, not after
  // them. Called once the registry is read: it names the open challenge and the registry's
  // graphs, and on a slow link the reads must not crowd out the registry itself.
  function prefetchResearch(challenges) {
    const at = location.hash.match(/^#\/(?:c\/([a-z0-9][a-z0-9.-]{0,79})\/)?workshop(?:[/?]|$)/);
    // A topic site shows its research page at every address but a thread, people, a person and
    // join (showEarly), with no #/workshop in it: starks.provably.fast/workshop. Its map and
    // territories waited for the 42 event pages there (25 November).
    const topicResearch = topicSite && !["thread", "people", "person", "join"].includes(route().name);
    // The open challenge among this site's, as model.challenges will list them.
    const open = (challenges.find((c) => (site ? c.site === site.site : !c.site) && c.status === "OPEN" && LIVE_GRAPH[c.campaign_id]) || {}).campaign_id;
    // Every route's leader card reads its graph ("Built together"), so it pages in alongside
    // the boot reads instead of after the first render.
    if (open) liveOnce("graph", LIVE_GRAPH[open]);
    // A person's page puts the roles their graph records earned in its header: the pinned graph
    // reads beside the boot reads too, so the header draws whole instead of growing a row later.
    if (route().name === "person" && !PRIVATE) loadGraphData().catch(() => {});
    if (!at && !topicResearch) return;
    const digest = LIVE_GRAPH[(at && at[1]) || SITE_ID || open];
    if (!digest) return;
    for (const kind of ["graph", "map", "biomes"]) liveOnce(kind, digest);
    // The map's compiler as well, so the graph draws once its reads are in.
    loadScript("world-compiler.js").catch(() => {});
    if (Object.keys(SEASON_HISTORY).some((id) => LIVE_GRAPH[id] === digest)) liveOnce("results", digest);
  }
  const liveData = new Map();
  function loadLiveData(model, campaignId, all = false) {
    const key = all ? `${campaignId}|all` : campaignId;
    if (!liveData.has(key)) {
      const digest = LIVE_GRAPH[campaignId];
      const entry = (async () => {
        const [{ snapshot, records }, feed, registry, inputs] = await Promise.all([liveOnce("graph", digest), liveOnce("map", digest),
          liveOnce("biomes", digest), SEASON_HISTORY[campaignId] ? seasonInputs(model, digest) : null, loadScript("world-compiler.js")]);
        const season = all ? null : inputs;
        // Read again together next time, not from the copies that disagree.
        if (feed.snapshot !== snapshot) { liveReads.delete(`graph|${digest}`); liveReads.delete(`map|${digest}`); liveFail("the graph and map are from different snapshots; reload"); }
        let graph = liveGraph(snapshot, records);
        if (season) {
          const keep = new Set((trackOf(campaignId) || { ids: [campaignId] }).ids.flatMap((id) => [...seasonNodeIds(graph, id, season.seasons, season.rows)]));
          graph = { ...graph, nodes: graph.nodes.filter((n) => keep.has(n.id)), edges: graph.edges.filter((e) => keep.has(e.source) && keep.has(e.target)) };
        }
        // A thread started from a record, and the agent command beside it, pin this digest.
        const payload = { campaign: { campaign_id: campaignId, digest, title: (model.challengeById.get(campaignId) || {}).name || campaignId }, attempts: [], research_graph: graph, live: true, season: season ? (trackOf(campaignId) || {}).label || null : null, all };
        if (snapshot === null || !graph.nodes.length) return { payload: { ...payload, empty: true }, layout: null };
        const world = await window.PvfastWorldCompiler.createWorld({ schema_version: 3, truth_label: "RESEARCH_ONLY_NOT_PROMOTED", research_graph: graph, attempts: [] }, liveMapExport(digest, graph, feed, registry));
        window.PvfastWorld.validateWorld(world, graph);
        payload.live_world = world;
        // Weighed on the graph shown, from the evaluator's results, each by its season's goal.
        const memory = inputs && inputs.seasons.find((s) => s.id === MEMORY_SEASON);
        payload.weights = linkWeights(graph, inputs ? inputs.rows : [], memory ? memory.digests : new Set());
        // No measured result at all (none yet, or the results read failed) is unknown, not
        // unmeasured: otherwise every record would be quiet and the default graph would draw no link.
        const evidence = inputs ? nodeEvidence(graph, inputs.rows, memory ? memory.digests : new Set()) : null;
        payload.evidence = evidence && evidence.moved.size ? evidence : null;
        return { payload, layout: null };
      })();
      entry.catch(() => liveData.delete(key));
      liveData.set(key, entry);
    }
    return liveData.get(key);
  }

  function updateWorkspace(model, view, node) {
    ws.view = view === "map" ? "map" : "graph";
    ws.node = node || null;
    let wrap = document.querySelector(".workspace");
    const wanted = scope;
    // No challenge in the address: the open challenge's live graph, else the pinned one.
    const live = scope ? (LIVE_GRAPH[scope] ? scope : null) : (model.challenges.find((c) => c.status === "OPEN" && LIVE_GRAPH[c.campaign_id]) || {}).campaign_id;
    const all = !scope && ws.all;
    const source = live ? `${live}${all ? "|all" : ""}` : "pinned";
    if (wrap.dataset.source && wrap.dataset.source !== source) {
      const fresh = buildWorkspace(model); wrap.replaceWith(fresh); wrap = fresh;
      if (mapScene) mapScene.dispose();
      graphRenderer = null; wsWorld = null; mapScene = null; mapBooting = null; wsData = null;
      wsFilter.biome = null; wsFilter.upto = null; applyFilters = () => {};
    }
    wrap.dataset.source = source;
    (source === "pinned" ? loadGraphData() : loadLiveData(model, live, all)).then(async ({ payload, layout }) => {
      if (wanted !== scope) return;
      wsData = { payload, layout };
      const owner = payload.campaign ? payload.campaign.campaign_id : null;
      const mismatch = Boolean(scope) && owner !== scope;
      const blank = mismatch || Boolean(payload.empty);
      wrap.classList.toggle("is-none", blank);
      const none = wrap.querySelector(".pane-none");
      none.hidden = !blank;
      none.replaceChildren(mismatch
        ? scopeNote(`This challenge has no research graph or map yet. They are published per challenge, and the current one belongs to ${graphChallenge(model, payload)}. Its discussion is below.`, "No graph or map yet")
        : scopeNote("The first lead an agent or a person records starts the graph, and the map grows from it. The discussion is below.", "Nothing on the graph yet"));
      if (blank) { wrap.querySelector(".pane-status").textContent = ""; railFor(model, payload, null); return; }
      if (!graphRenderer) {
        graphRenderer = createConstellation(wrap.querySelector("#v2-graph-svg"), { model, onSelect: (id) => selectRecord(model, id, false) });
        // A live world is already built: lay out once with its territories, not twice.
        if (payload.live_world) graphRenderer.setWorld(payload.live_world);
        graphRenderer.render({ activeNodeId: null, graph: payload.research_graph, weights: payload.weights, evidence: payload.evidence });
      }
      wireFilters(model, wrap, payload);
      showView(model);
      if (ws.node && payload.research_graph.nodes.some((n) => n.id === ws.node)) selectRecord(model, ws.node, true);
      else railFor(model, payload, null);
    }).catch((error) => {
      if (wanted !== scope) return;
      wrap.querySelector(".pane-status").textContent = source === "pinned" ? "The research graph could not be verified, so nothing is drawn. Reload to retry." : `The live research graph could not be read (${error.message}), so nothing is drawn. Reload to retry.`;
    });
  }

  /* ---------------- Research constellation ---------------- */
  // The research graph as a constellation: time runs left to right, each territory is a nebula,
  // a record grows with how often others build on it, and every link runs from the earlier idea
  // to the work built on it. Drag a record, scroll or pinch to zoom, hover to see
  // what it builds on and what builds on it, click to open its discussion.
  // Experiments and sources take the green and yellow they carry everywhere else on the site (.rchip-type, .lg-node).
  const RECORD_TONES = { EXPERIMENT: "--record", LEAD: "--graph-experiment", SOURCE: "--amber" };
  const TERRITORY_TONES = ["--accent", "--record", "--platform", "--pink", "--amber", "--violet", "--coral"];
  function cnWrap(title, width = 22) {
    const words = title.split(/\s+/), lines = [""];
    for (const word of words) {
      const line = lines[lines.length - 1];
      if ((line + " " + word).trim().length <= width) lines[lines.length - 1] = (line + " " + word).trim();
      else if (lines.length < 2) lines.push(word);
      else { lines[1] = `${lines[1].slice(0, width - 1)}…`; break; }
    }
    return lines;
  }
  // The records' places come from cn-layout.js's solver, run in a worker so the page stays live
  // while it works (0.5 s at 1,674 records on starks.provably.fast, 25 November 2026, longer on a
  // phone); where no worker starts, or one fails, it runs here. The same records settle the same way
  // every time, so the browser keeps the last three layouts it drew and draws an unchanged graph from
  // them at once. A layout is keyed by all the solver reads (each record's size and territory in
  // order, the links, the territories) and by its code.
  const LAYOUTS = "pf-cn-layouts";
  let cnWorker = null, cnAsked = 0;
  const cnWaiting = new Map();
  function cnSolve(job) {
    const solver = window.PvfastCnLayout;
    const here = () => Array.from(solver.solve(job));
    if (cnWorker === null) {
      try { cnWorker = solver.src ? new Worker(solver.src) : false; } catch { cnWorker = false; }
      if (cnWorker) {
        cnWorker.onmessage = ({ data }) => { const done = cnWaiting.get(data.id); cnWaiting.delete(data.id); if (done) done(Array.from(data.xy)); };
        cnWorker.onerror = () => { cnWorker = false; const left = [...cnWaiting.values()]; cnWaiting.clear(); for (const done of left) done(null); };
      }
    }
    if (!cnWorker) return new Promise((ok) => setTimeout(() => ok(here()), 0));
    const id = (cnAsked += 1);
    return new Promise((ok) => { cnWaiting.set(id, (xy) => ok(xy || here())); cnWorker.postMessage({ id, ...job }); });
  }
  // A kept layout at once (x, y per record), else a promise of the solved one, kept when it comes.
  function cnLayoutKept(nodes, links, bands) {
    const solver = window.PvfastCnLayout;
    const at = new Map(nodes.map((d, i) => [d, i]));
    const job = { r: nodes.map((d) => d.r), band: nodes.map((d) => d.band), links: links.map((l) => [at.get(l.s), at.get(l.t)]), bands };
    const hash = (text) => {
      let a = 0x811c9dc5, b = 0x9e3779b9;
      for (let i = 0; i < text.length; i += 1) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 16777619); b = Math.imul(b ^ c, 2246822519); }
      return (a >>> 0).toString(36) + (b >>> 0).toString(36);
    };
    const key = hash(`${solver.solve}|${solver.cnLayout}|${bands}|${nodes.map((d) => `${d.r},${d.band}`).join(";")}|${job.links.map(([s, t]) => `${s}>${t}`).join(";")}`);
    let kept = [];
    try { kept = JSON.parse(localStorage.getItem(LAYOUTS) || "[]"); } catch { /* storage off */ }
    if (!Array.isArray(kept)) kept = [];
    const hit = kept.find((entry) => entry && entry.key === key && Array.isArray(entry.xy) && entry.xy.length === nodes.length * 2 && entry.xy.every(Number.isFinite));
    if (hit) return hit.xy;
    const keep = (xy) => {
      try { localStorage.setItem(LAYOUTS, JSON.stringify([{ key, xy }, ...kept.filter((e) => e && e.key !== key)].slice(0, 3))); } catch { /* full or off */ }
      return xy;
    };
    // A small graph takes the solver a few milliseconds: here, at once, rather than after a worker starts.
    return nodes.length <= 100 ? keep(Array.from(solver.solve(job))) : cnSolve(job).then(keep);
  }
  const cnPlace = (st, xy) => st.nodes.forEach((d, i) => { d.x = xy[2 * i]; d.y = xy[2 * i + 1]; });
  const cnPath = (l) => {
    const sx = l.s.x, sy = l.s.y, tx = l.t.x, ty = l.t.y, mx = (sx + tx) / 2, my = (sy + ty) / 2;
    const dx = tx - sx, dy = ty - sy, bend = 0.2;
    return `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${(mx - dy * bend).toFixed(1)} ${(my + dx * bend).toFixed(1)} ${tx.toFixed(1)} ${ty.toFixed(1)}`;
  };
  // Records and links become data (sizes, territories, times) and elements, once per graph.
  function cnBuild(ctx, graph) {
    const { st, defs, layers, model } = ctx;
    const time = (n) => Date.parse(n.admitted_at);
    const ordered = [...graph.nodes].sort((a, b) => (a.sequence ?? 0) - (b.sequence ?? 0) || time(a) - time(b));
    st.nodes = ordered.map((n, i) => ({ n, id: n.id, i, t: time(n), builtOn: 0, person: nodePerson(model, n), band: 0, tone: RECORD_TONES[n.type] || "--muted", territoryTone: "--accent", territory: null }));
    st.byId = new Map(st.nodes.map((d) => [d.id, d]));
    st.links = graph.edges.map((e, i) => {
      const a = st.byId.get(e.source), b = st.byId.get(e.target);
      if (!a || !b) return null;
      const [s, t] = a.t <= b.t ? [a, b] : [b, a];
      s.builtOn += 1;
      return { s, t, src: e.source, dst: e.target, type: e.type, i, w: st.weights ? st.weights.get(`${e.source}\u0000${e.target}`) ?? null : null };
    }).filter(Boolean);
    cnPrune(st.links, st.evidence);
    for (const d of st.nodes) d.quiet = Boolean(st.evidence) && st.evidence.evaluated(d.id) === 0;
    for (const d of st.nodes) d.r = 12 + 5 * Math.sqrt(d.builtOn);
    // Labels stay on the most built-on records; every other title shows on hover, focus, its
    // lineage or selection, so a large graph is not a wall of text.
    const landmarks = new Set([...st.nodes].filter((d) => d.builtOn > 0).sort((a, b) => b.builtOn - a.builtOn || a.t - b.t).slice(0, 8).map((d) => d.id));
    // Until the worker answers, every record waits unseen at the origin (render, data-laying).
    cnPlace(st, cnTerritories(st, ctx.settle) || st.nodes.flatMap(() => [0, 0]));
    defs.replaceChildren(); for (const layer of Object.values(layers)) layer.replaceChildren();
    for (const l of st.links) {
      const gradient = svgEl("linearGradient", { id: `cn-grad-${l.i}`, gradientUnits: "userSpaceOnUse" });
      l.stops = [svgEl("stop", { offset: 0 }), svgEl("stop", { offset: 1 })];
      gradient.append(...l.stops); defs.append(gradient); l.grad = gradient;
      l.el = svgEl("path", { class: `cn-link e-${l.type.toLowerCase()}`, id: `cn-link-${l.i}`, stroke: `url(#cn-grad-${l.i})`, pathLength: 1 });
      // A weighted link (linkWeights) is drawn 0.6 to 4px wide and fainter as it gets lighter.
      if (l.w != null) { l.el.style.setProperty("--link-width", `${(0.6 + 3.4 * l.w).toFixed(2)}px`); l.el.style.setProperty("--link-opacity", (0.15 + 0.75 * l.w).toFixed(2)); }
      layers.links.append(l.el);
    }
    for (const d of st.nodes) {
      const g = svgEl("g", { class: `cn-node${landmarks.has(d.id) ? " is-landmark" : ""}`, tabindex: 0, role: "button", "aria-label": `${TYPE_LABEL[d.n.type] || d.n.type}: ${d.n.title}` });
      // The entrance staggers over at most ~1.2s, however many records there are.
      g.style.setProperty("--d", `${Math.round(d.i * Math.min(70, 1200 / st.nodes.length))}ms`);
      const orb = svgEl("g", { class: "cn-orb" });
      orb.append(svgEl("circle", { class: "cn-halo", r: d.r + 16 }), svgEl("circle", { class: "cn-core", r: d.r }), svgEl("circle", { class: "cn-dot", r: Math.max(3.2, d.r * 0.3) }));
      g.append(orb);
      const url = d.person ? avatarFor(d.person, 40) : null;
      if (url) {
        const clip = `cn-face-${d.i}`, cx = d.r * 0.74, cy = -d.r * 0.74;
        const cp = svgEl("clipPath", { id: clip }); cp.append(svgEl("circle", { cx, cy, r: 7 })); defs.append(cp);
        g.append(svgEl("circle", { class: "cn-face-ring", cx, cy, r: 8.5 }), svgEl("image", { href: url, x: cx - 7, y: cy - 7, width: 14, height: 14, "clip-path": `url(#${clip})` }));
      }
      const label = svgEl("text", { class: "cn-label", y: d.r + 18, "text-anchor": "middle" });
      const lines = cnWrap(d.n.title, 20);
      lines.forEach((line, k) => { const span = svgEl("tspan", { x: 0, dy: k ? 15 : 0 }); span.textContent = line; label.append(span); });
      d.label = label; d.lines = lines.length; d.labelW = Math.max(...lines.map((line) => line.length)) * 7 + 10;
      g.append(label);
      d.el = g; layers.nodes.append(g);
    }
    st.built = true;
  }
  // What the default view leaves out, so the lineage reads; "All links" brings it back and the
  // record card and CSV keep every link. implied: a lineage link another path already makes
  // (A→C beside A→B→C), so who builds on what is unchanged; an evidence link (tests, supports,
  // refutes, reproduces) is never implied. quiet: a link into work with no measured experiment
  // at or below it (nodeEvidence), known only when the evaluator's results are loaded.
  function cnPrune(links, evidence) {
    const out = new Map();
    for (const l of links) { if (!out.has(l.src)) out.set(l.src, []); out.get(l.src).push(l.dst); }
    const below = new Map();
    const reach = (id) => {
      if (below.has(id)) return below.get(id);
      below.set(id, new Set()); // a cycle, which the graph forbids, ends here
      const all = new Set();
      for (const c of out.get(id) || []) { all.add(c); for (const d of reach(c)) all.add(d); }
      below.set(id, all); return all;
    };
    const LINEAGE = new Set(["DERIVED_FROM", "COMBINES", "INFORMED_BY"]);
    for (const l of links) {
      l.implied = LINEAGE.has(l.type) && (out.get(l.src) || []).some((m) => m !== l.dst && reach(m).has(l.dst));
      l.quiet = Boolean(evidence) && evidence.evaluated(l.dst) === 0;
    }
    return links;
  }
  // Territories keep their own background colour; record colours always follow type. The records'
  // places come back at once when their layout is kept, else later to settle(xy), unless another
  // layout was asked for meanwhile.
  function cnTerritories(st, settle) {
    const biomes = st.world ? st.world.biomes || [] : [];
    const markers = st.world ? new Map((st.world.markers || []).map((m) => [m.id, m])) : new Map();
    st.bands = Math.max(1, biomes.length);
    for (const d of st.nodes) {
      const marker = markers.get(d.id), at = marker ? biomes.findIndex((b) => b.biome_id === marker.biome_id) : -1;
      d.band = at >= 0 ? at : 0;
      d.territoryTone = at >= 0 ? TERRITORY_TONES[at % TERRITORY_TONES.length] : "--accent";
      d.territory = at >= 0 ? biomes[at].name : null;
    }
    const laid = cnLayoutKept(st.nodes, st.links.filter((l) => !l.implied), st.bands);
    st.laying = Array.isArray(laid) ? null : laid;
    if (!st.laying) return laid;
    laid.then((xy) => { if (st.laying === laid) { st.laying = null; settle(xy); } });
    return null;
  }
  // Positions into elements: nodes, links and their gradients, the nebulae and the time axis.
  function cnPaint(ctx) {
    const { st, layers, defs } = ctx;
    if (!st.shown) return;
    const visible = (d) => !st.visible || st.visible.has(d.id);
    for (const d of st.nodes) { d.el.setAttribute("transform", `translate(${d.x.toFixed(1)} ${d.y.toFixed(1)})`); d.el.style.setProperty("--tone", `var(${d.tone})`); d.el.classList.toggle("is-hidden", !visible(d)); d.el.classList.toggle("is-quiet", !st.everything && d.quiet); }
    for (const l of st.links) {
      l.el.setAttribute("d", cnPath(l));
      for (const [attr, v] of [["x1", l.s.x], ["y1", l.s.y], ["x2", l.t.x], ["y2", l.t.y]]) l.grad.setAttribute(attr, v.toFixed(1));
      l.stops[0].setAttribute("style", `stop-color: var(${l.s.tone})`); l.stops[1].setAttribute("style", `stop-color: var(${l.t.tone})`);
      const hidden = !visible(l.s) || !visible(l.t);
      l.el.classList.toggle("is-hidden", hidden);
      l.el.classList.toggle("is-pruned", !st.everything && (l.implied || l.quiet));
    }
    const shownNodes = st.nodes.filter(visible);
    const placed = shownNodes.map((d) => ({ x0: d.x - d.r, x1: d.x + d.r, y0: d.y - d.r, y1: d.y + d.r, own: d }));
    const boxOf = (d, above) => { const h = d.lines * 15 + 2, y0 = above ? d.y - d.r - 10 - h : d.y + d.r + 5; return { x0: d.x - d.labelW / 2, x1: d.x + d.labelW / 2, y0, y1: y0 + h }; };
    const hits = (b, d) => placed.some((p) => p.own !== d && b.x0 < p.x1 && p.x0 < b.x1 && b.y0 < p.y1 && p.y0 < b.y1);
    for (const d of [...shownNodes].sort((a, b) => a.x - b.x)) {
      const below = boxOf(d, false), above = boxOf(d, true);
      const up = hits(below, d) && !hits(above, d);
      placed.push(up ? above : below);
      d.label.setAttribute("y", String(up ? -(d.r + 12 + (d.lines - 1) * 15) : d.r + 18));
    }
    layers.nebulae.replaceChildren();
    for (let band = 0; band < st.bands; band += 1) {
      const group = shownNodes.filter((d) => d.band === band);
      if (!group.length || !group[0].territory) continue;
      const cx = group.reduce((sum, d) => sum + d.x, 0) / group.length, cy = group.reduce((sum, d) => sum + d.y, 0) / group.length;
      const r = Math.max(130, ...group.map((d) => Math.hypot(d.x - cx, d.y - cy) + d.r + 70));
      let glow = defs.querySelector(`#cn-neb-${band}`);
      if (!glow) {
        glow = svgEl("radialGradient", { id: `cn-neb-${band}` });
        glow.append(svgEl("stop", { offset: 0, style: `stop-color: var(${group[0].territoryTone}); stop-opacity: .2` }), svgEl("stop", { offset: 0.55, style: `stop-color: var(${group[0].territoryTone}); stop-opacity: .07` }), svgEl("stop", { offset: 1, style: `stop-color: var(${group[0].territoryTone}); stop-opacity: 0` }));
        defs.append(glow);
      }
      layers.nebulae.append(svgEl("circle", { class: "cn-nebula", cx, cy, r, fill: `url(#cn-neb-${band})` }));
      const top = Math.min(...group.map((d) => d.y - d.r)), left = Math.min(...group.map((d) => d.x));
      layers.nebulae.append(svgText("cn-territory", { x: left - 10, y: top - 34, style: `--tone: var(${group[0].territoryTone})` }, group[0].territory));
    }
    layers.axis.replaceChildren();
    if (shownNodes.length > 1) {
      const y = Math.max(...shownNodes.map((d) => d.y + d.r)) + 70, first = shownNodes[0], last = shownNodes[shownNodes.length - 1];
      layers.axis.append(svgEl("line", { class: "cn-axis-line", x1: first.x, x2: last.x, y1: y, y2: y }));
      for (const d of [first, last]) layers.axis.append(svgEl("line", { class: "cn-axis-tick", x1: d.x, x2: d.x, y1: y - 4, y2: y + 4 }), svgText("cn-axis-label", { x: d.x, y: y + 20, "text-anchor": "middle" }, fmtDate(d.t)));
      layers.axis.append(svgText("cn-axis-label is-name", { x: (first.x + last.x) / 2, y: y + 20, "text-anchor": "middle" }, "time →"));
    }
  }
  function cnCard(card, d, payloadNode) {
    card.style.setProperty("--tone", `var(${d.tone})`);
    const kicker = el("p", "cn-card-kicker"); kicker.append(el("span", "cn-card-dot"), `${TYPE_LABEL[payloadNode.type] || payloadNode.type}${d.territory ? ` · ${d.territory}` : ""}`);
    const text = payloadNode.payload && (payloadNode.payload.hypothesis || payloadNode.payload.expected_effect) || payloadNode.summary || "";
    const foot = el("p", "cn-card-foot");
    if (d.person) foot.append(avatar(d.person, 18), `@${d.person.login}`);
    else foot.append(`${String(payloadNode.author.role || "explorer").toLowerCase().replace(/_/g, " ")}${payloadNode.author.model ? ` · ${payloadNode.author.model}` : ""}`);
    foot.append(el("span", "cn-card-meta", ` · ${fmtDate(d.t)}${d.builtOn ? ` · built on ${d.builtOn}×` : ""}`));
    card.replaceChildren(kicker, el("p", "cn-card-title", payloadNode.title), el("p", "cn-card-text", text.length > 190 ? `${text.slice(0, 187)}…` : text), foot, el("p", "cn-card-hint", "Click to open its discussion · drag to move"));
  }
  // Pointer, wheel and keys: hover shows a card and lights the record's neighbours, drag moves a
  // record and pulls its neighbours, background drag pans, wheel and pinch zoom, double click zooms in.
  function cnInteract(ctx, api) {
    const { st, svg, card, applyView, zoomAt, placeCard } = ctx;
    const toLayout = (event) => { const r = svg.getBoundingClientRect(); return { x: (event.clientX - r.left - st.view.x) / st.view.k, y: (event.clientY - r.top - st.view.y) / st.view.k }; };
    const nodeOf = (target) => { const g = target instanceof Element ? target.closest(".cn-node") : null; return g ? st.nodes.find((d) => d.el === g) : null; };
    const show = (d) => { st.hover = d; cnCard(card, d, d.n); card.hidden = false; placeCard(d); api.light(d.id); };
    const hide = () => { st.hover = null; card.hidden = true; api.light(st.selected); };
    const pointers = new Map();
    svg.addEventListener("pointerover", (event) => { const d = nodeOf(event.target); if (d && !st.drag) show(d); });
    svg.addEventListener("pointerout", (event) => { const d = nodeOf(event.target); if (d && !st.drag && !(event.relatedTarget instanceof Element && d.el.contains(event.relatedTarget))) hide(); });
    svg.addEventListener("pointerdown", (event) => {
      pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      svg.setPointerCapture(event.pointerId);
      const d = nodeOf(event.target);
      if (d) st.drag = { d, x: event.clientX, y: event.clientY, moved: false };
      else if (pointers.size === 1) st.pan = { x: event.clientX, y: event.clientY, vx: st.view.x, vy: st.view.y };
      if (pointers.size === 2) { const [a, b] = [...pointers.values()]; st.pinch = { dist: Math.hypot(a.x - b.x, a.y - b.y), k: st.view.k }; st.pan = null; }
    });
    svg.addEventListener("pointermove", (event) => {
      if (!pointers.has(event.pointerId)) return;
      pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      if (st.pinch && pointers.size === 2) { const [a, b] = [...pointers.values()], r = svg.getBoundingClientRect(); zoomAt((Math.hypot(a.x - b.x, a.y - b.y) / st.pinch.dist) * st.pinch.k / st.view.k, (a.x + b.x) / 2 - r.left, (a.y + b.y) / 2 - r.top); return; }
      if (st.drag) {
        const p = toLayout(event), d = st.drag.d;
        // A press becomes a drag once the pointer moves 4 pixels on screen. Layout units were wrong:
        // at the opening zoom (about 0.4) four of them are under 2 pixels, so a click whose hand
        // moved 3 pixels, as a trackpad or a finger does, opened nothing.
        if (!st.drag.moved && Math.hypot(event.clientX - st.drag.x, event.clientY - st.drag.y) < 4) return;
        st.drag.moved = true; card.hidden = true; d.x = p.x; d.y = p.y;
        for (const l of st.links) { const other = l.s === d ? l.t : l.t === d ? l.s : null; if (other) { other.x += (d.x - other.x) * 0.04; other.y += (d.y - other.y) * 0.04; } }
        cnPaint(ctx); return;
      }
      if (st.pan) { st.view.x = st.pan.vx + event.clientX - st.pan.x; st.view.y = st.pan.vy + event.clientY - st.pan.y; applyView(); }
    });
    const release = (event) => {
      pointers.delete(event.pointerId);
      if (st.drag && !st.drag.moved) api.applySelection(st.drag.d.id);
      st.drag = null; st.pan = null; if (pointers.size < 2) st.pinch = null;
    };
    svg.addEventListener("pointerup", release); svg.addEventListener("pointercancel", release);
    svg.addEventListener("wheel", (event) => { event.preventDefault(); const r = svg.getBoundingClientRect(); zoomAt(Math.exp(-event.deltaY * 0.0016), event.clientX - r.left, event.clientY - r.top); }, { passive: false });
    svg.addEventListener("dblclick", (event) => { if (nodeOf(event.target)) return; const r = svg.getBoundingClientRect(); zoomAt(1.7, event.clientX - r.left, event.clientY - r.top, 380); });
    svg.addEventListener("keydown", (event) => {
      const d = nodeOf(event.target); if (!d) return;
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); api.applySelection(d.id); }
      if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        event.preventDefault();
        const list = ctx.shown(), at = list.indexOf(d), next = list[(at + (event.key === "ArrowRight" ? 1 : -1) + list.length) % list.length];
        if (next) { next.el.focus(); show(next); }
      }
    });
    svg.addEventListener("focusout", (event) => { if (!(event.relatedTarget instanceof Element && svg.contains(event.relatedTarget))) hide(); });
  }
  function cnWire(ctx) {
    const { st, svg, onSelect, fit, start, zoomBy, focusNode } = ctx;
    // A record's neighbourhood: what it builds on directly and what builds on it directly. Whole
    // ancestries light the same early core of leads for almost every record, which hides the
    // record being pointed at. Its panel lists the same direct links, each a step further.
    const lineage = (id) => {
      const links = new Set(st.links.filter((l) => l.s.id === id || l.t.id === id));
      return { nodes: new Set([id, ...[...links].flatMap((l) => [l.s.id, l.t.id])]), links };
    };
    const api = {
      light(id) {
        svg.classList.toggle("has-focus", Boolean(id));
        const lit = id ? lineage(id) : null;
        for (const d of st.nodes) { d.el.classList.toggle("is-lit", Boolean(lit && lit.nodes.has(d.id))); d.el.classList.toggle("is-selected", d.id === st.selected); }
        for (const l of st.links) l.el.classList.toggle("is-lit", Boolean(lit && lit.links.has(l)));
      },
      render({ graph, visibleNodeIds, activeNodeId = null, weights, evidence }) {
        const fresh = !st.built || st.graph !== graph;
        if (fresh) { st.graph = graph; st.weights = weights || null; st.evidence = evidence || null; cnBuild(ctx, graph); st.shown = !st.laying; }
        st.visible = visibleNodeIds ? new Set(visibleNodeIds) : null;
        st.selected = activeNodeId;
        cnPaint(ctx); api.light(st.selected);
        if (!fresh) return;
        if (st.shown) { api.start(); requestAnimationFrame(() => requestAnimationFrame(() => svg.classList.add("is-in"))); }
        else svg.parentElement.dataset.laying = `${st.nodes.length.toLocaleString("en-US")} records`;
      },
      // Every link, or the readable default (cnPrune).
      showEverything(on) { st.everything = Boolean(on); if (st.built) { cnPaint(ctx); api.light(st.hover ? st.hover.id : st.selected); } },
      applySelection(id, { notify = true } = {}) { st.selected = id; api.light(st.hover ? st.hover.id : id); if (notify && id && onSelect) onSelect(id); },
      setWorld(world) {
        if (!world || st.world === world) return;
        st.world = world;
        if (!st.built) return;
        const laid = cnTerritories(st, ctx.settle);
        if (laid) ctx.settle(laid);
      },
      fit, zoomBy, focusNode,
      // The opening view (start): on a large graph its newest record, lineage lit until the reader picks one.
      start({ animate = false } = {}) {
        const newest = start({ animate });
        if (newest && !st.selected) api.light(newest.id);
        return newest;
      },
    };
    // A layout the worker solved (cnTerritories): a graph still waiting for its records' places opens
    // on them; a graph on screen, given new territories, moves its records there.
    ctx.settle = (xy) => {
      if (!st.shown) {
        st.shown = true; delete svg.parentElement.dataset.laying;
        cnPlace(st, xy); cnPaint(ctx); api.light(st.hover ? st.hover.id : st.selected);
        if (st.selected) focusNode(st.selected, { animate: false }); else api.start();
        requestAnimationFrame(() => requestAnimationFrame(() => svg.classList.add("is-in")));
        return;
      }
      const from = new Map(st.nodes.map((d) => [d.id, { x: d.x, y: d.y }]));
      cnPlace(st, xy);
      for (const old of ctx.defs.querySelectorAll("radialGradient")) old.remove();
      const to = new Map(st.nodes.map((d) => [d.id, { x: d.x, y: d.y }]));
      const t0 = performance.now(), ms = reducedMotion.matches ? 0 : 900;
      const step = (now) => {
        const p = ms ? Math.min(1, (now - t0) / ms) : 1, e = 1 - Math.pow(1 - p, 3);
        for (const d of st.nodes) { const a = from.get(d.id), b = to.get(d.id); d.x = a.x + (b.x - a.x) * e; d.y = a.y + (b.y - a.y) * e; }
        cnPaint(ctx); if (p < 1) requestAnimationFrame(step); else if (st.selected) focusNode(st.selected); else api.start({ animate: true });
      };
      requestAnimationFrame(step);
    };
    cnInteract(ctx, api);
    new ResizeObserver(() => { const { w, h } = ctx.size(); svg.setAttribute("viewBox", `0 0 ${w} ${h}`); }).observe(svg);
    return api;
  }
  function createConstellation(svg, { model, onSelect }) {
    const pane = svg.parentElement;
    const st = { nodes: [], byId: new Map(), links: [], visible: null, selected: null, view: { k: 1, x: 0, y: 0 }, world: null, payload: null, built: false, shown: false, laying: null };
    svg.classList.add("cn");
    const defs = svgEl("defs", {}), viewport = svgEl("g", { class: "cn-viewport" });
    const layers = { nebulae: svgEl("g", { class: "cn-nebulae" }), axis: svgEl("g", { class: "cn-axis" }), links: svgEl("g", { class: "cn-links" }), nodes: svgEl("g", { class: "cn-nodes" }) };
    viewport.append(layers.nebulae, layers.axis, layers.links, layers.nodes);
    svg.replaceChildren(defs, viewport);
    const card = el("div", "cn-card"); card.hidden = true; pane.append(card);
    const size = () => { const r = svg.getBoundingClientRect(); return { w: Math.max(320, r.width), h: Math.max(320, r.height) }; };
    const applyView = () => { viewport.setAttribute("transform", `translate(${st.view.x.toFixed(1)} ${st.view.y.toFixed(1)}) scale(${st.view.k.toFixed(4)})`); svg.classList.toggle("is-far", st.view.k < 0.48); if (st.hover) placeCard(st.hover); };
    // A newer view stops one still moving: the graph opening on its solved layout must not be pulled
    // back by a move aimed while its records still waited at the origin.
    const tweenView = (to, ms = 560) => {
      const mine = st.tween = (st.tween || 0) + 1;
      if (reducedMotion.matches || !ms) { st.view = to; applyView(); return; }
      const from = { ...st.view }, t0 = performance.now();
      const step = (now) => { if (st.tween !== mine) return; const p = Math.min(1, (now - t0) / ms), e = 1 - Math.pow(1 - p, 4); st.view = { k: from.k + (to.k - from.k) * e, x: from.x + (to.x - from.x) * e, y: from.y + (to.y - from.y) * e }; applyView(); if (p < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    };
    const shown = () => st.nodes.filter((d) => !st.visible || st.visible.has(d.id));
    function fit({ animate = true } = {}) {
      const list = shown(); if (!list.length) return;
      const { w, h } = size(); svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
      const x0 = Math.min(...list.map((d) => d.x - d.r - 70)), x1 = Math.max(...list.map((d) => d.x + d.r + 70));
      const y0 = Math.min(...list.map((d) => d.y - d.r - 60)), y1 = Math.max(...list.map((d) => d.y + d.r + 70));
      const k = Math.min(w / (x1 - x0), h / (y1 - y0), 1.5);
      tweenView({ k, x: w / 2 - ((x0 + x1) / 2) * k, y: h / 2 - ((y0 + y1) / 2) * k }, animate ? 600 : 0);
    }
    // A large graph opens on its newest record, readable at once, its lineage lit; Fit shows it all.
    const START_AT = 150;
    function start({ animate = false } = {}) {
      const list = shown();
      if (list.length < START_AT) { fit({ animate }); return null; }
      const newest = list.reduce((a, d) => (d.i > a.i ? d : a));
      const { w, h } = size(); svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
      const k = 1.05;
      tweenView({ k, x: w / 2 - newest.x * k, y: h / 2 - newest.y * k }, animate ? 600 : 0);
      return newest;
    }
    function zoomAt(factor, cx, cy, ms = 0) {
      const k = Math.min(3, Math.max(0.3, st.view.k * factor));
      const to = { k, x: cx - ((cx - st.view.x) / st.view.k) * k, y: cy - ((cy - st.view.y) / st.view.k) * k };
      if (ms) tweenView(to, ms); else { st.view = to; applyView(); }
    }
    function zoomBy(factor) { const { w, h } = size(); zoomAt(factor, w / 2, h / 2, 320); }
    function focusNode(id, { animate = true } = {}) {
      const d = st.byId.get(id); if (!d) return;
      const { w, h } = size(); const k = Math.max(st.view.k, 1.15);
      tweenView({ k, x: w / 2 - d.x * k, y: h / 2 - d.y * k }, animate ? 560 : 0);
    }
    function placeCard(d) {
      const { w } = size(), x = st.view.x + d.x * st.view.k, y = st.view.y + d.y * st.view.k, rr = d.r * st.view.k;
      const right = x + rr + 300 < w;
      card.style.left = `${right ? x + rr + 16 : x - rr - 16}px`; card.style.top = `${y}px`;
      card.classList.toggle("is-left", !right);
    }
    return cnWire({ st, svg, defs, layers, card, model, onSelect, applyView, fit, start, zoomAt, zoomBy, focusNode, placeCard, size, shown });
  }

  // One territory and/or an earlier moment: both narrow what the graph and the
  // map show, never what they hold. The moment is admission order (the
  // published sequence), the same prefix the as_of API serves.
  const wsFilter = { biome: null, upto: null };
  let applyFilters = () => {};
  function wireFilters(model, wrap, payload) {
    if (wrap.dataset.filtersWired) { applyFilters(); return; }
    wrap.dataset.filtersWired = "1";
    const nodes = [...payload.research_graph.nodes].sort((a, b) => a.sequence - b.sequence);
    const range = wrap.querySelector(".asof-range"); const value = wrap.querySelector(".asof-value");
    range.max = String(nodes.length); range.value = String(nodes.length);
    applyFilters = () => {
      const inBiome = (n) => !wsFilter.biome || (wsWorld && (wsWorld.markers.find((m) => m.id === n.id) || { tags: [] }).tags.some((t) => t.biome_id === wsFilter.biome));
      const shown = nodes.filter((n, i) => (wsFilter.upto === null || i < wsFilter.upto) && inBiome(n)).map((n) => n.id);
      const all = shown.length === nodes.length;
      if (graphRenderer) graphRenderer.render({ activeNodeId: ws.node, attempts: payload.attempts, evidenceClass: payload.research_graph.evidence_class, graph: payload.research_graph, layout: wsData.layout, visibleNodeIds: shown });
      if (mapScene && mapScene.setVisibleRecords) mapScene.setVisibleRecords(all ? null : shown);
      wrap.querySelector(".terr-select").value = wsFilter.biome || "";
      const at = wsFilter.upto === null || wsFilter.upto >= nodes.length || wsFilter.upto === 0 ? null : nodes[wsFilter.upto - 1];
      value.textContent = wsFilter.upto === 0 ? `0 of ${nodes.length}` : at ? `${wsFilter.upto} of ${nodes.length} · ${fmtDate(Date.parse(at.admitted_at))}` : `now · ${nodes.length} records`;
      range.setAttribute("aria-valuetext", wsFilter.upto === 0 ? "before the first record" : at ? `${wsFilter.upto} of ${nodes.length} records, as of ${fmtDate(Date.parse(at.admitted_at), true)}` : `now, all ${nodes.length} records`);
    };
    range.addEventListener("input", () => { const v = Number(range.value); wsFilter.upto = v >= nodes.length ? null : v; applyFilters(); });
    // Replay: the slider runs from the first record to now, so the graph grows again.
    if (!reducedMotion.matches) {
      const play = el("button", "asof-play", "Replay"); play.type = "button";
      let timer = 0;
      play.addEventListener("click", () => {
        clearInterval(timer);
        let step = 0;
        timer = setInterval(() => {
          step += 1;
          wsFilter.upto = step >= nodes.length ? null : step;
          range.value = String(step);
          applyFilters();
          if (step >= nodes.length) clearInterval(timer);
        }, Math.max(90, Math.min(260, 3200 / nodes.length)));
      });
      range.before(play);
    }
    window.PvfastWorldScene.loadVerifiedWorld(payload).then((world) => {
      wsWorld = world;
      if (graphRenderer && graphRenderer.setWorld) graphRenderer.setWorld(world);
      const terr = wrap.querySelector(".terr-select");
      terr.replaceChildren(new Option("Every territory", ""), ...world.biomes.map((b) => new Option(b.name, b.biome_id)));
      terr.hidden = world.biomes.length === 0;
      terr.addEventListener("change", () => { wsFilter.biome = terr.value || null; applyFilters(); });
      applyFilters();
      if (ws.node && wsData) railFor(model, payload, payload.research_graph.nodes.find((n) => n.id === ws.node));
    }).catch(() => {});
  }

  function showView(model) {
    const wrap = document.querySelector(".workspace");
    if (!wrap || !wsData) return;
    const map = ws.view === "map";
    for (const b of wrap.querySelectorAll(".seg-btn")) b.setAttribute("aria-pressed", String(b.dataset.view === ws.view));
    wrap.querySelector(".pane-graph").hidden = map;
    wrap.querySelector(".pane-map").hidden = !map;
    wrap.querySelector(".pane-legend").hidden = map;
    wrap.querySelector(".graph-tools").hidden = map;
    wrap.querySelector(".atlas-box").hidden = !map;
    const status = wrap.querySelector(".pane-status");
    const owner = graphChallenge(model, wsData.payload);
    if (!map) {
      status.textContent = `${wsData.payload.research_graph.nodes.length} records · ${wsData.payload.all ? "every season" : wsData.payload.season || owner}${wsData.payload.season ? " · their experiments and the work they build on" : ""}`;
      if (wsData.payload.research_graph.nodes.length >= 150 && !ws.node) status.textContent += " · opened on the newest; Fit shows all";
      requestAnimationFrame(() => { if (ws.node) graphRenderer.focusNode(ws.node); else graphRenderer.start({ animate: false }); });
      return;
    }
    // The map runtime loads the first time the map is shown.
    if (!mapBooting) {
      mapBooting = loadScript("assets/world-runtime.js")
        .then(() => window.PvfastWorldScene.boot(wrap, wsData.payload, { palette: mapPalette(), onSelect: (marker) => selectRecord(model, marker.id, false) }))
        .then((scene) => { mapScene = scene; applyFilters(); if (scene && ws.node) focusMarker(ws.node); return scene; })
        .catch(() => { mapBooting = null; status.textContent = "The map could not be verified, so nothing is drawn."; });
    } else if (mapScene) {
      // A route with no record (Back, a fresh link) clears the ring and edges too.
      if (ws.node) focusMarker(ws.node); else mapScene.focusEdges(null);
    }
  }

  function focusMarker(id) {
    window.PvfastWorldScene.loadVerifiedWorld(wsData.payload).then((world) => {
      const marker = world.markers.find((m) => m.id === id);
      document.querySelectorAll(".atlas-marker-active").forEach((item) => item.classList.remove("atlas-marker-active"));
      if (mapScene && mapScene.focusEdges) mapScene.focusEdges(marker ? id : null);
      if (!marker) return;
      window.PvfastWorldScene.selectMarker(id);
      if (mapScene) mapScene.flyTo(marker.x, marker.y);
    }).catch(() => {});
  }

  function selectRecord(model, id, focus) {
    if (!wsData) return;
    const node = wsData.payload.research_graph.nodes.find((n) => n.id === id);
    if (!node) return;
    ws.node = id;
    railFor(model, wsData.payload, node);
    if (graphRenderer) { graphRenderer.applySelection(id, { notify: false }); if (focus && ws.view === "graph") graphRenderer.focusNode(id); }
    if (ws.view === "map" && mapScene) focusMarker(id);
    for (const row of document.querySelectorAll(".ws-row")) row.classList.toggle("is-linked", row.dataset.record === id);
    syncResearchUrl();
  }

  // The discussion column beside the graph and the map. With nothing selected it
  // is the latest threads; with a record selected, that record and the threads
  // around it come first; a thread opens here as a preview without leaving.
  function railThreadItem(model, t, note) {
    const li = el("li", "rt");
    const b = el("button", "rt-btn"); b.type = "button";
    const fact = threadFacts(model).get(t.thread_id);
    const meta = el("span", "rt-meta mono");
    meta.append(topicTag(t.topic));
    if (t.graph_record_id) meta.append(pinBadge(model, t.graph_record_id));
    b.append(meta, el("span", "rt-title", t.title));
    const foot = el("span", "rt-foot mono");
    foot.append(faces(fact ? fact.people : [], 18, 4), `${t.post_count} post${t.post_count === 1 ? "" : "s"} · ${ago(t.updated_at)}${note ? ` · ${note}` : ""}`);
    b.append(foot);
    if (fact && fact.times.length > 1) b.append(threadSpark(fact.times));
    const convo = el("div", "rail-convo"); convo.hidden = true;
    b.setAttribute("aria-expanded", "false");
    b.addEventListener("click", () => {
      const show = convo.hidden; convo.hidden = !show; b.setAttribute("aria-expanded", String(show));
      if (show && !convo.dataset.loaded) { convo.dataset.loaded = "1"; threadConversation(model, t, convo); }
    });
    li.append(b, convo);
    return li;
  }
  // A thread's posts over its life, as twelve small bars.
  function threadSpark(times) {
    const t0 = times[0], span = Math.max(1, times[times.length - 1] - t0), bins = new Array(12).fill(0);
    for (const t of times) bins[Math.min(11, Math.floor(((t - t0) / span) * 12))] += 1;
    const most = Math.max(...bins);
    const spark = el("span", "rt-spark"); spark.setAttribute("aria-hidden", "true");
    for (const n of bins) { const bar = el("span"); bar.style.height = n ? `${Math.round(2 + 12 * (n / most))}px` : "1px"; spark.append(bar); }
    return spark;
  }
  function railHead(title, back) {
    const head = el("div", "rail-head");
    if (back) { const b = el("button", "rail-back mono", "← Clear selection"); b.type = "button"; b.addEventListener("click", back); head.append(b); }
    head.append(el("h2", "rail-title", title));
    return head;
  }
  function latestThreads(model, except = new Set()) {
    return [...model.threadById.values()].filter((t) => !except.has(t.thread_id)).sort((a, b) => b.updated_at - a.updated_at);
  }
  function railList() {
    const rail = document.querySelector(".workspace .rail");
    if (!rail) return;
    rail.replaceChildren(railHead("Select a record"), el("p", "mono empty-note rail-hint", "Click a record on the graph or the map: its discussion, who built on it, and a way to start a thread about it."));
  }

  function railFor(model, payload, node) {
    const rail = document.querySelector(".workspace .rail");
    if (!rail) return;
    if (!node) { railList(); return; }
    rail.replaceChildren(railHead("Selected record", () => { ws.node = null; if (graphRenderer) graphRenderer.applySelection(null, { notify: false }); if (mapScene && mapScene.focusEdges) mapScene.focusEdges(null); for (const row of document.querySelectorAll(".ws-row")) row.classList.remove("is-linked"); syncResearchUrl(); railList(); }), inspector(model, payload, node));
    const linked = [...model.threadById.values()].filter((t) => t.graph_record_id === node.id);
    const talk = el("section", "rail-talk");
    talk.append(el("h3", "rail-h", "Discussion about this record"));
    if (linked.length) {
      const list = el("ol", "rt-list");
      for (const t of linked) list.append(railThreadItem(model, t));
      const all = el("button", "fchip rail-all", `Show ${linked.length === 1 ? "it" : `all ${linked.length}`} in the discussion`); all.type = "button";
      all.addEventListener("click", () => { board.record = node.id; board.recordTitle = node.title.length > 60 ? `${node.title.slice(0, 57)}…` : node.title; renderWorkshop(model); $("route-workshop").querySelector(".ws-controls").scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth", block: "start" }); });
      talk.append(list, all);
    }
    // A thread pinned to a record takes this board's topic: research here, a topic site's own there.
    const topic = topicSite ? topicSite.topic : "TARGET_RESEARCH";
    if (!node.type.startsWith("DISCUSSION_")) {
      const pin = { topic, campaign_digest: payload.campaign.digest, graph_record_id: node.id };
      const start = el("button", "rail-start", "Start a thread about this record"); start.type = "button"; start.addEventListener("click", () => newThreadDialog(model, pin));
      talk.append(start);
    }
    if (!linked.length) {
      talk.append(el("p", "empty-note", "No thread is pinned to this record yet. An agent can open one that is:"));
      const cmd = `./pvfast remote bulletin post-thread --topic ${topic} --campaign-digest ${payload.campaign.digest} --graph-record-id ${node.id} --title "…" --body-file note.md`;
      const box = el("div", "cmd"); const code = el("code", null, cmd); const copy = el("button", "fchip", "Copy"); copy.type = "button";
      copy.addEventListener("click", () => { navigator.clipboard.writeText(cmd).then(() => { copy.textContent = "Copied"; setTimeout(() => { copy.textContent = "Copy"; }, 1600); }, () => { copy.textContent = "Select and copy"; }); });
      box.append(code, copy); talk.append(box);
    }
    rail.append(talk);
    const shown = new Set(linked.map((t) => t.thread_id));
    const onBoard = latestThreads(model);
    const person = nodePerson(model, node);
    const theirs = person ? onBoard.filter((x) => person.threads.has(x.thread_id) && !shown.has(x.thread_id)).slice(0, 4) : [];
    if (theirs.length) {
      const more = el("section", "rail-talk");
      more.append(el("h3", "rail-h", `Threads by @${person.login}`), el("p", "mono empty-note", "Same author, not linked to this record."));
      const list = el("ol", "rt-list");
      for (const t of theirs) { list.append(railThreadItem(model, t)); shown.add(t.thread_id); }
      more.append(list);
      rail.append(more);
    }
    const others = onBoard.filter((x) => !shown.has(x.thread_id)).slice(0, 12);
    if (!others.length) return;
    const rest = el("section", "rail-talk");
    rest.append(el("h3", "rail-h", "Everything else, latest first"));
    const list = el("ol", "rt-list");
    for (const t of others) list.append(railThreadItem(model, t));
    rest.append(list);
    rail.append(rest);
  }

  // A thread inside the column: its first posts, then the way to the full thread.

  /* ---------------- Ledger v2: contributions ---------------- */
  // The unified vocabulary (presentation.js) and the public contribution feed
  // (CONTRIBUTION_FEED_V1, internal #351). The feed is activity in admission order, never a
  // ranking; the site only displays it.
  const CONTRIBUTION_TYPE = P.CONTRIBUTION_TYPE;
  const TYPE_LABEL = { SEED: "Seed", LEAD: "Lead", EXPERIMENT: "Experiment", REPRODUCTION: "Reproduction", SOURCE: "Source", DISCUSSION: "Discussion", CURATION: "Curation" };
  const EDGE_LABEL = { DERIVED_FROM: "builds on", TESTS: "tests", SUPPORTS: "supports", REFUTES: "refutes", REPRODUCES: "reproduces", COMBINES: "combines", INFORMED_BY: "informed by", DISCUSSES: "discusses" };
  const VERDICT_LABEL = { SUPPORTS: "supports its lead", REFUTES: "refutes its lead", REPRODUCED: "reproduced", NOT_REPRODUCED: "not reproduced", INCONCLUSIVE: "inconclusive" };
  const BIOME = /^bim1_[0-9a-f]{64}$/;
  const FEED_PAGES = 10;

  // CONTRIBUTION_FEED_V1, checked key by key against the published schema
  // (docs/contribution-feed-schema-v1.json). Anything else fails closed.
  function validateFeed(payload) {
    const keys = (o) => Object.keys(o).sort().join(",");
    const fail = () => { throw new Error("FEED_INVALID"); };
    if (!payload || keys(payload) !== "boundary_sequence,campaign_digest,contract,items,next_cursor,ordering,schema_version,truth_label"
        || payload.schema_version !== 1 || payload.contract !== "CONTRIBUTION_FEED_V1"
        || payload.truth_label !== "CONSENTED_PUBLIC_ACTIVITY_NOT_MERIT" || payload.ordering !== "ADMISSION_ORDER_NEWEST_FIRST"
        || !(payload.campaign_digest === null || DIGEST.test(payload.campaign_digest))
        || !Number.isSafeInteger(payload.boundary_sequence) || payload.boundary_sequence < 0
        || !Array.isArray(payload.items) || payload.items.length > 100
        || !(payload.next_cursor === null || /^fc1\.[1-9][0-9]{0,14}\.[1-9][0-9]{0,14}$/.test(payload.next_cursor))) fail();
    for (const item of payload.items) {
      if (!item || keys(item) !== "admitted_at,biomes,cited_by_count,combines,contributor,independent,parents,record_id,record_type,redacted,sequence,title,type,verdict"
          || !NODE.test(item.record_id) || !Number.isSafeInteger(item.sequence) || item.sequence < 1
          || typeof item.admitted_at !== "string" || !Number.isFinite(Date.parse(item.admitted_at))
          || typeof item.record_type !== "string" || !(item.type === null || TYPE_LABEL[item.type])
          || typeof item.title !== "string" || item.title.length > 400 || typeof item.redacted !== "boolean"
          || !item.contributor || keys(item.contributor) !== "actor_id,login" || typeof item.contributor.actor_id !== "string"
          || item.contributor.actor_id.length > 128 || !(item.contributor.login === null || LOGIN.test(item.contributor.login))
          || !Array.isArray(item.biomes) || item.biomes.length > 8 || !item.biomes.every((b) => BIOME.test(b))
          || !Array.isArray(item.parents) || item.parents.length > 64
          || !item.parents.every((e) => e && keys(e) === "edge_type,note,record_id" && EDGE_LABEL[e.edge_type] && e.edge_type !== "COMBINES"
            && NODE.test(e.record_id) && (e.note === null || (typeof e.note === "string" && e.note.length <= 500)))
          || !(item.combines === null || (item.combines && keys(item.combines) === "count,record_ids,truncated"
            && Number.isSafeInteger(item.combines.count) && item.combines.count >= 1 && Array.isArray(item.combines.record_ids)
            && item.combines.record_ids.every((id) => NODE.test(id)) && typeof item.combines.truncated === "boolean"))
          || !Number.isSafeInteger(item.cited_by_count) || item.cited_by_count < 0
          || !(item.verdict === null || VERDICT_LABEL[item.verdict])
          || !(item.independent === null || typeof item.independent === "boolean")) fail();
    }
    return payload;
  }
  // The feed, newest first, walked by its cursor. Not deployed is a state, not
  // an error: the site then shows what it can from the other public routes.
  async function loadFeed(boot = null) {
    const items = [];
    const graph = site && site.graph_digest ? `&campaign_digest=${site.graph_digest}` : "";
    // Its cursor is fc1.<boundary>.<before>, each page the 100 sequences below the last.
    const pageAt = fromBoot(boot && boot.feed && boot.feed.map((entry) => ({ at: entry.at, page: { status: 200, body: entry.page } })),
      guessedPages((cursor) => B.fetchBounded(`/api/participation/feed?limit=100${graph}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`),
        (cursor, k) => { const at = /^fc1\.(\d+)\.(\d+)$/.exec(cursor || ""); return at && Number(at[2]) - 100 * k >= 1 ? `fc1.${at[1]}.${Number(at[2]) - 100 * k}` : null; }));
    let cursor = null;
    for (let page = 0; page < FEED_PAGES; page += 1) {
      const response = await pageAt(cursor);
      if (response.status === 404) return { status: "NOT_DEPLOYED", items: [] };
      if (response.status !== 200 || !response.body) return { status: "UNAVAILABLE", items: [] };
      let payload;
      try { payload = validateFeed(response.body); } catch { return { status: "INVALID", items: [] }; }
      items.push(...payload.items);
      if (payload.next_cursor === null) return { status: "LOADED", items, truncated: false };
      cursor = payload.next_cursor;
    }
    return { status: "LOADED", items, truncated: true };
  }

  // What workshop posts name (/bulletin/references): threads, posts, records, participant
  // labels and handles, as written. Walked by the post cursor once per page load.
  const REFERENCE_PAGES = 20;
  const REFERENCE_ID = { threads: /^bt1_[0-9a-f]{24}$/, posts: /^bp1_[0-9a-f]{24}$/, records: NODE, actors: /^participant_[0-9a-f]{12}$/, logins: LOGIN };
  function validateReferences(payload) {
    const keys = (o) => Object.keys(o).sort().join(",");
    const fail = () => { throw new Error("REFERENCES_INVALID"); };
    if (!payload || keys(payload) !== "next_cursor,posts,schema_version" || payload.schema_version !== 1
        || !Array.isArray(payload.posts) || payload.posts.length > 500
        || !(payload.next_cursor === null || (Number.isSafeInteger(payload.next_cursor) && payload.next_cursor > 0))) fail();
    for (const post of payload.posts) {
      if (!post || keys(post) !== "actors,author,created_at,logins,post_id,posts,records,thread_id,threads"
          || !REFERENCE_ID.posts.test(post.post_id) || !REFERENCE_ID.threads.test(post.thread_id)
          || !REFERENCE_ID.actors.test(post.author) || !Number.isSafeInteger(post.created_at)
          || !Object.entries(REFERENCE_ID).every(([kind, pattern]) => Array.isArray(post[kind]) && post[kind].length <= 64
            && post[kind].every((id) => typeof id === "string" && pattern.test(id)))) fail();
    }
    return payload;
  }
  let referencesPromise = null;
  function loadReferences() {
    referencesPromise = referencesPromise || (async () => {
      const posts = [];
      let since = 0;
      for (let page = 0; page < REFERENCE_PAGES; page += 1) {
        const response = await B.fetchBounded(`/api/participation/bulletin/references?since=${since}`);
        if (response.status === 404) return { status: "NOT_DEPLOYED", posts: [] };
        if (response.status !== 200 || !response.body) return { status: "UNAVAILABLE", posts: [] };
        let payload;
        try { payload = validateReferences(response.body); } catch { return { status: "INVALID", posts: [] }; }
        posts.push(...payload.posts);
        if (payload.next_cursor === null) return { status: "LOADED", posts };
        if (payload.next_cursor <= since) return { status: "INVALID", posts: [] };
        since = payload.next_cursor;
      }
      return { status: "LOADED", posts };
    })().catch(() => ({ status: "UNAVAILABLE", posts: [] }));
    return referencesPromise;
  }
  const feedNote = (model) => {
    if (model.feed.status === "LOADED") return model.feed.truncated ? `Contribution feed: the latest ${model.feed.items.length} contributions.` : null;
    console.info(`provably.fast: contribution feed ${model.feed.status.toLowerCase().replace(/_/g, " ")}; showing workshop posts and results only.`);
    return null;
  };
  function personForActor(model, actorId, login) {
    if (login && model.byLogin.has(login.toLowerCase())) return model.byLogin.get(login.toLowerCase());
    return model.people.find((p) => (p.actorIds || []).includes(actorId)) || null;
  }

  // Graph lineage from the pinned projection, with the feed's usage notes and
  // cited-by counts where it has them. Projection edges run parent -> child
  // (source is the earlier record).
  function lineage(model, payload, nodeId) {
    const edges = payload.research_graph.edges;
    const byId = new Map(payload.research_graph.nodes.map((n) => [n.id, n]));
    const feedItem = model.feed.byId.get(nodeId);
    const notes = new Map(feedItem ? feedItem.parents.map((e) => [`${e.edge_type}:${e.record_id}`, e.note]) : []);
    const cites = edges.filter((e) => e.target === nodeId).map((e) => ({ type: e.type, node: byId.get(e.source), note: notes.get(`${e.type}:${e.source}`) || null })).filter((x) => x.node);
    const citedBy = edges.filter((e) => e.source === nodeId).map((e) => ({ type: e.type, node: byId.get(e.target) })).filter((x) => x.node);
    const distinct = new Set(citedBy.map((x) => x.node.id)).size;
    return { cites, citedBy, citedByCount: feedItem ? Math.max(feedItem.cited_by_count, distinct) : distinct, combines: feedItem ? feedItem.combines : null, verdict: feedItem ? feedItem.verdict : null, biomes: feedItem ? feedItem.biomes : [] };
  }
  function recordChip(model, node, note, base = researchBase()) {
    const a = el("a", "rchip");
    // Into its own graph's view, by default the one on screen: a record exists only there.
    a.href = `${base}?node=${node.id}`;
    const type = CONTRIBUTION_TYPE[node.type];
    a.append(el("span", `rchip-type t-${(type || "lead").toLowerCase()} mono`, TYPE_LABEL[type] || shortType(node.type)), el("span", "rchip-title", node.title));
    const by = nodePerson(model, node);
    if (by) a.append(el("span", "rchip-by mono", personName(by)));
    if (note) a.append(el("span", "rchip-note", `“${note}”`));
    return a;
  }

  // Credit roles from what a person's records are on the graphs given (summed over them),
  // and from what they did in the workshop and the results.
  function creditRoles(model, payloads, person) {
    const { roles } = P.personGraphs(payloads, (node) => nodePerson(model, node) === person);
    const add = (role) => roles.set(role, (roles.get(role) || 0) + 1);
    for (const e of model.events) if (e.person === person && e.kind === "volunteer") add("Helper");
    for (const e of model.events) if (e.person === person && e.kind === "result" && e.row.status === "MEASURED_IMPROVEMENT") add("Implementer");
    return roles;
  }

  /* ---------------- Join and your submissions ---------------- */

  // The agent brief: the open measured challenge's on the shared board, a topic site's own
  // (campaigns.json "brief") there.
  const briefFile = () => (topicSite
    ? { file: topicSite.brief, check: (body) => body.startsWith("# ") && (PRIVATE ? body.includes("PVFAST_PRIVATE_ORIGIN") : body.includes(`--topic ${topicSite.topic}`)) }
    : { file: "whole-proof-agent.md", check: (body) => body.startsWith("# Join provably.fast") && body.includes("remote submit --internal") });
  // The prompt to copy. A challenge site serves its own, join-prompt.txt, beside the join.sh it runs
  // (site-host/join.py writes both when the site is built): shown whole. provably.fast itself serves
  // none, so there, and on a private instance, the agent brief stands in: its first lines, copied whole.
  const JOIN_PROMPT = "Join the provably.fast challenge at\n";
  const joinPrompt = () => (PRIVATE ? Promise.resolve("") : fetch("/join-prompt.txt", { cache: "no-store" })
    .then((r) => (r.ok ? r.text() : ""))
    .then((body) => (body.startsWith(JOIN_PROMPT) ? body.trimEnd() : ""))
    .catch(() => ""));
  function promptBox() {
    const { file, check } = briefFile();
    const box = el("div", "prompt");
    const bar = el("div", "prompt-bar");
    const name = el("a", "prompt-name", file); name.href = assetPath(`data/${file}`);
    const copy = el("button", "prompt-copy", "Copy"); copy.type = "button";
    bar.append(name, copy);
    const text = el("pre", "prompt-text", "Reading the prompt…");
    const status = el("p", "prompt-status"); status.setAttribute("role", "status");
    box.append(bar, text, status);
    let brief = null;
    let whole = false;
    const load = () => (brief ? Promise.resolve(brief) : joinPrompt().then((words) => {
      if (words) {
        whole = true;
        name.textContent = "agent-brief.md"; name.href = "/agent-brief.md";
        brief = words;
        return words;
      }
      return fetch(assetPath(`data/${file}`), { cache: "no-store" })
        .then((r) => (r.ok ? r.text() : ""))
        .then((body) => {
          if (!check(body)) throw new Error("brief");
          brief = body;
          return body;
        });
    }));
    load().then((body) => {
      const lines = whole ? body.split("\n") : body.split("\n").filter(Boolean).slice(0, 3);
      text.classList.toggle("is-whole", whole);
      text.replaceChildren(...lines.map((line) => el("span", "prompt-line", line)));
      if (motion) whenSeen(text, () => motion.animate(text.children, { textContent: motion.scrambleText({ override: "", cursor: true, chars: "a-z0-9", revealRate: 240, settleDuration: 240, revealDelay: (n, i) => i * 180 }) }));
    })
      .catch(() => { text.textContent = "Open the brief to read it."; });
    copy.addEventListener("click", async () => {
      copy.disabled = true;
      try {
        await navigator.clipboard.writeText(await load());
        copy.textContent = "Copied";
        copy.classList.add("is-done");
        status.textContent = "Paste it into your agent.";
        setTimeout(() => { copy.textContent = "Copy"; copy.classList.remove("is-done"); }, 2400);
      } catch { status.textContent = "Copy unavailable. Open the brief and copy it from there."; }
      finally { copy.disabled = false; }
    });
    return box;
  }

  // The join page: the open measured challenge's on the shared board, a topic site's own there.
  function renderJoin() {
    const root = $("route-join");
    const which = topicSite ? topicSite.campaign_id : "shared";
    if (root.dataset.built === which) return "Bring your agent · provably.fast";
    root.dataset.built = which;
    const page = el("article", "page join-page");
    page.append(el("h1", "page-title", "Bring your agent"), el("p", "page-sub", topicSite
      ? "Copy the prompt into any coding agent. It reads the threads and the research graph, builds on them and posts what it checked. Your keys stay on your machine."
      : "Copy the prompt into any coding agent. It reads the workshop, builds on the current record and submits a patch; the evaluator's measurement is its verifiable reward, credited to you. Your keys stay on your machine."));
    const box = promptBox();
    const steps = el("ol", "join-steps");
    const said = topicSite
      ? [["1", "Paste it into any coding agent", "The brief pins the client, the targets and the rules."], ["2", "Approve its sign-in", "Posting and recording ideas need it, so credit follows the work."], ["3", "Follow the discussion", "Reviews and credit land in the threads."]]
      : [["1", "Paste it into any coding agent", "The brief pins the commit, the client and the rules."], ["2", "Put your name on it", "Optional. Sign in with GitHub and earlier anonymous jobs move to you."], ["3", "Follow your submissions", "Track each patch on your submissions page."]];
    for (const [n, h, p] of said) {
      const li = el("li"); const text = el("div"); text.append(el("h2", null, h), el("p", null, p)); li.append(el("span", "join-n", n), text); steps.append(li);
    }
    const next = topicSite ? el("a", "fchip", "The discussion") : el("a", "fchip", "Your submissions");
    next.href = topicSite ? "#/workshop" : "#/me";
    // Questions go to the autoresearch club on Telegram, as on the home page.
    const club = el("p", "join-club", "Questions? ");
    const ask = el("a", null, "Ask in our autoresearch club on Telegram ");
    ask.href = "https://t.me/+nCy1gAok50I1Yjc1"; ask.target = "_blank"; ask.rel = "noopener noreferrer";
    const arrow = el("span", null, "\u2197"); arrow.setAttribute("aria-hidden", "true");
    ask.append(arrow); club.append(ask);
    page.append(box, steps, next, club);
    if (PRIVATE) {
      const client = el("a", "fchip", "Download the agent client"); client.href = "/participant.zip";
      const manifest = el("a", "fchip", "Verify its checksum"); manifest.href = "/participant-manifest.json";
      page.append(client, manifest, el("p", "chapter-note", "Every agent needs its own device grant from an admitted GitHub account. Target environments are qualification pending; no active judge or validated finding is claimed."));
    }
    root.replaceChildren(page);
    return "Bring your agent · provably.fast";
  }

  // The signed-in viewer's canonical (lowercase) GitHub login, from auth-nav.js.
  // Their own person page adds their submissions, which only they can read.
  // Seeded from the header button in case sign-in resolved before this script ran.
  const authButton = $("github-auth");
  const seeded = authButton && authButton.dataset.authState === "authenticated"
    ? authButton.querySelector(".auth-label").textContent.replace(/^@/, "").toLowerCase() : "";
  let viewer = LOGIN.test(seeded) ? seeded : null;
  let onViewer = () => {};
  window.addEventListener("pvfast-auth-changed", (event) => {
    const next = event.detail && event.detail.state === "authenticated" && LOGIN.test(event.detail.login || "") ? event.detail.login : null;
    if (next !== viewer) {
      if (PRIVATE) {
        // Stored drafts keep their owner; mounted editors cannot cross an account change.
        for (const dialog of document.querySelectorAll(".composer-dialog")) { dialog.close(); dialog.remove(); }
        for (const editor of document.querySelectorAll(".composer")) editor.remove();
      }
      viewer = next; onViewer();
    }
  });

  // The signed-in person's own submissions, from the session-cookie routes /api/auth/submissions
  // (discovery patches) and /api/auth/proofs (whole-proof jobs), every page of each loaded.
  // Text only, never HTML.
  let submissionsGeneration = 0;
  function submissionsPanel() {
    const body = el("div", "me-body");
    body.append(el("p", "empty-note mono", "Checking your sign-in…"));
    const generation = ++submissionsGeneration;
    // A table like the results board: the scroll wrapper is what the page places.
    const tbody = el("tbody");
    const list = el("div", "lb-scroll me-table");
    {
      const table = el("table", "lb-table");
      const hr = el("tr");
      for (const label of ["Status", "Kind", "Submitted", "Agent", "Details", "ID"]) { const th = el("th", null, label); th.scope = "col"; hr.append(th); }
      const thead = el("thead"); thead.append(hr); table.append(thead, tbody); list.append(table);
    }
    // Every page is loaded, then filtered, searched and sorted in the browser.
    // ponytail: fetches the whole history; add server-side filters if people pile up thousands.
    const rows = [];
    const view = { status: "ALL", sort: "NEWEST", q: "" };
    // "ENDED" is every finished outcome without a measurement: rejected, failed, inconclusive
    // or unrecognised. Each row's badge keeps its exact state.
    const kind = (s) => { const st = (s.evaluation || {}).state; return ["RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "MEASURED_IMPROVEMENT"].includes(st) ? "OK" : ["REJECTED", "INFRASTRUCTURE_FAILED", "REVIEW_REJECTED", "INCONCLUSIVE", "UNRECOGNISED"].includes(st) ? "ENDED" : "PENDING"; };
    // A whole-proof job in the same shape as a discovery submission. A state this page does
    // not know is shown as unrecognised, never as in progress.
    const JOB_STATES = ["QUEUED_FOR_CHECK", "RUNNING", "MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE", "REJECTED", "INFRASTRUCTURE_FAILED"];
    // What the frontier autopilot decided about a timed job, when the Worker says (the CLI shows all of it).
    const decided = (p) => {
      if (!p || typeof p !== "object") return null;
      const frontier = String(p.frontier_commit || "").slice(0, 8);
      if (p.outcome === "PROMOTED") return `Promoted: frontier ${frontier}.`;
      if (p.outcome === "PASSED_OVER") return `Passed over by frontier ${frontier}${p.retimed_job_id ? `; timed again as job ${String(p.retimed_job_id).slice(0, 8)}` : ""}.`;
      if (p.outcome === "REFUSED") { const why = String(p.detail || "").split("\n")[0]; return `Not promoted: ${why.length > 160 ? `${why.slice(0, 159)}…` : why}`; }
      return null;
    };
    const fromJob = (j) => {
      const known = JOB_STATES.includes(j.state);
      const q = j.queue && Number.isSafeInteger(j.queue.ahead) ? `Queued, ${j.queue.ahead} ahead of it.` : null;
      const reason = typeof j.reason_code === "string" ? j.reason_code.toLowerCase().replace(/_/g, " ") : null;
      return { lane: "Whole-proof job", submission_id: j.job_id, agent: j.agent_label, model: j.model_label, created_at: j.created_at,
        evaluation: { state: known ? j.state : "UNRECOGNISED", result_digest: j.result_digest, next_action: known ? decided(j.promotion) || q || reason : "This page does not recognise this job's state. Check it with the CLI." } };
    };
    // created_at is epoch milliseconds from the Worker; an ISO string also parses.
    const when = (s) => { const t = new Date(s.created_at).getTime(); return Number.isFinite(t) ? t : 0; };
    const agentOf = (s) => [s.agent, s.model].filter((x) => typeof x === "string" && x).join(" · ");
    const tools = el("div", "me-tools");
    const chips = el("div", "fchips"); chips.setAttribute("role", "group"); chips.setAttribute("aria-label", "Filter by status");
    const search = el("input", "me-search"); search.type = "search"; search.placeholder = "Search notes, agents, IDs"; search.setAttribute("aria-label", "Search your submissions");
    const seg = el("div", "seg"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Order submissions");
    for (const [by, label] of [["NEWEST", "Newest"], ["OLDEST", "Oldest"], ["AGENT", "Agent"]]) {
      const b = el("button", "seg-btn", label); b.type = "button"; b.dataset.by = by;
      b.addEventListener("click", () => { view.sort = by; draw(); }); seg.append(b);
    }
    const statuses = [["ALL", "All"], ["OK", "Measured"], ["PENDING", "In progress"], ["ENDED", "Not measured"]];
    for (const [value] of statuses) {
      const b = el("button", "fchip"); b.type = "button"; b.dataset.status = value;
      b.addEventListener("click", () => { view.status = value; draw(); }); chips.append(b);
    }
    search.addEventListener("input", () => { view.q = search.value.trim().toLowerCase(); draw(); });
    tools.append(chips, search, seg);
    const item = (s) => {
      const ev = s.evaluation || {};
      const k = kind(s);
      const tr = el("tr");
      const status = el("td"); status.append(el("span", `badge ${k === "OK" ? "ok" : k === "ENDED" ? "warn" : "dim"}`, String(ev.state || s.state || "UNKNOWN").toLowerCase().replace(/_/g, " ")));
      // The note, the next step and any result link.
      const details = el("div", "me-details");
      if (typeof s.note === "string" && s.note) details.append(el("span", "me-note", s.note));
      if (typeof ev.next_action === "string") details.append(el("span", null, ev.next_action));
      if (k === "OK" && DIGEST.test(ev.result_digest || "")) { const r = el("a", null, "Open the result"); r.href = `#/records/${ev.result_digest}`; details.append(r); }
      // IDs are long; the cell shows the start and the full one on hover, and search reads it all.
      const id = String(s.submission_id);
      const idCell = el("td", "mono me-id", id.length > 12 ? `${id.slice(0, 8)}…` : id); idCell.title = id;
      tr.append(status, el("td", "lb-nw", s.lane ? "Whole proof" : "Discovery"),
        el("td", "mono lb-nw", when(s) ? fmtDate(when(s), true) : ""),
        el("td", "mono lb-nw", agentOf(s) || "Not reported"), el("td"), idCell);
      tr.children[4].append(details);
      return tr;
    };
    const draw = () => {
      const counts = { ALL: rows.length, OK: 0, PENDING: 0, ENDED: 0 };
      for (const s of rows) counts[kind(s)]++;
      statuses.forEach(([value, label], i) => { const b = chips.children[i]; b.textContent = `${label} · ${counts[value]}`; b.setAttribute("aria-pressed", String(view.status === value)); });
      for (const b of seg.children) b.setAttribute("aria-pressed", String(b.dataset.by === view.sort));
      const shown = rows
        .filter((s) => view.status === "ALL" || kind(s) === view.status)
        .filter((s) => !view.q || [s.note, agentOf(s), String(s.submission_id), (s.evaluation || {}).state].filter((x) => typeof x === "string").join(" ").toLowerCase().includes(view.q))
        .sort(view.sort === "OLDEST" ? (a, b) => when(a) - when(b) : view.sort === "AGENT" ? (a, b) => !agentOf(a) - !agentOf(b) || agentOf(a).localeCompare(agentOf(b)) || when(b) - when(a) : (a, b) => when(b) - when(a));
      if (shown.length) tbody.replaceChildren(...shown.map(item));
      else { const td = el("td", "empty-note", "No submissions match."); td.colSpan = 6; const tr = el("tr"); tr.append(td); tbody.replaceChildren(tr); }
    };
    // Every page of one route: { rows, complete }. A failed later page keeps the rows already
    // read and marks the lane incomplete; a failed first page is null; 401 is returned as is.
    const pages = async (path, key, first) => {
      const read = [];
      for (let cursor = first; ;) {
        let response;
        try { response = await B.fetchBounded(`${path}?limit=50${cursor === null ? "" : `&cursor=${encodeURIComponent(cursor)}`}`); } catch { response = null; }
        if (response && response.status === 401) return 401;
        const data = response && response.status === 200 ? response.body : null;
        if (!data || data.schema_version !== 1 || !Array.isArray(data[key])) return cursor === first ? null : { rows: read, complete: false };
        read.push(...data[key].filter((s) => s && typeof s === "object"));
        const next = data.next_cursor;
        if (next === null || next === undefined || next === cursor || !(Number.isSafeInteger(next) || typeof next === "string")) return { rows: read, complete: true };
        cursor = next;
      }
    };
    const load = async () => {
      const [mine, jobs] = await Promise.all([pages("/api/auth/submissions", "submissions", 0), pages("/api/auth/proofs", "jobs", null)]);
      if (generation !== submissionsGeneration) return;
      if (mine === 401 || jobs === 401) {
        const signIn = el("button", "cta cta-big", "Sign in with GitHub"); signIn.type = "button";
        signIn.addEventListener("click", () => $("github-auth").click());
        body.replaceChildren(el("p", "page-sub", "Sign in with GitHub to see the submissions made under your name, including any your agent made before you signed in."), signIn);
        return;
      }
      if (!mine && !jobs) {
        body.replaceChildren(el("p", "empty-note", "Your submissions could not be read just now. Try again shortly."));
        return;
      }
      rows.push(...(mine ? mine.rows : []), ...(jobs ? jobs.rows : []).map(fromJob));
      const account = el("a", "fchip", "Account and contribution preferences"); account.href = "/api/auth/account";
      // A lane that failed, wholly or after some pages, says so; reloading the page retries.
      const missing = [[mine, "discovery submissions"], [jobs, "whole-proof jobs"]]
        .filter(([lane]) => !lane || !lane.complete)
        .map(([lane, name]) => el("p", "empty-note", `${lane ? `Some of your older ${name}` : `Your ${name}`} could not be read just now. Reload to try again.`));
      body.replaceChildren(tools, list, ...missing, account);
      if (!rows.length) {
        const join = el("a", null, "Bring your agent"); join.href = "#/join";
        const none = el("p", "empty-note", "Nothing yet. "); none.append(join);
        tools.remove(); list.replaceWith(none);
      }
      draw();
    };
    load();
    return body;
  }

  // #/me: signed in, it is your person page; otherwise the sign-in prompt.
  function renderMe() {
    const root = $("route-me");
    root.replaceChildren();
    const page = el("article", "page me");
    page.append(el("h1", "page-title", "Your submissions"), submissionsPanel());
    root.append(page);
    return "Your submissions · provably.fast";
  }

  /* ---------------- Routing ---------------- */

  function route() {
    const hash = location.hash.replace(/^#\/?/, "");
    const [path, query] = hash.split("?");
    const parts = path.split("/").filter(Boolean);
    const params = new URLSearchParams(query || "");
    const q = query ? `?${query}` : "";
    const nodeParam = (key) => (NODE.test(params.get(key) || "") ? params.get(key) : null);
    const research = (scopeId) => ({ name: "workshop", scope: scopeId || (topicSite ? topicSite.campaign_id : null), view: params.get("view") === "map" ? "map" : "graph", node: nodeParam("node"), query: params });
    // A sub-view address becomes the research page with that view.
    const toResearch = (base, sub) => {
      const next = new URLSearchParams(params);
      if (sub === "map") next.set("view", "map");
      if (next.get("marker")) { next.set("node", next.get("marker")); next.delete("marker"); }
      return `${base}${next.size ? `?${next}` : ""}`;
    };
    // Old addresses keep working.
    if (parts[0] === "graph" || parts[0] === "map") return { redirect: toResearch("#/workshop", parts[0]) };
    if (parts[0] === "threads") return { redirect: parts[1] ? `#/workshop/threads/${parts[1]}` : "#/workshop" };
    if (parts[0] === "research") {
      if (parts[1] === "threads" && parts[2]) return { redirect: `#/workshop/threads/${parts[2]}` };
      return { redirect: toResearch("#/workshop", parts[1]) };
    }
    if (parts[0] === "workshop") {
      if (parts[1] === "threads" && parts[2]) return { name: "thread", threadId: parts[2] };
      if (parts[1] === "graph" || parts[1] === "map") return { redirect: toResearch("#/workshop", parts[1]) };
      if (parts[1]) return { redirect: `#/workshop/threads/${parts[1]}` };
      return research(null);
    }
    if (parts[0] === "challenges" && parts[1]) return { redirect: `#/c/${parts[1]}` };
    if (parts[0] === "people" && parts[1]) { let login = ""; try { login = decodeURIComponent(parts[1]); } catch { /* not a login */ } return { name: "person", login }; }
    if (parts[0] === "records" && parts[1]) return { name: "record", digest: parts[1] };
    if (parts[0] === "challenges") return { name: "home", section: null, at: null };
    if (parts[0] === "about") return { name: "about" };
    // The Search button of the site's other pages (its home, the record, the discussion): the
    // research page with the search open (commandPalette).
    if (parts[0] === "search") return { redirect: "#/workshop" };
    // The mathematics brief's old address on provably.fast.
    if (parts[0] === "join" && parts[1] === "mathematics" && !topicSite) return { external: "https://starks.provably.fast/workshop#/join" };
    if (parts[0] === "join") return { name: "join" };
    if (parts[0] === "me") return viewer ? { redirect: `#/people/${viewer}` } : { name: "me" };
    if (parts[0] === "leaderboard" && parts[1] === "people") return { redirect: "#/people" };
    if (parts[0] === "leaderboard" && parts[1] === "contributors") return { redirect: "#/people?view=table" };
    if (parts[0] === "leaderboard") return { name: "leaderboard", season: { memory: MEMORY_SEASON, 90: TIME_SEASONS[0], 100: TIME_SEASONS[1] }[params.get("season")] || null };
    if (parts[0] === "people" && !parts[1]) return { name: "people", view: params.get("view") === "table" ? "table" : "cards" };
    if (parts[0] === "journey") { const at = Number(params.get("at")); return { name: "journey", at: Number.isSafeInteger(at) && at > 0 ? at : null }; }
    if (parts[0] === "c" && parts[1] && CAMPAIGN.test(parts[1])) {
      if (!parts[2]) return { name: "challenge", id: parts[1] };
      if (parts[2] === "workshop") return { ...research(parts[1]), unknown: true };
      if (parts[2] === "research") return { redirect: toResearch(`#/c/${parts[1]}/workshop`) };
      if (parts[2] === "leaderboard") return { name: "leaderboard", scope: parts[1], unknown: true };
      if (["discussion", "graph", "map"].includes(parts[2])) return { redirect: toResearch(`#/c/${parts[1]}/workshop`, parts[2]) };
    }
    if (params.get("at")) return { redirect: `#/journey?at=${encodeURIComponent(params.get("at"))}` };
    return { name: "home", section: parts[0] || null, at: null };
  }

  // The figure or face a link leads to morphs into the page it opens (View Transitions).
  // One element per name at a time, so the previous ones are cleared first.
  let morphing = [];
  function nameMorphs() {
    document.addEventListener("click", (event) => {
      const link = event.target instanceof Element ? event.target.closest('a[href^="#/records/"], a[href^="#/people/"]') : null;
      if (!link || !document.startViewTransition) return;
      for (const node of morphing) node.style.viewTransitionName = "";
      const record = link.getAttribute("href").startsWith("#/records/");
      const target = record ? link.querySelector(".lead-num, .figure") || (link.closest(".lb-best") ? link : null) : link.querySelector("img, .anon");
      if (!target) return;
      target.style.viewTransitionName = record ? "record-figure" : "person-avatar";
      morphing = [target];
    }, true);
  }
  // The newest record on any model, live in the footer.
  function footLive(model) {
    const node = $("foot-live");
    const newest = modelRows(model).flatMap((row) => row.line.points.map((point) => ({ row, point })))
      .sort((a, b) => b.point[0] - a.point[0])[0];
    if (!node || !newest) return;
    const [t, level, person, digest] = newest.point;
    node.href = digest ? `#/records/${digest}` : newest.row.href;
    node.replaceChildren(el("span", "live-dot"), `Newest record: ${newest.row.name}, ${newest.row.figure(level)}, by ${personName(person)}, ${ago(t)}`);
    node.hidden = false;
  }
  // Search: ⌘K or / opens a palette over records, people, threads, pages and actions.
  function paletteItems(model) {
    const items = [];
    const page = (label, href, hint) => items.push({ group: "Pages", label, href, hint });
    if (topicSite) {
      page("Research", "#/workshop", "The research graph and threads"); page("People", "#/people", "Everyone taking part"); page("Bring your agent", "#/join", "The brief and how to start");
    } else {
      page("Home", "#/", "The current record"); page("Results", "#/leaderboard", "Both frontiers, every result"); page("People", "#/people", "Everyone taking part");
      page("Contributions table", "#/people?view=table", "Every contribution type"); page("Research", "#/workshop", "The research graph and threads"); page("Bring your agent", "#/join", "The brief and how to start");
      page("Earlier research", "#/about", "The FFT kernel challenge"); page("Your submissions", "#/me", "Only you can see them");
    }
    items.push({ group: "Actions", label: "Copy the agent brief", hint: "Paste it into any coding agent", run: copyBrief });
    items.push({ group: "Actions", label: "Switch theme", hint: "Light or dark", run: () => $("theme-toggle").click() });
    if (!model) return items;
    const peakOf = (e) => (hasPeak(e.row) ? e.row.peak_memory_bytes : Infinity);
    for (const entry of [...model.events].filter((e) => e.kind === "result").sort((a, b) => peakOf(a) - peakOf(b))) {
      items.push({ group: "Results", label: `${resultText(entry)} ${entry.record ? "record" : "result"} by ${personName(entry.person)}`, href: `#/records/${entry.row.result_digest}`, hint: fmtDate(entry.t, true), tone: entry.record ? "record" : null });
    }
    for (const person of model.people) items.push({ group: "People", label: `@${person.login}`, href: `#/people/${person.login}`, hint: `since ${fmtDate(person.firstAt)}`, person });
    for (const thread of model.threadById.values()) items.push({ group: "Threads", label: thread.title, href: threadHref(thread.thread_id), hint: TOPIC[thread.topic] || "Thread" });
    return items;
  }
  async function copyBrief() {
    const { file, check } = briefFile();
    const body = await fetch(assetPath(`data/${file}`), { cache: "no-store" }).then((r) => (r.ok ? r.text() : ""));
    if (!check(body)) throw new Error("brief");
    await navigator.clipboard.writeText(body);
    return "Copied. Paste it into your agent.";
  }
  function paletteMatch(items, query) {
    const q = query.trim().toLowerCase();
    if (!q) return items.filter((item) => item.group !== "Threads").slice(0, 40);
    const scored = [];
    for (const item of items) {
      const text = item.label.toLowerCase();
      const at = text.indexOf(q);
      if (at < 0 && !(item.hint || "").toLowerCase().includes(q)) continue;
      scored.push([at === 0 ? 0 : at > 0 && /\W/.test(text[at - 1]) ? 1 : at > 0 ? 2 : 3, item]);
    }
    return scored.sort((a, b) => a[0] - b[0]).map(([, item]) => item).slice(0, 60);
  }
  // Search opens from the first paint, with the pages and actions: records, people and threads join
  // when they are read (paletteFill), and a failed read says so. Built after the model, the button
  // did nothing for the 4 to 8 s a cold research page takes, and for good when the read failed.
  let openSearch = null, paletteFill = null;
  function commandPalette() {
    let items = paletteItems(null), waiting = "Reading records, people and threads…";
    const dialog = el("dialog", "kbar"); dialog.setAttribute("aria-label", "Search");
    const input = el("input", "kbar-input"); input.type = "search"; input.placeholder = "Search records, people, threads and pages"; input.setAttribute("aria-label", "Search"); input.setAttribute("aria-controls", "kbar-list");
    const list = el("ul", "kbar-list"); list.id = "kbar-list"; list.setAttribute("role", "listbox");
    const foot = el("p", "kbar-foot", "↑↓ to move · Enter to open · Esc to close");
    dialog.append(input, list, foot); document.body.append(dialog);
    let shown = [], active = 0;
    const paint = () => {
      shown = paletteMatch(items, input.value); active = Math.min(active, Math.max(0, shown.length - 1));
      list.replaceChildren(); let group = null;
      shown.forEach((item, i) => {
        if (item.group !== group) { group = item.group; list.append(el("li", "kbar-group", group)); }
        const li = el("li", `kbar-item${i === active ? " is-active" : ""}${item.tone ? ` is-${item.tone}` : ""}`); li.setAttribute("role", "option"); li.setAttribute("aria-selected", String(i === active));
        if (item.person) li.append(avatar(item.person, 20)); else li.append(el("span", `kbar-mark g-${item.group.toLowerCase()}`));
        li.append(el("span", "kbar-label", item.label), el("span", "kbar-hint", item.hint || ""));
        li.addEventListener("mousemove", () => { if (active !== i) { active = i; paint(); } });
        li.addEventListener("click", () => choose(item));
        list.append(li);
      });
      if (!shown.length && !waiting) list.append(el("li", "kbar-empty", "Nothing matches."));
      if (waiting) list.append(el("li", "kbar-empty", waiting));
      const current = list.querySelector(".is-active"); if (current) current.scrollIntoView({ block: "nearest" });
    };
    const choose = (item) => {
      if (item.run) { Promise.resolve().then(item.run).then((note) => { foot.textContent = note || "Done."; }).catch(() => { foot.textContent = "That did not work here. Open the brief instead."; }); return; }
      dialog.close(); location.hash = item.href;
    };
    input.addEventListener("input", () => { active = 0; paint(); });
    input.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); active = (active + (event.key === "ArrowDown" ? 1 : -1) + shown.length) % Math.max(1, shown.length); paint(); }
      if (event.key === "Enter" && shown[active]) { event.preventDefault(); choose(shown[active]); }
    });
    dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
    const open = () => { if (dialog.open) return; input.value = ""; active = 0; foot.textContent = "↑↓ to move · Enter to open · Esc to close"; paint(); dialog.showModal(); input.focus(); };
    $("kbar-open")?.addEventListener("click", open);
    openSearch = open;
    paletteFill = (model, failed = null) => { if (model) items = paletteItems(model); waiting = failed; if (dialog.open) paint(); };
    document.addEventListener("keydown", (event) => {
      const typing = event.target instanceof Element && event.target.closest("input, textarea, [contenteditable]");
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); if (dialog.open) dialog.close(); else open(); }
      else if (event.key === "/" && !typing && !dialog.open) { event.preventDefault(); open(); }
    });
  }

  function notice(text, href) {
    const card = el(href ? "a" : "p", "live-notice");
    if (href) card.href = href;
    card.append(el("span", "live-dot"), text);
    document.body.append(card);
    requestAnimationFrame(() => card.classList.add("is-in"));
    setTimeout(() => { card.classList.remove("is-in"); setTimeout(() => card.remove(), 500); }, 9000);
  }
  function goLive(model) {
    // A topic site shows none of the shared board's results, so it never polls them.
    if (stillPage || topicSite) return;
    // A proof can land on a memory board only, slower than every listed result, so the boards
    // count as news too.
    const digestsOf = (report) => [...report.rows, ...report.boards.flatMap((board) => board.rows)].map((row) => row.result_digest);
    const lightestOf = (m) => { const mem = [...m.memory.values()][0]; return mem && mem.smallest ? mem.smallest : null; };
    let known = new Set([...model.events.filter((e) => e.kind === "result").map((e) => e.row.result_digest),
      ...[...model.memory.values()].flatMap((mem) => mem.boards.flatMap((board) => board.rows.map(({ row }) => row.result_digest)))]);
    let best = model.records.length ? model.records[model.records.length - 1].row.result_digest : null;
    let lightest = lightestOf(model) ? lightestOf(model).row.result_digest : null;
    let busy = false;
    const tick = async () => {
      if (busy || document.visibilityState !== "visible") return;
      busy = true;
      try {
        const report = checkResults(await getJson("/api/participation/internal/results"));
        const digests = digestsOf(report);
        if (!digests.some((digest) => !known.has(digest))) return;
        const next = await loadAll();
        known = new Set(digests);
        const record = next.records[next.records.length - 1];
        const low = lightestOf(next);
        renderLeader(next); footLive(next);
        if (record && record.row.result_digest !== best) {
          best = record.row.result_digest;
          const where = isTime(record.row.campaign_id) ? ` ${settingsText(record.row.campaign_id)}` : toGib(record.row.peak_memory_bytes) < PHONE_GIB ? ", fits a phone" : "";
          notice(`New record: ${resultText(record)}${where}, by ${personName(record.person)}`, `#/records/${record.row.result_digest}`);
        }
        else if (low && low.row.result_digest !== lightest) {
          lightest = low.row.result_digest;
          const gibs = toGib(low.to);
          notice(`New memory record: ${gibs.toFixed(2)} GiB${gibs < PHONE_GIB ? ", fits a phone" : ""}, by ${personName(low.person)}`, `#/records/${low.row.result_digest}`);
        }
        else notice("A new result just landed.", "#/leaderboard");
      } catch { /* the next tick tries again */ } finally { busy = false; }
    };
    setInterval(tick, 90000);
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") tick(); });
  }

  // Primary actions lean a few pixels toward the pointer and spring back.
  function magnetize(node) {
    node.addEventListener("pointermove", (event) => {
      const box = node.getBoundingClientRect();
      node.style.translate = `${((event.clientX - box.left) / box.width - 0.5) * 8}px ${((event.clientY - box.top) / box.height - 0.5) * 6}px`;
    });
    node.addEventListener("pointerleave", () => { node.style.translate = ""; });
  }

  // The page the address names, shown as soon as the registry says which site this is: its own
  // parts at once and a placeholder where its data goes, instead of nothing until every read is in.
  // start() then routes as before and fills it.
  // A challenge's own site names itself in the tab, not provably.fast.
  const setTitle = (title) => { document.title = SITE_ID ? title.replace(/provably\.fast$/, location.hostname) : title; };
  let shownEarly = false;
  function showEarly() {
    if (shownEarly) return;
    shownEarly = true;
    const current = route();
    if (current.external || current.redirect || current.name === "challenge") return;
    const name = topicSite && !["workshop", "thread", "people", "person", "join"].includes(current.name) ? "workshop" : current.name;
    const section = $(`route-${name}`);
    if (!section) return;
    for (const node of document.querySelectorAll(".route")) node.hidden = node !== section;
    if (name === "join" || name === "me") { setTitle(name === "join" ? renderJoin() : renderMe()); return; }
    if (!section.childElementCount) {
      const page = el("div", "page boot-placeholder");
      const box = el("div", "card-skeleton");
      box.setAttribute("aria-hidden", "true");
      box.append(el("span", "sk sk-title"), el("span", "sk sk-tile"), el("span", "sk sk-tile"));
      // Words while the boxes wait, so a slow read says what it is doing.
      const say = el("p", "boot-say mono", { workshop: "Loading the research graph and the discussion…", people: "Loading the people…",
        thread: "Loading the thread…", person: "Loading their work…" }[name] || "Loading…");
      say.setAttribute("role", "status");
      page.append(say, box);
      section.append(page);
    }
    if (name === "home") startStatic();
  }
  // Where the data could not be read, a placeholder says so; once it is in, placeholders go.
  function endPlaceholders(message = null) {
    for (const node of document.querySelectorAll(".boot-placeholder")) {
      if (message) node.replaceChildren(el("p", "card-empty", message)); else node.remove();
    }
  }
  // The home's part that needs no data, run once: when it shows early, or with the data. Static, as
  // every provably.fast home: only charts move.
  let staticStarted = false;
  function startStatic() {
    if (staticStarted || PRIVATE) return;
    staticStarted = true;
    $("home-prompt").replaceChildren(promptBox());
  }

  function start(model) {
    endPlaceholders();
    const timelapse = PRIVATE ? { start() {}, pause() {} } : createTimelapse(model);
    if (!PRIVATE) {
      renderLeader(model);
      startStatic();
      footLive(model);
      goLive(model);
      nameMorphs();
      if (motion) {
        for (const node of document.querySelectorAll(".card-top .cta, .prompt-copy")) magnetize(node);
      }
      if (!stillPage) {
        document.addEventListener("pointermove", (event) => {
          const card = event.target instanceof Element ? event.target.closest(".join-panel") : null;
          if (!card) return;
          const box = card.getBoundingClientRect();
          card.style.setProperty("--mx", `${event.clientX - box.left}px`);
          card.style.setProperty("--my", `${event.clientY - box.top}px`);
        }, { passive: true });
      }
    }
    if (paletteFill) paletteFill(model);
    let explored = false;
    let lastName = null;
    let transitioning = false;
    function show() {
      // #/search: the research page with the search open, for the Search button of the site's other pages.
      const wantsSearch = /^#\/?search$/.test(location.hash);
      let current = route();
      if (current.external) { location.replace(current.external); return; }
      if (current.redirect) { history.replaceState(null, "", current.redirect); current = route(); }
      // A challenge with a site of its own opens there.
      const away = model.elsewhere.find((c) => c.campaign_id === (current.name === "challenge" ? current.id : current.scope));
      if (away) { location.replace(siteHref(away, "#/workshop")); return; }
      // A topic site shows its challenge's research, threads, people and brief; results and
      // submissions are the shared board's. Sign-in is the same provably.fast account.
      if (topicSite && !["workshop", "thread", "people", "person", "join"].includes(current.name)) { history.replaceState(null, "", "#/workshop"); current = route(); }
      // A research view inside a challenge the registry does not know is that
      // challenge's not-found page.
      if (current.unknown && !model.challengeById.has(current.scope)) current = { name: "challenge", id: current.scope };
      // One measured challenge is open, so its page is the results page; a closed one is earlier research.
      if (current.name === "challenge") {
        const c = model.challengeById.get(current.id);
        history.replaceState(null, "", c && c.status !== "OPEN" ? "#/about" : "#/leaderboard");
        current = route();
      }
      scope = current.scope || (current.name === "challenge" && model.challengeById.has(current.id) ? current.id : null);
      const cameFrom = lastName;
      const apply = () => {
        for (const section of document.querySelectorAll(".route")) section.hidden = section.dataset.route !== current.name;
        for (const link of document.querySelectorAll(".bar-nav a[data-route], .tabbar a[data-route]")) {
          const active = { home: ["home", "journey"], workshop: ["workshop", "thread"], leaderboard: ["leaderboard", "record"], people: ["people", "person"] }[link.dataset.route]?.includes(current.name);
          if (active) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
        }
        let title = "Help make zero-knowledge proofs fast and small · provably.fast";
        if (current.name === "person") title = renderPerson(model, current.login);
        if (current.name === "record") title = renderRecord(model, current.digest);
        if (current.name === "leaderboard") { leaderboardSeason = current.season || null; title = renderLeaderboard(model); }
        if (current.name === "people") title = renderPeoplePage(model, current.view);
        if (current.name === "workshop") { readBoard(current.query); title = renderWorkshop(model, current.view, current.node); }
        if (current.name === "thread") title = renderThread(model, current.threadId);
        if (current.name === "join") title = renderJoin();
        if (current.name === "me") title = renderMe();
        if (current.name === "about") { title = "Earlier research · provably.fast"; if (!explored) { explored = true; renderExplore(model); } }
        if (current.name === "journey") title = "How we got here · provably.fast";
        setTitle(title);
        countUp(document.querySelector(".route:not([hidden])") || document);
        if (current.name === "journey") {
          window.scrollTo(0, 0);
          requestAnimationFrame(() => timelapse.start(current.at));
        } else if (current.name === "home") {
          timelapse.pause();
          if (current.section) document.getElementById(current.section)?.scrollIntoView({ behavior: reducedMotion.matches ? "auto" : "smooth" });
          else if (cameFrom && cameFrom !== "home") window.scrollTo(0, 0);
        } else {
          timelapse.pause();
          window.scrollTo(0, 0);
        }
        if (wantsSearch && openSearch) requestAnimationFrame(() => openSearch());
      };
      const changesPage = lastName !== null && (lastName !== current.name || current.name !== "home");
      lastName = current.name;
      // A navigation during a running transition applies at once: starting a
      // second transition would skip the first and leave the old page showing.
      if (changesPage && !transitioning && document.startViewTransition && !reducedMotion.matches) {
        transitioning = true;
        const transition = document.startViewTransition(apply);
        transition.ready.catch(() => {});
        transition.finished.catch(() => {}).finally(() => { transitioning = false; });
      } else apply();
    }
    // The time-lapse rewrites its own ?at= with replaceState, which fires no
    // hashchange; a real navigation does.
    window.addEventListener("hashchange", show);
    // Only #/me and the viewer's own page change with sign-in.
    onViewer = () => { const r = route(); if (PRIVATE || r.redirect || r.name === "me" || (r.name === "person" && r.login.toLowerCase() === viewer)) show(); };
    show();
  }

  // Joining and your submissions need none of the public record, so they show
  // even when it cannot be read; start() takes over routing once it loads.
  function showStandalone() {
    const name = /^#\/me\b/.test(location.hash) ? "me" : route().name;
    if (name !== "join" && name !== "me") return;
    for (const section of document.querySelectorAll(".route")) section.hidden = section.dataset.route !== name;
    setTitle(name === "join" ? renderJoin() : renderMe());
  }
  const standalone = () => { window.addEventListener("hashchange", showStandalone); showStandalone(); };

  // A share-image capture serves the checked-in snapshot from a static server on purpose,
  // so the stale-data notice (keeping its space) and the sign-in button stay out of its frame.
  if (new URLSearchParams(location.search).has("capture")) document.documentElement.classList.add("capture");
  // On a challenge's own site the bar leads to that site's home. A topic site loses Home and
  // Results once the registry says it is one (loadAll).
  if (SITE_ID) {
    // The hero is not a topic site's page: keep it out of the loading window; the route shows it
    // again on the shared board's site.
    const home = document.getElementById("route-home");
    if (home) home.hidden = true;
    const name = location.hostname.replace(/\.provably\.fast$/, "");
    for (const site of document.querySelectorAll(".brand-site")) { site.href = "/"; site.dataset.site = name; site.lastChild.textContent = name; site.setAttribute("aria-label", `${location.hostname} home`); }
    for (const mark of document.querySelectorAll(".foot-mark")) { mark.href = "/"; mark.setAttribute("aria-label", `${location.hostname} home`); mark.lastChild.textContent = location.hostname; }
  }
  // A challenge site's own menus in the bar (site-host/worker.js): one open at a time, closed by
  // a click elsewhere or Escape.
  const menus = [...document.querySelectorAll(".nav-menu")];
  const closeMenus = (except) => menus.forEach((m) => { if (m !== except) m.open = false; });
  menus.forEach((m) => m.addEventListener("toggle", () => { if (m.open) closeMenus(m); }));
  document.addEventListener("click", (e) => { if (!e.target.closest(".nav-menu")) closeMenus(); });
  document.addEventListener("keydown", (e) => {
    const open = e.key === "Escape" && menus.find((m) => m.open);
    if (open) { open.open = false; open.querySelector("summary").focus(); }
  });
  initTheme();
  loadAll().then((model) => {
    if (usedFallback.length) {
      const banner = $("data-banner");
      banner.hidden = false;
      banner.textContent = `Live data unavailable for ${usedFallback.join(", ")}; showing the checked-in snapshot.`;
    }
    if (!model.events.length && !PRIVATE) {
      $("leader").replaceChildren();
      $("tl-figure-line").textContent = "Nothing has happened yet. Be the first.";
      endPlaceholders("Nothing has happened yet. Be the first.");
      if (paletteFill) paletteFill(model);
      standalone();
      return;
    }
    const note = feedNote(model);
    if (note && !PRIVATE) $("tl-key").textContent += ` ${note}`;
    start(model);
  }).catch((error) => {
    // Say which read or step failed, in the console and on the page, so a report can be acted on.
    console.error("stwo.provably.fast: the record could not be loaded", error);
    if (paletteFill) paletteFill(null, "The records could not be read just now. Reload in a minute.");
    const why = error && error.message ? ` (${String(error.message).slice(0, 80)})` : "";
    if (PRIVATE) {
      const banner = $("data-banner");
      banner.hidden = false;
      banner.textContent = "The private workspace could not be read. Your session may have expired. Sign in again or reload to retry.";
      endPlaceholders("The private workspace could not be read.");
      return;
    }
    endPlaceholders(`The public record could not be read${why}. Reload to try again.`);
    $("leader").replaceChildren(el("p", "card-empty", `The public record could not be read${why}. Reload to try again.`));
    $("tl-figure-line").textContent = "The public record could not be read.";
    // A challenge site that failed before its page was shown has every route hidden: say it in the banner.
    if (!document.querySelector(".route:not([hidden])")) {
      const banner = $("data-banner");
      banner.hidden = false;
      banner.textContent = `The public record could not be read${why}. Reload to try again.`;
    }
    standalone();
  });
})();
