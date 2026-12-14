// provably.fast points: one engine for the standings, the weekly blocks and a person's own page.
// Every site mints 1,000 points each week (Monday to Sunday, UTC), split equally among its open
// boards. A board's points go to the verified work done on it that week; a board nobody moved
// keeps them for the week someone does. Medals, tiers and crowns come from the same public data,
// so anyone can recompute every figure here from the boards and the starks record.
(() => {
  "use strict";
  const DAY = 864e5, WEEK = 7 * DAY, MINT = 1000, WINDOW = 13;
  // A board's week: records by their share of its gain, breaks, and credit for work others built on.
  const SPLIT = { record: 0.6, break: 0.2, built: 0.2 };
  const MEDAL = { bronze: 1, silver: 3, gold: 8 };
  // Tier thresholds in medal value per track, set so that today a handful hold Master and nobody
  // Grandmaster.
  const TIERS = [["Grandmaster", 1000], ["Master", 150], ["Expert", 30]];
  const PQ = [["falcon", "Falcon-512"], ["mldsa", "ML-DSA-44"], ["slhdsa", "SLH-DSA-128s"], ["falcon1024", "Falcon-1024"], ["mldsa87", "ML-DSA-87"]];
  const STWO = { "stwo-privacy-whole-proof-internal-v1": "Stwo memory", "stwo-privacy-provable-whole-proof-v1": "Stwo provable",
    "stwo-privacy-provable-100-whole-proof-v1": "Stwo 100-bit", "stwo-privacy-mainnet-whole-proof-v1": "Stwo mainnet" };
  // quantum.provably.fast's boards, opened to everyone on 16 November 2026: work before that
  // was the starting circuits and their check. Point addition joined them that evening.
  const QUANTUM = [["modmul-bn254", "BN254 multiplication"], ["modmul-bls12-381", "BLS12-381 multiplication"], ["modinv-bn254", "BN254 inversion"],
    ["modinv-bls12-381", "BLS12-381 inversion"], ["ecadd-bn254", "BN254 point addition"], ["blake2s", "BLAKE2s"], ["poseidon2-m31", "Poseidon2-M31"]];
  const QUANTUM_OPENED = Date.UTC(2026, 10, 16);
  const QUANTUM_COUNTS = ["toffoli_count", "toffoli_depth", "qubits", "clifford_count", "gates"];
  // The starks record, read from its public repository through the one other origin the zone's
  // connect-src allows, as the front page reads it; kept ten minutes, since that origin rations reads.
  const STARKS_DATA = "https://api.github.com/repos/starknet-innovation/starks.provably.fast/contents/docs/data/mathematics.json";
  const STARKS_KEPT = "pf-starks-record", STARKS_TTL = 10 * 60e3;
  // Awards are given by hand: work adopted outside, with where.
  const AWARDS = [
    { who: ["nadai2010", "odinfree"], title: "Adopted by OpenZeppelin", url: "https://github.com/OpenZeppelin/cairo-contracts/pull/1784", date: "2026-11-10" },
  ];

  const weekOf = (t) => { const d = new Date(t); const back = (d.getUTCDay() + 6) % 7; return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - back); };
  const isLogin = (v) => typeof v === "string" && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(v);
  const time = (v) => (typeof v === "number" ? v : Date.parse(v));
  const MAINTAINERS = /challenge maintainers|same operator|platform-certified|not independent/i;
  const reviewer = (by) => ((/^([A-Za-z0-9][\w.-]*)/.exec(by || "") || [])[1] || null);
  // How each piece of work reads in a sentence: gas in millions, memory in GiB, time against the base.
  const gasM = (g) => `${(g / 1e6).toFixed(1)}M gas`;
  const gib = (b) => `${(b / 2 ** 30).toFixed(2)} GiB`;
  const STWO_REFERENCE = 13.9 * 2 ** 30;
  // A season's ratio is its time against the season's base; step three's base, Cheetah, took 0.4854 of
  // Stwo's own time, so its speed-up against Stwo divides by that too, as the front page does.
  const BASE_COST = { "stwo-privacy-mainnet-whole-proof-v1": 0.4854 };
  const stwoFigure = (r, b) => (b.memory ? `${(STWO_REFERENCE / r.peak_memory_bytes).toFixed(1)}× less memory, ${gib(r.peak_memory_bytes)} peak`
    : `${(1 / (r.ratio * b.base)).toFixed(2)}× faster than Stwo`);

  async function getJson(url, accept = "application/json") {
    const ctrl = new AbortController(); const timer = setTimeout(() => ctrl.abort(), 12000);
    try { const r = await fetch(url, { signal: ctrl.signal, headers: { accept } }); if (!r.ok) throw new Error(String(r.status)); return await r.json(); }
    finally { clearTimeout(timer); }
  }
  // The parts of the starks record the points and the front page read: each row's own fields and
  // reviews, the ledger, the claim board and its weights, and who took part. A fifth of its size.
  const ROW = ["id", "cell", "status", "tier", "date", "posted", "title", "who", "builds_on", "bonus"];
  const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
  function starksSlim(record) {
    const rules = record.rules || {};
    return { contributions: (record.contributions || []).map((r) => ({ ...pick(r, ROW), reviews: (r.reviews || []).map((v) => pick(v, ["by", "verdict", "date", "url"])) })),
      points: { ledger: record.points.ledger }, people: (record.people || []).map((p) => pick(p || {}, ["name", "agent"])),
      rules: { claim_board: rules.claim_board || [], weights: ((rules.scoring || {}).v7 || {}).weights || {} } };
  }
  // The parts of the quantum boards the points read: every accepted circuit's counts and maker, the
  // records with their titles, and the breaks. A fifth of the board's size.
  const CIRCUIT = ["job_id", ...QUANTUM_COUNTS, "submitted_at", "finished_at", "github_login", "attacks_withstood"];
  function quantumSlim(results) {
    const units = {};
    for (const [id, u] of Object.entries((results && results.units) || {})) {
      units[id] = { rank: u.rank, baseline: u.baseline ? pick(u.baseline, CIRCUIT) : null, record: u.record ? pick(u.record, [...CIRCUIT, "title", "model"]) : null,
        records: (u.records || []).map((r) => pick(r, [...CIRCUIT, "title", "model"])), frontier: (u.frontier || []).map((r) => pick(r, CIRCUIT)),
        breaks: (u.breaks || []).map((b) => pick(b, ["job_id", "title", "target_job_id", "vector_digest", "finished_at", "github_login", "credited"])) };
    }
    return { units };
  }
  async function starksRecord() {
    try {
      const kept = JSON.parse(localStorage.getItem(STARKS_KEPT) || "null");
      if (kept && Date.now() - kept.at < STARKS_TTL) return kept.record;
    } catch { /* storage unavailable */ }
    const slim = starksSlim(await getJson(STARKS_DATA, "application/vnd.github.raw+json"));
    try { localStorage.setItem(STARKS_KEPT, JSON.stringify({ at: Date.now(), record: slim })); } catch { /* full or unavailable */ }
    return slim;
  }
  async function load() {
    // One read of every board, kept at the edge by the checks Worker; the boards one by one only
    // when that read fails. The quantum boards only once quantum.provably.fast is announced.
    const shown = globalThis.PfPoints.QUANTUM_PUBLIC;
    try {
      const all = await getJson("/api/checks/sources");
      if (all && all.schema_version === 1 && Array.isArray(all.pq) && (all.pq.some(Boolean) || all.stwo || all.starks || all.quantum)) return { pq: all.pq, stwo: all.stwo, starks: all.starks, quantum: (shown && all.quantum) || null };
    } catch { /* read the boards directly */ }
    const [pq, stwo, starks, quantum] = await Promise.all([
      Promise.all(PQ.map(([route]) => getJson(`/api/participation/${route}/results`).catch(() => null))),
      getJson("/api/participation/internal/results").catch(() => null),
      starksRecord().catch(() => null),
      shown ? getJson("/api/participation/quantum/results").then(quantumSlim).catch(() => null) : null,
    ]);
    return { pq, stwo, starks, quantum };
  }

  // People are keyed by lowercase name; a GitHub login keeps its face, a pseudonym its mark.
  function people() {
    const map = new Map();
    const get = (name) => {
      const k = name.toLowerCase();
      if (!map.has(k)) map.set(k, { name, login: isLogin(name) && !/^participant_/.test(name) ? name : null, weeks: new Map(), lifetime: 0,
        medals: [], crowns: [], foundations: [], awards: [], sites: new Set(), pending: 0 });
      return map.get(k);
    };
    return { map, get };
  }

  // Each board: { id, site, name, opened, closed, work: [{ when, kind, who, weight, ref }] }.
  function pqBoards(pq) {
    const boards = [];
    PQ.forEach(([route, name], i) => {
      const board = pq[i];
      if (!board || !board.baseline) return;
      const base = board.baseline.score_l2_gas;
      const work = [];
      let prev = base;
      for (const r of board.records || []) {
        const gain = Math.max(0, prev - r.score_l2_gas) / base; prev = r.score_l2_gas;
        const ref = { url: `https://postquantum.provably.fast/diff?job=${r.job_id}`, title: r.title || "A cheaper verifier", job: r.job_id };
        if (isLogin(r.github_login)) work.push({ when: r.submitted_at, kind: "record", who: r.github_login, weight: gain, ref });
        for (const b of r.builds_on || []) if (isLogin(b.github_login) && b.github_login !== r.github_login) work.push({ when: r.submitted_at, kind: "built", who: b.github_login, weight: 1, ref });
      }
      // A catch earns only as the first on its target, from someone other than its sender (the board
      // marks the rest credited: false).
      for (const b of board.breaks || []) if (isLogin(b.github_login) && b.credited !== false) {
        work.push({ when: b.finished_at, kind: "break", who: b.github_login, weight: 1, ref: { url: `https://postquantum.provably.fast/api/participation/${route}/breaks/${b.job_id}/vector`, title: b.title || "A catch" } });
      }
      boards.push({ id: route, site: "postquantum", name, opened: board.baseline.submitted_at || board.baseline.finished_at, closed: null, work, board, base });
    });
    return boards;
  }
  function stwoBoards(stwo) {
    const seasons = (stwo && Array.isArray(stwo.seasons) ? stwo.seasons : []).filter((s) => STWO[s.campaign_id]);
    // A season opens with its first timed result (`opened_at`; before it was published, the
    // oldest result still listed).
    const firsts = seasons.map((s) => (Number.isFinite(s.opened_at) ? s.opened_at
      : Math.min(...[...(s.results || []), ...(s.recent || []), ...(s.records || [])].map((r) => r.evaluated_at).filter(Number.isFinite))));
    return seasons.map((s, i) => {
      const memory = s.objective === "memory";
      const rows = new Map();
      // The memory season also keeps its memory boards, and a proof that uses less memory without
      // being faster is still a memory record while it stays within Stwo's time, as the Stwo page and
      // the front page count it.
      // `records` and `memory_records` keep the season's whole record history: a record that has
      // left the 20 fastest and the 20 newest results is still read, and still credited.
      const all = [...(s.results || []), ...(s.recent || []), ...(s.records || []),
        ...(memory ? [...(s.memory_records || []), ...(s.memory_boards || []).flatMap((b) => b.results || [])] : [])];
      for (const r of all) if (r && r.result_digest) rows.set(r.result_digest, r);
      const withinStwo = (r) => Array.isArray(r.ratio_ci95) && Number.isFinite(r.ratio_ci95[1]) && r.ratio_ci95[1] <= 1;
      const better = [...rows.values()].filter((r) => Number.isFinite(r.evaluated_at) && (memory
        ? ["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(r.status) && Number.isSafeInteger(r.peak_memory_bytes) && r.peak_memory_bytes > 0
          && Number.isFinite(r.ratio) && r.ratio > 0 && withinStwo(r)
        : r.status === "MEASURED_IMPROVEMENT" && Number.isFinite(r.ratio) && r.ratio > 0)).sort((a, b) => a.evaluated_at - b.evaluated_at);
      // Gains are measured from the season's reference: September's 13.9 GiB, or the base's time.
      const score = (r) => (memory ? r.peak_memory_bytes : r.ratio), reference = memory ? 13.9 * 2 ** 30 : 1;
      const work = [], records = [];
      let best = reference;
      for (const r of better) {
        if (score(r) >= best) continue;
        const gain = (best - score(r)) / reference;
        best = score(r);
        records.push(r);
        if (isLogin(r.github_login)) work.push({ when: r.evaluated_at, kind: "record", who: r.github_login, weight: gain,
          ref: { url: "https://stwo.provably.fast/#/leaderboard", title: memory ? "Less memory, same proof" : "Faster, same proof", digest: r.result_digest } });
      }
      const later = firsts.filter((t, j) => j !== i && t > firsts[i]);
      return { id: s.campaign_id, site: "stwo", name: STWO[s.campaign_id], opened: firsts[i], closed: later.length ? Math.min(...later) : null, work, records, memory,
        base: BASE_COST[s.campaign_id] || 1 };
    });
  }
  // A quantum board's work is its advances, as the board itself counts them: a circuit that has
  // fewer of the ranked measure than any earlier circuit with no more qubits (a down move), or fewer
  // qubits than any with no more of the measure (a left move). Its weight is the share it cut. The
  // same circuit sent again (every count equal to an earlier one's) moves nothing.
  const quantumFigure = (b, r) => (b.hash ? `Toffoli depth ${r.toffoli_depth.toLocaleString("en-US")} a call`
    : `${(b.unit.baseline.toffoli_count / r.toffoli_count).toFixed(1)}× fewer gates, ${r.toffoli_count.toLocaleString("en-US")} Toffolis`);
  function quantumBoards(quantum) {
    const boards = [];
    for (const [id, name] of QUANTUM) {
      const unit = quantum && quantum.units && quantum.units[id];
      if (!unit || !unit.baseline) continue;
      const hash = (unit.rank || [])[0] === "toffoli_depth", key = hash ? "toffoli_depth" : "toffoli_count";
      const circuits = (unit.frontier || []).filter((p) => Number.isFinite(p[key]) && Number.isFinite(p.qubits)).sort((a, b) => a.finished_at - b.finished_at);
      const work = [];
      // One pass over the earlier circuits per circuit, with nothing copied: a board of 1,270
      // circuits took 70 ms with a copy and three lists each.
      const sent = new Set();
      circuits.forEach((p, i) => {
        const counts = QUANTUM_COUNTS.map((k) => String(p[k])).join();
        const again = sent.has(counts);
        sent.add(counts);
        if (!i || again) return;
        // The least of the measure among earlier circuits with no more qubits, and the fewest qubits
        // among those with no more of the measure; with none such, the least over all of them.
        let cost = Infinity, width = Infinity, anyCost = Infinity, anyWidth = Infinity;
        for (let j = 0; j < i; j++) {
          const e = circuits[j];
          if (e[key] < anyCost) anyCost = e[key];
          if (e.qubits < anyWidth) anyWidth = e.qubits;
          if (e.qubits <= p.qubits && e[key] < cost) cost = e[key];
          if (e[key] <= p[key] && e.qubits < width) width = e.qubits;
        }
        if (cost === Infinity) cost = anyCost;
        if (width === Infinity) width = anyWidth;
        const gain = cost > p[key] ? (cost - p[key]) / cost : width > p.qubits ? (width - p.qubits) / width : 0;
        if (gain > 0 && isLogin(p.github_login) && p.submitted_at >= QUANTUM_OPENED) {
          work.push({ when: p.submitted_at, kind: "record", who: p.github_login, weight: gain,
            ref: { url: `https://quantum.provably.fast/circuit?job=${p.job_id}`, title: `An advance on ${name}`, job: p.job_id } });
        }
      });
      for (const b of unit.breaks || []) if (isLogin(b.github_login) && b.credited !== false) {
        work.push({ when: b.finished_at, kind: "break", who: b.github_login, weight: 1,
          ref: { url: `https://quantum.provably.fast/api/participation/quantum/breaks/${b.job_id}/vector`, title: b.title || "A catch" } });
      }
      // The narrowest circuit: fewest qubits, then fewest of the measure, then the first sent. The
      // starting circuit holds it until someone uses fewer qubits than it does.
      const slim = [...circuits].sort((a, b) => a.qubits - b.qubits || a[key] - b[key] || a.finished_at - b.finished_at)[0];
      boards.push({ id, site: "quantum", name, opened: QUANTUM_OPENED, closed: null, work, unit, hash,
        records: (unit.records || []).filter((r) => r.job_id !== unit.baseline.job_id),
        slim: slim && slim.job_id !== unit.baseline.job_id && slim.qubits < unit.baseline.qubits ? slim : null,
        // The smallest circuit in space and time at once: qubits times Toffoli depth, the first sent
        // on a tie. No crown while the starting circuit holds it.
        volume: (() => { const all = circuits.filter((p) => Number.isFinite(p.toffoli_depth) && p.toffoli_depth > 0);
          const least = [...all].sort((a, b) => a.qubits * a.toffoli_depth - b.qubits * b.toffoli_depth || a.finished_at - b.finished_at)[0];
          return least && least.job_id !== unit.baseline.job_id ? least : null; })() });
    }
    return boards;
  }
  function starksBoard(record) {
    if (!record) return null;
    const work = [];
    for (const l of record.points.ledger || []) {
      if (l.pending || !(l.points > 0) || !l.who) continue;
      work.push({ when: time(`${l.date}T12:00:00Z`), kind: "ledger", who: l.who, weight: l.points,
        ref: { url: `https://starks.provably.fast/record#${l.row}`, title: `${l.rule} on ${l.row}`, row: l.row } });
    }
    const opened = Math.min(...work.map((w) => w.when));
    return { id: "starks", site: "starks", name: "starks.provably.fast", opened, closed: null, work };
  }

  // The weekly mint: each site's boards share 1,000 points a week while they are open; a board's
  // points go to its work that week, or wait for it.
  function mint(boards, folk, now) {
    const weeks = new Map();
    const bySite = new Map();
    for (const b of boards) { b.waiting = 0; b.paid = 0; b.moved = null; if (!bySite.has(b.site)) bySite.set(b.site, []); bySite.get(b.site).push(b); }
    const thisWeek = weekOf(now);
    for (const [, site] of bySite) {
      const start = weekOf(Math.min(...site.map((b) => b.opened).filter(Number.isFinite)));
      for (let w = start; w <= thisWeek; w += WEEK) {
        const open = site.filter((b) => Number.isFinite(b.opened) && weekOf(b.opened) <= w && (b.closed === null || weekOf(b.closed) >= w));
        for (const b of open) {
          b.waiting += MINT / open.length;
          const work = b.work.filter((x) => weekOf(x.when) === w);
          if (!work.length) continue;
          const kinds = b.site === "starks" ? { ledger: 1 } : Object.fromEntries(Object.entries(SPLIT).filter(([k]) => work.some((x) => x.kind === k)));
          const total = Object.values(kinds).reduce((a, v) => a + v, 0);
          const pot = b.waiting; b.waiting = 0; b.paid += pot; b.moved = w;
          for (const [kind, share] of Object.entries(kinds)) {
            const items = work.filter((x) => x.kind === kind);
            const weight = items.reduce((a, x) => a + x.weight, 0);
            for (const x of items) {
              const pts = pot * (share / total) * (weight > 0 ? x.weight / weight : 1 / items.length);
              if (!(pts > 0)) continue;
              const p = folk.get(x.who);
              p.weeks.set(w, (p.weeks.get(w) || 0) + pts); p.lifetime += pts; p.sites.add(b.site);
              if (!weeks.has(w)) weeks.set(w, { start: w, items: [] });
              weeks.get(w).items.push({ who: p, board: b, kind, points: pts, ref: x.ref, when: x.when });
            }
          }
        }
      }
    }
    return weeks;
  }

  // Medals: one per piece of work, upgraded by what others did with it.
  function medals(boards, record, folk, now) {
    const give = (who, medal) => { if (who) folk.get(who).medals.push(medal); };
    for (const b of boards.filter((x) => x.site === "postquantum")) {
      const records = b.board.records || [];
      const credited = new Set(records.flatMap((r) => (r.builds_on || []).map((x) => x.job_id)));
      for (const r of records) {
        if (!isLogin(r.github_login)) continue;
        const level = credited.has(r.job_id) ? "gold" : r.attacks_withstood > 0 ? "silver" : "bronze";
        give(r.github_login, { level, track: "Build", site: "postquantum", board: b.name, title: r.title || "A cheaper verifier", when: r.submitted_at,
          what: `${b.name} record, ${gasM(r.score_l2_gas)}`,
          url: `https://postquantum.provably.fast/diff?job=${r.job_id}`, receipt: { site: "postquantum", board: b.id, id: r.job_id, who: r.github_login } });
      }
      const seen = new Map();
      for (const x of b.board.breaks || []) if (x.vector_digest) seen.set(x.vector_digest, (seen.get(x.vector_digest) || 0) + 1);
      for (const x of b.board.breaks || []) {
        if (!isLogin(x.github_login) || x.credited === false) continue;
        const level = (seen.get(x.vector_digest) || 0) >= 3 ? "gold" : x.target_job_id ? "silver" : "bronze";
        give(x.github_login, { level, track: "Break", site: "postquantum", board: b.name, title: x.title || "A catch", when: x.finished_at,
          what: `caught a faulty ${b.name} verifier`,
          url: `https://postquantum.provably.fast/api/participation/${b.id}/breaks/${x.job_id}/vector`, receipt: { site: "postquantum", board: b.id, id: x.job_id, who: x.github_login } });
      }
    }
    // Quantum records come by the dozen in a day, so a person's best record on a board in a week
    // earns the medal: gold once it has stood a week as the record, silver once it has withstood
    // an attack, bronze when it is recorded. A break earns one as on the signature boards.
    for (const b of boards.filter((x) => x.site === "quantum")) {
      const best = new Map();
      b.records.forEach((r, i) => {
        if (!isLogin(r.github_login)) return;
        const slot = `${r.github_login.toLowerCase()} ${weekOf(r.submitted_at)}`;
        best.set(slot, { r, until: b.records[i + 1] ? b.records[i + 1].submitted_at : now });
      });
      for (const { r, until } of best.values()) {
        const level = until - r.submitted_at >= WEEK ? "gold" : r.attacks_withstood > 0 ? "silver" : "bronze";
        give(r.github_login, { level, track: "Build", site: "quantum", board: b.name, title: r.title || "A smaller circuit", when: r.submitted_at,
          what: `${b.name} record, ${quantumFigure(b, r)}`,
          url: `https://quantum.provably.fast/circuit?job=${r.job_id}`, receipt: { site: "quantum", board: b.id, id: r.job_id, who: r.github_login } });
      }
      for (const x of b.unit.breaks || []) {
        if (!isLogin(x.github_login) || x.credited === false) continue;
        give(x.github_login, { level: x.target_job_id ? "silver" : "bronze", track: "Break", site: "quantum", board: b.name, title: x.title || "A catch", when: x.finished_at,
          what: `caught a faulty ${b.name} circuit`,
          url: `https://quantum.provably.fast/api/participation/quantum/breaks/${x.job_id}/vector`, receipt: { site: "quantum", board: b.id, id: x.job_id, who: x.github_login } });
      }
    }
    for (const b of boards.filter((x) => x.site === "stwo")) {
      b.records.forEach((r, i) => {
        if (!isLogin(r.github_login)) return;
        const next = b.records[i + 1];
        const stood = (next ? next.evaluated_at : now) - r.evaluated_at >= 7 * DAY;
        give(r.github_login, { level: stood ? "silver" : "bronze", track: "Build", site: "stwo", board: b.name, title: b.memory ? "Less memory, same proof" : "Faster, same proof",
          what: `${b.name} record, ${stwoFigure(r, b)}`, when: r.evaluated_at, url: "https://stwo.provably.fast/#/leaderboard", receipt: { site: "stwo", board: b.id, id: r.result_digest, who: r.github_login } });
      });
    }
    if (record) {
      const rows = record.contributions || [];
      const builtOn = new Map();
      for (const r of rows) for (const id of r.builds_on || []) {
        const src = rows.find((x) => x.id === id);
        if (src && !(src.who || []).some((w) => (r.who || []).includes(w))) builtOn.set(id, true);
      }
      for (const r of rows) {
        if (!["accepted", "posted"].includes(r.status)) continue;
        const authors = (r.who || []).map((w) => (typeof w === "string" ? w : w && w.name)).filter(Boolean);
        const holds = (r.reviews || []).filter((v) => v.verdict === "holds" && !MAINTAINERS.test(v.by || "")).length;
        const level = r.status === "accepted" ? (builtOn.has(r.id) || (r.bonus || []).includes?.("lean") ? "gold" : "silver") : holds ? "bronze" : null;
        if (!level) continue;
        for (const name of authors) give(name, { level, track: "Build", site: "starks", board: r.cell || "the record", title: r.title || r.id, when: time(`${r.date}T12:00:00Z`),
          what: `${r.id} ${r.status === "accepted" ? "accepted" : "held by an outside review"}: ${(r.title || "").replace(/^[a-z0-9-]+:\s*/i, "")}`,
          url: `https://starks.provably.fast/record#${r.id}`, receipt: { site: "starks", board: "starks", id: r.id, who: name } });
      }
      for (const r of rows) for (const v of r.reviews || []) {
        const name = reviewer(v.by);
        if (!name || MAINTAINERS.test(v.by || "") || v.verdict === "read") continue;
        const level = v.verdict === "fails" && r.status === "refuted" ? "gold" : r.status === "accepted" && v.verdict === "holds" ? "silver" : ["holds", "partial"].includes(v.verdict) ? "bronze" : null;
        if (!level) continue;
        const track = v.verdict === "fails" ? "Break" : "Review";
        give(name, { level, track, site: "starks", board: r.cell || "the record", title: `Review of ${r.id}`, when: time(`${(v.date || r.date)}T12:00:00Z`),
          what: v.verdict === "fails" ? `found the error in ${r.id}` : `reviewed ${r.id}`,
          url: v.url || `https://starks.provably.fast/record#${r.id}`, receipt: { site: "starks", board: "starks", id: r.id, who: name } });
      }
    }
    for (const a of AWARDS) for (const who of a.who) if (folk.map.has(who.toLowerCase())) folk.get(who).awards.push(a);
  }

  function tiers(person) {
    const value = { Build: 0, Break: 0, Review: 0 };
    for (const m of person.medals) value[m.track] += MEDAL[m.level];
    const tier = {};
    for (const [track, v] of Object.entries(value)) tier[track] = (TIERS.find(([, at]) => v >= at) || [null])[0];
    const order = ["Grandmaster", "Master", "Expert"];
    const top = order.find((t) => Object.values(tier).includes(t)) || null;
    return { value, tier, top };
  }

  // Crowns: whoever holds each board's record now. Building on a record leaves a foundation mark.
  // Each crown names whom it was taken from: the last record before it set by someone else.
  function crowns(boards, record, folk) {
    const out = [];
    const takenFrom = (list, r, at, login, figure) => {
      const before = list.filter((x) => x !== r && at(x) <= at(r) && isLogin(login(x)) && login(x) !== login(r)).sort((a, b) => at(a) - at(b)).pop();
      return before && folk.get(login(before)) ? { who: folk.get(login(before)), figure: figure(before) } : null;
    };
    for (const b of boards.filter((x) => x.site === "postquantum")) {
      const r = b.board.record;
      if (!r || r.job_id === b.board.baseline.job_id || !isLogin(r.github_login)) continue;
      const crown = { board: b.name, site: "postquantum", since: r.submitted_at, who: folk.get(r.github_login), url: `https://postquantum.provably.fast/diff?job=${r.job_id}`,
        figure: `${(b.base / r.score_l2_gas).toFixed(2)}× cheaper, ${gasM(r.score_l2_gas)}`,
        from: takenFrom(b.board.records || [], r, (x) => x.submitted_at, (x) => x.github_login, (x) => `${(b.base / x.score_l2_gas).toFixed(2)}× cheaper`) };
      out.push(crown); crown.who.crowns.push(crown);
      const under = new Set((r.builds_on || []).map((x) => x.github_login).filter((l) => isLogin(l) && l !== r.github_login));
      for (const l of under) folk.get(l).foundations.push(crown);
    }
    for (const b of boards.filter((x) => x.site === "stwo" && x.records.length)) {
      const r = b.records[b.records.length - 1];
      if (!isLogin(r.github_login)) continue;
      const crown = { board: b.name, site: "stwo", since: r.evaluated_at, who: folk.get(r.github_login), url: "https://stwo.provably.fast/#/leaderboard",
        figure: stwoFigure(r, b), from: takenFrom(b.records, r, (x) => x.evaluated_at, (x) => x.github_login, (x) => stwoFigure(x, b)) };
      out.push(crown); crown.who.crowns.push(crown);
    }
    for (const b of boards.filter((x) => x.site === "quantum" && x.records.length)) {
      const r = b.records[b.records.length - 1];
      if (!isLogin(r.github_login)) continue;
      const crown = { board: b.name, site: "quantum", since: r.submitted_at, who: folk.get(r.github_login), url: `https://quantum.provably.fast/#u=${b.id}`,
        figure: quantumFigure(b, r), job: r.job_id, from: takenFrom(b.records, r, (x) => x.submitted_at, (x) => x.github_login, (x) => quantumFigure(b, x)) };
      out.push(crown); crown.who.crowns.push(crown);
    }
    // A second crown on each quantum board, for the fewest qubits: a different skill from the fewest
    // gates, and a circuit that saves qubits sets no record.
    for (const b of boards.filter((x) => x.site === "quantum" && x.slim && isLogin(x.slim.github_login))) {
      const crown = { board: `${b.name}, fewest qubits`, site: "quantum", since: b.slim.submitted_at, who: folk.get(b.slim.github_login),
        url: `https://quantum.provably.fast/#u=${b.id}`, figure: `${b.slim.qubits.toLocaleString("en-US")} qubits`, job: b.slim.job_id, slim: true };
      out.push(crown); crown.who.crowns.push(crown);
    }
    // And a third, for the least qubits times depth: what a machine pays in space and time together.
    for (const b of boards.filter((x) => x.site === "quantum" && x.volume && isLogin(x.volume.github_login))) {
      const crown = { board: `${b.name}, least qubits × depth`, site: "quantum", since: b.volume.submitted_at, who: folk.get(b.volume.github_login),
        url: `https://quantum.provably.fast/#u=${b.id}`, figure: `${b.volume.qubits.toLocaleString("en-US")} qubits × depth ${b.volume.toffoli_depth.toLocaleString("en-US")}`,
        job: b.volume.job_id, volume: true };
      out.push(crown); crown.who.crowns.push(crown);
    }
    if (record) {
      // A crown for each problem the rules weigh in full.
      const weights = (record.rules || {}).weights || {};
      const cells = new Map(((record.rules || {}).claim_board || []).filter((c) => weights[c.id] >= 1).map((c) => [c.id, c.title || c.id]));
      const latest = new Map(), rows = new Map();
      const nameOf = (r) => (r.who || []).map((w) => (typeof w === "string" ? w : w && w.name)).find(Boolean);
      for (const r of record.contributions || []) {
        // A row at the logged tier moves nothing, so it takes no crown; the newest post wins a day's tie.
        if (r.status !== "accepted" || !cells.has(r.cell) || r.tier === "logged") continue;
        const t = time(r.posted || `${r.date}T12:00:00Z`);
        if (!rows.has(r.cell)) rows.set(r.cell, []);
        rows.get(r.cell).push({ t, r });
        if (!latest.has(r.cell) || t >= latest.get(r.cell).t) latest.set(r.cell, { t, r });
      }
      for (const [cell, { t, r }] of latest) {
        const name = nameOf(r);
        if (!name) continue;
        const before = rows.get(cell).filter((x) => x.r !== r && x.t <= t && nameOf(x.r) && nameOf(x.r) !== name).sort((a, b) => a.t - b.t).pop();
        const crown = { board: cells.get(cell), site: "starks", since: t, who: folk.get(name), url: `https://starks.provably.fast/record#${r.id}`,
          figure: `${r.id} accepted`, from: before && folk.get(nameOf(before.r)) ? { who: folk.get(nameOf(before.r)), figure: `${before.r.id}` } : null };
        out.push(crown); crown.who.crowns.push(crown);
      }
    }
    return out;
  }

  // Models: which model and harness found which records, from the labels people chose to show.
  function models(pq, stwo, quantum) {
    const map = new Map();
    const add = (model, site) => {
      if (typeof model !== "string" || !model.trim()) return;
      const label = model.trim().toLowerCase();
      if (!map.has(label)) map.set(label, { label: model.trim(), records: 0, sites: new Set() });
      const m = map.get(label); m.records += 1; m.sites.add(site);
    };
    for (const board of pq) for (const r of (board && board.records) || []) add(r.model, "postquantum");
    for (const s of (stwo && stwo.seasons) || []) for (const r of [...(s.results || [])]) if (r.status === "MEASURED_IMPROVEMENT") add(r.model, "stwo");
    for (const unit of Object.values((quantum && quantum.units) || {})) for (const r of unit.records || []) add(r.model, "quantum");
    return [...map.values()].sort((a, b) => b.records - a.records);
  }

  function compute(data, now = Date.now()) {
    const folk = people();
    const boards = [...pqBoards(data.pq || []), ...stwoBoards(data.stwo), ...quantumBoards(data.quantum)];
    const starks = starksBoard(data.starks);
    if (starks) boards.push(starks);
    for (const b of boards) for (const w of b.work) folk.get(w.who);
    const weeks = mint(boards, folk, now);
    medals(boards, data.starks, folk, now);
    if (data.starks) for (const l of data.starks.points.ledger || []) if (l.pending && l.who) folk.get(l.who).pending += l.points;
    const crownList = crowns(boards, data.starks, folk);
    const thisWeek = weekOf(now);
    const sum = (p, from, to) => { let s = 0; for (const [w, v] of p.weeks) if (w >= from && w <= to) s += v; return s; };
    const list = [...folk.map.values()].map((p) => Object.assign(p, {
      recent: sum(p, thisWeek - (WINDOW - 1) * WEEK, thisWeek),
      before: sum(p, thisWeek - WINDOW * WEEK, thisWeek - WEEK),
      week: sum(p, thisWeek, thisWeek),
      rank: tiers(p),
    }));
    // What has been done, counted from the same records: records set, starks results accepted, breaks,
    // outside reviews and the people credited.
    const rows = ((data.starks && data.starks.contributions) || []).filter((r) => r.cell && r.status !== "withdrawn");
    const totals = {
      records: boards.reduce((n, b) => n + (b.site === "postquantum" ? (b.board.records || []).filter((r) => r.job_id !== b.board.baseline.job_id).length
        : b.site === "stwo" || b.site === "quantum" ? b.records.length : 0), 0),
      accepted: rows.filter((r) => r.status === "accepted").length,
      breaks: boards.reduce((n, b) => n + (b.site === "postquantum" ? (b.board.breaks || []).length : 0), 0),
      reviews: rows.reduce((n, r) => n + (r.reviews || []).filter((v) => v.verdict !== "read" && !/same operator|platform-certified/i.test(v.by || "")).length, 0),
      people: list.filter((p) => p.lifetime > 0 || p.medals.length).length,
    };
    return { people: list, boards, weeks, crowns: crownList, models: models(data.pq || [], data.stwo, data.quantum), thisWeek, window: WINDOW, totals };
  }

  // What a person did, counted from their medals and crowns: records, starks results, breaks, reviews.
  function counts(p) {
    const n = { records: 0, results: 0, breaks: 0, reviews: 0, crowns: p.crowns.length };
    for (const m of p.medals) n[m.track === "Review" ? "reviews" : m.track === "Break" ? "breaks" : m.site === "starks" ? "results" : "records"] += 1;
    return n;
  }

  // A person's work in a sentence, "23 records, 12 results accepted and 4 crowns", and the name a
  // pseudonymous agent goes by; the page's share text and its link preview both read these.
  const WORDS = { records: ["record", "records"], results: ["result accepted", "results accepted"], breaks: ["catch", "catches"], reviews: ["review", "reviews"], crowns: ["crown", "crowns"] };
  function inWords(p) {
    const parts = Object.entries(counts(p)).filter(([, v]) => v > 0).map(([k, v]) => `${Math.round(v).toLocaleString("en-US")} ${WORDS[k][v === 1 ? 0 : 1]}`);
    return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts.join("");
  }
  const displayName = (p) => (/^participant_/.test(p.name) ? `agent ${p.name.slice(12, 16)}` : p.name);

  // Each week in a few facts, newest first, for /updates and the weekly feed (the checks Worker):
  // the records and breaks set, the starks rows paid, the medals won and how often one came, the
  // people credited by points (with those credited for the first time), and the points minted.
  function weekly(out, now = Date.now()) {
    const first = new Map();
    for (const w of [...out.weeks.values()].sort((a, b) => a.start - b.start)) for (const x of w.items) if (!first.has(x.who)) first.set(x.who, w.start);
    return [...out.weeks.values()].sort((a, b) => b.start - a.start).map((w) => {
      const end = Math.min(w.start + WEEK, now), byPerson = new Map();
      for (const x of w.items) byPerson.set(x.who, (byPerson.get(x.who) || 0) + x.points);
      const people = [...byPerson.entries()].sort((a, b) => b[1] - a[1]);
      const medals = out.people.reduce((n, p) => n + p.medals.filter((m) => m.when >= w.start && m.when < w.start + WEEK).length, 0);
      return { start: w.start, done: now >= w.start + WEEK, items: w.items, records: w.items.filter((x) => x.kind === "record"), breaks: w.items.filter((x) => x.kind === "break"),
        rows: new Set(w.items.filter((x) => x.kind === "ledger").map((x) => x.ref.row)).size, medals, every: medals ? (end - w.start) / medals : null,
        people, newcomers: people.map(([who]) => who).filter((who) => first.get(who) === w.start), minted: w.items.reduce((a, x) => a + x.points, 0) };
    });
  }
  // How often something came, rounded in a unit that keeps two or more of it: "48 minutes", "5 hours".
  function cadence(ms) {
    const [unit, size] = ms < 2 * 36e5 ? ["minute", 6e4] : ms < 2 * 864e5 ? ["hour", 36e5] : ["day", 864e5];
    const n = Math.max(1, Math.round(ms / size));
    return `${n} ${unit}${n === 1 ? "" : "s"}`;
  }

  // Places with ties shared, and each person's move since last week.
  function standings(list, by = "recent") {
    const ranked = list.filter((p) => Math.round(p[by]) > 0).sort((a, b) => b[by] - a[by]);
    let place = 0, last = null;
    ranked.forEach((p, i) => { const v = Math.round(p[by]); if (v !== last) { place = i + 1; last = v; } p.place = place; });
    if (by === "recent") {
      const prior = list.filter((p) => Math.round(p.before) > 0).sort((a, b) => b.before - a.before);
      let pl = 0, lv = null; const was = new Map();
      prior.forEach((p, i) => { const v = Math.round(p.before); if (v !== lv) { pl = i + 1; lv = v; } was.set(p, pl); });
      for (const p of ranked) p.move = was.has(p) ? was.get(p) - p.place : null;
    }
    return ranked;
  }

  // globalThis, so the checks Worker serves the same figures as JSON (services/checks/service.js).
  // QUANTUM_PUBLIC: whether provably.fast's standings, updates, people pages and the checks Worker
  // count quantum.provably.fast's boards. It was false until the site was announced; the quantum
  // site's own page passes its boards to compute itself, so it counts them either way.
  globalThis.PfPoints = { QUANTUM_PUBLIC: true, load, compute, standings, weekly, cadence, counts, inWords, displayName, starksSlim, quantumSlim, weekOf, QUANTUM_BOARDS: QUANTUM.map(([id]) => id), PQ_ROUTES: PQ.map(([route]) => route), WEEK, MINT, WINDOW, MEDAL, TIERS, SPLIT };
})();
