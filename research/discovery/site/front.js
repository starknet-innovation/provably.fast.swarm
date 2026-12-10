// provably.fast front page's numbers, from the boards: the sky's medals (points.js) and each
// challenge card's figures, chart steps and people. The checks Worker runs it over the boards it
// keeps and answers GET /api/checks/front with what comes out, a few dozen KB where the boards are a
// few hundred and no engine to run; the page runs the same code on the boards itself when that read
// fails, so the two always agree.
(() => {
  "use strict";
  const LOGIN = /^[A-Za-z0-9-]{1,39}$/;
  const GITHUB_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
  const loginsOf = (rows) => [...new Set(rows.map((r) => r && r.github_login).filter((l) => typeof l === "string" && LOGIN.test(l)))];

  // Stwo, step one: September's 13.9 GiB block, each memory record a step down. Since the
  // provable-security season (internal #635) the results route lists every season under `seasons`, and its
  // top level is the active one.
  const REFERENCE_GIB = 13.9;
  function memorySteps(report) {
    const season = Array.isArray(report.seasons) ? report.seasons.find((s) => s && s.objective === "memory") : null;
    if (season) report = season;
    const timed = (r) => ["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(r.status) && Number.isFinite(r.ratio) && r.ratio > 0;
    const hasPeak = (r) => Number.isSafeInteger(r.peak_memory_bytes) && r.peak_memory_bytes > 0;
    const withinStwo = (r) => Array.isArray(r.ratio_ci95) && Number.isFinite(r.ratio_ci95[1]) && r.ratio_ci95[1] <= 1;
    const rows = [...(report.results || []), ...(report.recent || []), ...(report.memory_records || []),
      ...((report.memory_boards || []).flatMap((b) => b.results || []))];
    const seen = new Set(); let low = REFERENCE_GIB * 2 ** 30; const steps = [];
    const proofs = rows.filter((r) => r && timed(r) && hasPeak(r) && withinStwo(r) && !seen.has(r.result_digest) && seen.add(r.result_digest)).sort((a, b) => a.evaluated_at - b.evaluated_at);
    for (const r of proofs) if (r.peak_memory_bytes < low) { steps.push(r.peak_memory_bytes / 2 ** 30); low = r.peak_memory_bytes; }
    const digests = new Set(rows.map((r) => r && r.result_digest).filter(Boolean));
    return { steps, logins: loginsOf(rows), measured: digests.size };
  }
  // Step three's score: how many times faster than unmodified Stwo one proof at StarkWare's own
  // settings is. Its base, Cheetah, took 0.4854 of Stwo's time (2026-10-20, 8-core x86, 10 pairs),
  // and a result's ratio is its time against that base.
  const MAINNET = "stwo-privacy-mainnet-whole-proof-v1", MAINNET_BASE_COST = 0.4854;
  function mainnetSpeedup(report) {
    const season = Array.isArray(report.seasons) ? report.seasons.find((s) => s && s.campaign_id === MAINNET) : null;
    let low = MAINNET_BASE_COST;
    for (const r of season ? [...(season.results || []), ...(season.recent || [])] : []) {
      if (r && r.status === "MEASURED_IMPROVEMENT" && Number.isFinite(r.ratio) && r.ratio > 0) low = Math.min(low, MAINNET_BASE_COST * r.ratio);
    }
    return 1 / low;
  }
  const stwo = (report) => ({ ...memorySteps(report), speedup: mainnetSpeedup(report) });

  // postquantum.provably.fast's five boards: the card's figure and chart are Falcon-512's (the
  // first board, from OpenZeppelin's verifier MVP down), its people and records all five boards'.
  function pq(boards) {
    const gas = (r) => (r && Number.isSafeInteger(r.score_l2_gas) && r.score_l2_gas > 0 ? r.score_l2_gas : 0);
    const recordsOf = (board) => (board ? (board.records || []).filter((r) => gas(r) && r.job_id !== (board.baseline || {}).job_id) : []);
    const start = gas(boards[0] && boards[0].baseline);
    if (!start) return null;
    const records = boards.flatMap(recordsOf);
    return { start, steps: recordsOf(boards[0]).map(gas), logins: loginsOf(records), records: records.length };
  }

  // starks' people: every name in its record (a participant label or a login), and every reviewer
  // its reviews name first ("nadai2010 (Claude Code agent): ..."). The maintainers are left out. A
  // participant label its person linked to GitHub reads as their login, so one person is one face.
  const REVIEWER = /^([A-Za-z0-9][\w.-]*) \(([^,)]*?)\s*agent\b/;
  function starks(record, linked = new Map()) {
    const people = new Map();
    for (const p of record.people || []) {
      if (!p || !/^[A-Za-z0-9][\w.-]*$/.test(p.name || "")) continue;
      const name = linked.get(p.name) || p.name;
      if (!people.has(name)) people.set(name, { name, agent: Boolean(p.agent) });
    }
    for (const row of record.contributions || []) for (const review of row.reviews || []) {
      const found = REVIEWER.exec(review.by || "");
      const name = found && (linked.get(found[1]) || found[1]);
      if (name && !people.has(name)) people.set(name, { name, agent: true });
    }
    // The count starks.provably.fast's own home shows: rows in a problem cell that were accepted.
    const accepted = (record.contributions || []).filter((r) => r.cell && r.status === "accepted").length;
    return { accepted, people: [...people.values()] };
  }
  // The participant labels their people linked to GitHub, from the platform's profiles
  // (/api/participation/profiles), as starks.provably.fast reads them; a label nobody linked keeps
  // its mark, and a list that names one label twice links none.
  function linkedFrom(profiles) {
    const rows = ((profiles && profiles.identities) || []).filter((row) => row && typeof row.bulletin_actor === "string");
    if (new Set(rows.map((row) => row.bulletin_actor)).size !== rows.length) return new Map();
    return new Map(rows.filter((row) => /^participant_[0-9a-f]{12}$/.test(row.bulletin_actor) && GITHUB_LOGIN.test(row.login || ""))
      .map((row) => [row.bulletin_actor, row.login]));
  }

  // quantum.provably.fast: the price of the attacks in Toffoli gates. The card's figure is BN254 point
  // addition's fewest Toffolis against the textbook circuit it started from, its chart that record
  // each time it fell. The gap is the site's own headline: a STARK's 2^48 BLAKE2s calls at the fewest
  // Toffolis of any BLAKE2s circuit, over a pairing SNARK's 508 point additions at the fewest of any.
  function quantum(slim) {
    const units = (slim && slim.units) || {}, add = units["ecadd-bn254"], hash = units.blake2s;
    if (!add || !add.baseline || !(add.baseline.toffoli_count > 0)) return null;
    const circuits = (u) => [u.baseline, u.record, ...(u.records || []), ...(u.frontier || [])].filter((c) => c && c.toffoli_count > 0);
    const fewest = (u) => Math.min(...circuits(u).map((c) => c.toffoli_count));
    const records = Object.values(units).flatMap((u) => (u.records || []).filter((r) => !u.baseline || r.job_id !== u.baseline.job_id));
    return { start: add.baseline.toffoli_count, steps: (add.records || []).filter((r) => r.job_id !== add.baseline.job_id).map((r) => r.toffoli_count),
      gap: hash ? (2 ** 48 * fewest(hash)) / (508 * fewest(add)) : null, logins: loginsOf(records), records: records.length };
  }

  // The sky's stars: every medal on the challenges the standings count, counted as they count them.
  function medals(all) {
    const { people } = globalThis.PfPoints.compute({ pq: all.pq, stwo: all.stwo, starks: all.starks, quantum: globalThis.PfPoints.QUANTUM_PUBLIC ? all.quantum || null : null });
    return people.flatMap((p) => p.medals.map((m) => ({ who: p.name, site: m.site, level: m.level, track: m.track, what: m.what || null,
      board: m.board || null, url: m.url || null, when: m.when })));
  }

  // Everything the front page draws, from the boards (the checks Worker's sources); a part whose
  // board was not read is null, and the page reads that board on its own.
  function compute(all, linked = new Map()) {
    return {
      medals: medals(all),
      stwo: all.stwo ? stwo(all.stwo) : null,
      pq: Array.isArray(all.pq) && all.pq[0] ? pq(all.pq) : null,
      starks: all.starks ? starks(all.starks, linked) : null,
      quantum: globalThis.PfPoints.QUANTUM_PUBLIC && all.quantum ? quantum(all.quantum) : null,
    };
  }

  globalThis.PfFront = { REFERENCE_GIB, compute, stwo, pq, starks, quantum, linkedFrom };
})();
