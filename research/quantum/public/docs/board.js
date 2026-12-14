// quantum.provably.fast's page. Three things, in the order a reader asks for them: the claim (how
// far the curves have fallen against the hash, and where that number comes from), the frontier (one row per circuit, its
// record against its starting circuit; a row opens to its chart), and under it the advances (who
// cut which circuit, by how much). The counting follows ecdsa.fail's. Static: nothing moves but
// what a click opens.
(() => {
  "use strict";
  const { $, el, json, fmt, short, pct, day, when, ORDER, SHORT, USED, usersOf, who, face, mark, chip, tools, made, marksOf } = window.Q;
  // Published figures for one point addition at this size, for the point-addition board only.
  // Roetteler, Naehrig, Svore and Lauter (2017), their controlled point addition on an n-bit prime
  // curve: at most 9n + 2 ceil(log2 n) + 10 qubits and roughly 224 n^2 log2 n + 2045 n^2 Toffolis,
  // at n = 254. Google's circuit (Babbush et al., 2026, secp256k1) as ecdsa.fail's README states it:
  // 2.1 million Toffolis on 1,425 qubits. ecdsa.fail's own running record is left off: another
  // curve, another score (qubits times Toffolis), and checks that accept a circuit once one draw of
  // its test inputs passes.
  const PAPER_ADD = { name: "Roetteler et al. 2017", t: (224 * Math.log2(254) + 2045) * 254 ** 2, q: 9 * 254 + 2 * Math.ceil(Math.log2(254)) + 10 };
  const REFERENCE = [{ name: "Google, per ecdsa.fail", t: 2_100_000, q: 1_425 }];
  // The same jobs as Qualtran 0.7.0 (Google Quantum AI's library) builds them, counted with its own
  // QECGatesCost: Toffolis, ANDs and controlled swaps, one Toffoli each. Multiplication: its
  // out-of-place Montgomery multiplier at the fewest bits it accepts for the prime (255 and 382) and
  // the window with the fewest gates (5 and 2), qubits from its symbolic count. Inversion: its
  // Kaliski inverse at 254 and 381 bits.
  const QUALTRAN = { "modmul-bn254": { t: 145_706, q: 1_021 }, "modmul-bls12-381": { t: 366_146, q: 1_529 },
    "modinv-bn254": { t: 1_679_701, q: 2_548 }, "modinv-bls12-381": { t: 3_777_614, q: 3_818 } };
  const state = { units: null, board: null, view: "time", all: false, feed: "advances", whole: new Set(),
    range: "order", scale: "log", every: false, zoom: new Map(),
    sort: "sent", runs: new Set(), family: true, aiWeek: null };

  const unitOf = (name) => state.units.units[name];
  const entryOf = (name) => (state.board && state.board.units ? state.board.units[name] : null) || null;
  const isHash = (unit) => unit.rank[0] === "toffoli_depth";

  // The advances of a circuit, in the order they were scored: every circuit that moved its Pareto
  // frontier down or left when it landed (see moves). A circuit that did both counts by its down
  // move. The first accepted circuit is the starting circuit and is not an advance.
  function advances(name) {
    const entry = entryOf(name), moved = moves(name), hash = isHash(unitOf(name));
    const key = hash ? "toffoli_depth" : "toffoli_count";
    return ((entry && entry.frontier) || []).filter((p) => { const m = moved.get(p.job_id); return m && (m.down || m.left); })
      .sort((x, y) => x.finished_at - y.finished_at).map((p) => {
        const m = moved.get(p.job_id);
        return m.down ? { name, point: p, before: m.down.from, after: p[key], cut: m.down.cut, measure: hash ? "Toffoli depth" : "Toffolis" }
          : { name, point: p, before: m.left.from, after: p.qubits, cut: m.left.cut, measure: "qubits" };
      });
  }

  // The billboard: how many more gates a STARK's hash takes than a pairing SNARK's curve, each side
  // priced by this board's own circuits (sources under #sources).
  // Curve: Shor's algorithm iterates a controlled point addition 2n times on an n-bit curve
  // (Roetteler, Naehrig, Svore and Lauter, 2017), each priced at the fewest Toffolis of any point
  // addition here. The board's circuit has no control, so the real count is higher. Until that
  // board has a circuit, the same paper's upper bound stands in: (448 log2 n + 4090) n^3.
  // STARK: a t-call quantum attacker forges with probability about t^2 / 2^s + t^3 / 2^d (Chiesa,
  // Manohar and Spooner 2019, Theorem 3), so it needs about the smaller of 2^(s/2) and 2^(d/3) hash
  // calls; s is Stwo's default soundness, d BLAKE2s's digest. Each call is priced at the fewest
  // Toffolis of any BLAKE2s circuit here. A hash record lowers that price and never the calls.
  const CURVE_BITS = 254, DIGEST_BITS = 256, SOUNDNESS_BITS = 96, HIGHER_BITS = 128, NEWEST_CURVE_GATES = 70e6;
  const curveGates = (bits) => (448 * Math.log2(bits) + 4090) * bits ** 3;
  const CURVE_GATES = curveGates(CURVE_BITS);
  const calls = (soundness) => 2 ** Math.min(soundness / 2, DIGEST_BITS / 3);
  // On a real machine: the model of Microsoft's resource estimator (the open-source QDK) at its
  // defaults: superconducting qubits with 50 ns gates, 100 ns measurements and 10^-3 errors, the
  // surface code, an error budget of 10^-3, half of it for logical errors. For q logical qubits and
  // n Toffolis: the layout takes 2q + ceil(sqrt(8q)) + 1 logical qubits; each Toffoli is three
  // logical cycles; the code distance d is the least odd d with layout x cycles x 0.03 x
  // 0.1^((d+1)/2) at most 5e-4; a cycle takes (4 x 50 + 2 x 100) ns x d; each logical qubit is 2d^2
  // physical ones. Magic-state factories are left out (a few percent at these sizes), so the qubits
  // are a floor. Checked against the estimator itself, whose runtime stops counting past 584 years.
  const machine = (q, n) => {
    const layout = 2 * q + Math.ceil(Math.sqrt(8 * q)) + 1, cycles = 3 * n;
    let d = 3;
    while (layout * cycles * 0.03 * 0.1 ** ((d + 1) / 2) > 5e-4) d += 2;
    return { seconds: cycles * 400e-9 * d, qubits: layout * 2 * d * d };
  };
  // The whole attack each board prices: Shor's 508 point additions for the curve, a STARK's 2^48
  // hash calls for each hash. One after another, with no control or verifier: a floor.
  const ATTACK = { "ecadd-bn254": 2 * CURVE_BITS, blake2s: calls(SOUNDNESS_BITS), "poseidon2-m31": calls(SOUNDNESS_BITS) };
  const attackOn = (name, p) => machine(p.qubits, ATTACK[name] * p.toffoli_count);
  const REAL_MACHINE = "Microsoft's resource estimator at its defaults: superconducting qubits, 1-in-1,000 errors, the surface code. The SNARK: 508 point additions. The STARK: 2^48 BLAKE2s calls. Each runs one after another at its board's cheapest circuit. Control, the verifier and magic-state factories are left out, so these are floors. Microsoft's newer estimator, with magic-state cultivation, gives the SNARK the same qubits and an eighth less time. Babbush et al. (2026), with their own circuits, estimate minutes for a 256-bit curve. Not a forecast.";
  const NAMES = [[1e33, "decillion"], [1e30, "nonillion"], [1e27, "octillion"], [1e24, "septillion"], [1e21, "sextillion"], [1e18, "quintillion"],
    [1e15, "quadrillion"], [1e12, "trillion"], [1e9, "billion"], [1e6, "million"]];
  const named = (n) => { const [size, word] = NAMES.find(([at]) => n >= at) || [1, ""]; const v = n / size; return `${v >= 10 ? v.toFixed(0) : v.toFixed(1)} ${word}`.trim(); };
  // A curve's cut since its starting circuit, as a multiple: a share stops at 100%, a multiple keeps
  // growing, and 90% and 92% hide that one is 10x and the other 12.5x.
  const times = (ratio) => `${ratio >= 100 ? fmt(Math.round(ratio)) : ratio >= 10 ? ratio.toFixed(1) : ratio.toFixed(2)}×`;
  const callsText = () => `${named(calls(SOUNDNESS_BITS))} calls`;
  // Three leading digits, then zeros: 133,000,000.
  const whole = (n) => { const digits = Math.floor(Math.log10(n)) + 1; const head = Math.floor(n / 10 ** (digits - 3)); return BigInt(head) * 10n ** BigInt(digits - 3); };
  // A number of seconds in the largest unit that reads well, to about three figures.
  const figures = (n) => (n >= 100 ? Number(n.toPrecision(3)).toLocaleString("en-US") : n >= 10 ? n.toFixed(0) : n.toFixed(1));
  const span = (seconds) => {
    const [size, unit] = [[31_557_600e9, "billion years"], [31_557_600e6, "million years"], [31_557_600, "years"], [86_400, "days"], [3_600, "hours"], [60, "minutes"], [1, "seconds"]].find(([at]) => seconds >= at) || [1, "seconds"];
    return `${figures(seconds / size)} ${unit}`;
  };
  // The fewest Toffolis of any circuit accepted on a board, now or as of a moment. Before the live
  // board is read, the one the page was built with (fewest) stands in.
  const cheapest = (name, by) => {
    const e = entryOf(name) || {};
    return [e.baseline, e.record, e.fewest, ...(e.frontier || [])].filter((p) => p && !p.broken_by && typeof p.toffoli_count === "number" && (by === undefined || p.finished_at <= by))
      .sort((a, b) => a.toffoli_count - b.toffoli_count || a.finished_at - b.finished_at)[0] || null;
  };
  const topText = (ratio) => (ratio >= 1e6 ? `${named(ratio)}×` : `${whole(ratio).toLocaleString("en-US")}×`);
  // The same number in words for the hero and its chart, where "times" reads plainer than ×.
  const inWords = (ratio) => (ratio >= 1e6 ? named(ratio) : whole(ratio).toLocaleString("en-US"));
  function claim() {
    const hash = entryOf("blake2s");
    if (!hash || !hash.baseline) return;
    // An attacker counts gates, so the call is priced at the fewest Toffolis of any accepted BLAKE2s
    // circuit. The board's record is ranked on depth and may spend more gates to get it.
    const setter = cheapest("blake2s"), adder = cheapest("ecadd-bn254");
    const perCall = setter.toffoli_count, starkGates = calls(SOUNDNESS_BITS) * perCall;
    const curve = adder ? 2 * CURVE_BITS * adder.toffoli_count : CURVE_GATES;
    // Every time shown is a ratio of gate counts with the curve's attack set to one second.
    const ratio = starkGates / curve;
    $("claim-ratio").textContent = inWords(ratio);
    $("claim-ratio-tip").dataset.tip = `Gates to break each, counted in Toffolis at the cheapest circuit on each board. The STARK: 2^48 BLAKE2s calls × ${fmt(perCall)} = ${named(starkGates)}. `
      + `The SNARK: 508 point additions, as Shor's algorithm needs on BN254, × ${adder ? fmt(adder.toffoli_count) : "the 2017 bound"} = ${named(curve)}. ${named(starkGates)} ÷ ${named(curve)} = ${inWords(ratio)}.`;
    // Both attacks on a real machine (see machine): the curve at the cheapest point addition, the
    // STARK at the cheapest BLAKE2s circuit, one step after another; the STARK's is a floor.
    const curveReal = machine(adder ? adder.qubits : PAPER_ADD.q, curve), starkReal = attackOn("blake2s", setter);
    $("claim-time").replaceChildren("On a real quantum computer, a SNARK falls in ", el("b", {}, span(curveReal.seconds)),
      ". The bunker holds for ", el("b", {}, span(starkReal.seconds)), ".");
    $("claim-time-tip").dataset.tip = `${REAL_MACHINE} The SNARK attack needs at least ${named(curveReal.qubits)} physical qubits, the STARK attack ${named(starkReal.qubits)}.`;
    // The same clock for the three cases the method note names.
    $("claim-double").textContent = span(curveGates(2 * CURVE_BITS) / CURVE_GATES);
    $("claim-per-add").textContent = adder ? fmt(adder.toffoli_count) : "none yet";
    $("claim-bound").textContent = `${whole(starkGates / CURVE_GATES).toLocaleString("en-US")}×`;
    $("claim-newest").textContent = span(starkGates / NEWEST_CURVE_GATES);
    $("claim-newest-gap").textContent = named(starkGates / NEWEST_CURVE_GATES);
    $("claim-higher").textContent = span(ratio * calls(HIGHER_BITS) / calls(SOUNDNESS_BITS));
    $("claim-per-call").textContent = fmt(perCall);
  }

  // The biggest planned machine on IBM's roadmap (ibm.com/roadmaps/quantum): Blue Jay, 2,000 qubits
  // running 1 billion gates, in 2033 or later.
  const PLAN_GATES = 1e9;
  // The tower's axis: 10^7.6 to 10^19.4 gates on a log scale, as a percentage from the bottom.
  const towerAt = (n) => ((Math.log10(n) - 7.6) / 11.8) * 100;
  // "8 billion", not "8.0 billion": a headline reads plainer without the zero.
  const plain = (words) => words.replace(/\.0( |$)/, "$1");
  // 8e18 as "8 billion billion": a billion, a billion times over, reads plainer than "quintillion".
  const billions = (n) => { const v = n / 1e18; return `${v >= 10 ? fmt(v) : plain(v.toFixed(1))} billion billion`; };
  /* How far away is the attack: a tower of gates. A line for IBM's biggest planned machine, the
     SNARK attack beside it, the STARK attack far above, and the lit rail from the SNARK to the
     STARK: the number at the top of the page, so the page has one gap, not two. */
  function reach() {
    const setter = cheapest("blake2s"), adder = cheapest("ecadd-bn254");
    if (!setter) return;
    const stark = calls(SOUNDNESS_BITS) * setter.toffoli_count, snark = adder ? 2 * CURVE_BITS * adder.toffoli_count : CURVE_GATES;
    const at = (n) => `${towerAt(n).toFixed(2)}%`;
    $("reach-plan").style.setProperty("--at", at(PLAN_GATES));
    $("reach-snark").style.setProperty("--at", at(snark));
    $("reach-stark").style.setProperty("--at", at(stark));
    $("reach-pet").style.setProperty("--at", at(stark));
    $("reach-glow").style.cssText = `bottom: ${at(snark)}; top: ${(100 - towerAt(stark)).toFixed(2)}%`;
    $("reach-gap").style.setProperty("--at", `${((towerAt(snark) + towerAt(stark)) / 2).toFixed(2)}%`);
    $("reach-notches").replaceChildren(...[1e12, 1e15, 1e18].map((n) => el("i", { style: `bottom: ${at(n)}` })));
    const beyond = inWords(stark / snark);
    $("reach-x").textContent = `${beyond} times more`;
    $("reach-gap-x").textContent = `${beyond} times`;
    $("reach-snark-n").textContent = plain(named(snark));
    $("reach-stark-n").textContent = billions(stark);
    $("reach-plot").setAttribute("aria-label", `IBM's biggest planned quantum computer runs 1 billion gates. Breaking a SNARK takes at least ${plain(named(snark))}, `
      + `close to that line. Breaking a STARK takes at least ${billions(stark)}, ${beyond} times more than a SNARK.`);
  }

  // The page says it is reading until the board is read: "no advance yet" only once it is true.
  const NO_ADVANCE = "No advance yet. The first circuit that moves a frontier lands here, under its maker's name.";
  /* The log: one compact table of advances, or of every circuit sent, newest first. */
  function feed() {
    const list = ORDER.flatMap(advances).sort((a, b) => b.point.finished_at - a.point.finished_at);
    const sent = ORDER.flatMap((name) => {
      const entry = entryOf(name), baseId = entry && entry.baseline && entry.baseline.job_id, moved = moves(name);
      return ((entry && entry.frontier) || []).filter((p) => p.job_id !== baseId).map((p) => ({ name, point: p, move: moved.get(p.job_id) || {} }));
    }).sort((a, b) => b.point.finished_at - a.point.finished_at);
    $("feed-views").hidden = !sent.length;
    for (const b of $("feed-views").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.feed === state.feed));
    $("feed-views").querySelector('[data-feed="all"]').textContent = `Every circuit (${sent.length})`;
    $("feed-views").querySelector('[data-feed="advances"]').textContent = `Advances (${list.length})`;
    const everyone = new Set(sent.map(({ point }) => who(point)));
    $("feed-views").querySelector('[data-feed="people"]').textContent = `People (${everyone.size})`;
    if (state.feed === "models") return models(sent);
    const paid = state.points ? state.points.people.filter((p) => Math.round(p.week) > 0).sort((a, b) => b.week - a.week) : [];
    $("week-points").hidden = !paid.length;
    if (paid.length) $("week-points").replaceChildren("This week's 1,000 points: ",
      ...paid.slice(0, 5).flatMap((p, i) => [i ? " · " : "", el("b", {}, p.name), ` ${fmt(Math.round(p.week))}`]),
      `. New 1,000 in ${lasted(globalThis.PfPoints.weekOf(Date.now()) + globalThis.PfPoints.WEEK - Date.now())}. `,
      el("a", { class: "qx-link", href: "https://provably.fast/standings" }, "Standings"));
    const tip = (label, text) => el("button", { type: "button", class: "q-tip", "aria-label": label, "data-tip": text }, "i");
    const head = (...cells) => $("feed-head").replaceChildren(el("tr", {}, ...cells.map(([text, num, extra]) => el("th", { scope: "col", class: num ? "is-num" : "" }, text, extra || null))));
    $("feed-table").hidden = !sent.length; $("feed-empty").hidden = sent.length > 0; if (!sent.length) $("feed-empty").textContent = NO_ADVANCE;
    if (state.feed === "people") {
      // One row a person: what they sent, how much of it moved a frontier, and what they hold now.
      const table = new Map();
      for (const { name, point: p, move: m } of sent) {
        const row = table.get(who(p)) || { point: p, advances: 0, tools: new Set(), last: 0 };
        row.last = Math.max(row.last, p.finished_at);
        if (m.down || m.left) row.advances += 1;
        for (const label of tools(p)) row.tools.add(label);
        table.set(who(p), row);
      }
      for (const [login, row] of table) {
        const p = person(login);
        row.crowns = p ? p.crowns.length : 0; row.week = p ? Math.round(p.week) : 0;
        row.firsts = [...(state.firsts ? state.firsts.values() : [])].filter((f) => who(f.point) === login);
        row.medals = ["gold", "silver", "bronze"].map((level) => [level, p ? p.medals.filter((m) => m.level === level).length : 0]).filter(([, n]) => n > 0);
      }
      const rows = [...table.entries()].sort((x, y) => y[1].week - x[1].week || y[1].crowns - x[1].crowns || y[1].advances - x[1].advances || y[1].last - x[1].last);
      const shown = state.all ? rows : rows.slice(0, 10);
      head(["Who"], ["Points this week", true, tip("How points work", "Each week 1,000 points are split across the boards and paid to that week's advances, by the share each cut.")],
        ["Crowns", true, tip("What a crown is", "One for each board whose record they hold now.")],
        ["Medals", true, tip("What a medal is", "Their best record on a board each week earns one: bronze, silver once it passes a risk review, gold once it stands a week.")],
        ["Firsts", true, tip("What a first is", "The first circuit under a round number on a board, like 1M Toffolis.")],
        ["Advances", true]);
      $("feed").replaceChildren(...shown.map(([login, row]) => el("tr", {},
        el("td", {}, el("span", { class: "qx-log-who" }, face(row.point, 26, row.crowns > 0),
          row.point.github_login ? el("a", { class: "qx-link", href: `https://provably.fast/you?login=${encodeURIComponent(login)}`, title: "Their points, medals and crowns on provably.fast" }, el("b", {}, login)) : el("b", {}, login),
          ...[...row.tools].slice(0, 3).map(chip), row.tools.size > 3 ? el("small", { title: [...row.tools].slice(3).join(", ") }, `+${row.tools.size - 3}`) : null)),
        el("td", { class: "is-num" }, row.week ? el("b", {}, fmt(row.week)) : el("i", {}, "none")),
        el("td", { class: "is-num" }, row.crowns ? el("b", {}, String(row.crowns)) : el("i", {}, "none")),
        el("td", { class: "is-num" }, row.medals.length ? el("span", { class: "qx-medals" }, ...row.medals.map(([level, n]) =>
          el("span", { style: `--c:${{ gold: "#f0bf00", silver: "#c3c7cf", bronze: "#c98a4b" }[level]}`, title: `${n} ${level}` }, String(n)))) : el("i", {}, "none")),
        el("td", { class: "is-num" }, row.firsts.length ? el("b", { title: row.firsts.map((f) => `${SHORT[f.name]} under ${round125(f.under)}`).join(", ") }, String(row.firsts.length)) : el("i", {}, "none")),
        el("td", { class: "is-num" }, String(row.advances)))));
      $("feed-more").hidden = state.all || rows.length <= 10;
      $("feed-more").textContent = `Show all ${rows.length}`;
      return;
    }
    const listed = state.feed === "all" ? sent : sent.filter(({ move }) => move.down || move.left);
    // Sorted by a move, the largest share first; by time, a person's circuits in a row on one board
    // fold into the newest of them, with a count that opens the rest.
    const share = (m, side) => (m[side] ? m[side].cut : -1);
    const byMove = state.sort === "left" || state.sort === "down";
    const rows = byMove ? [...listed].sort((a, b) => share(b.move, state.sort) - share(a.move, state.sort) || b.point.finished_at - a.point.finished_at)
      : listed.reduce((runs, row) => {
        const last = runs.at(-1);
        if (last && last.name === row.name && who(last.point) === who(row.point)) last.rest.push(row); else runs.push({ ...row, rest: [] });
        return runs;
      }, []);
    const shown = state.all ? rows : rows.slice(0, 10);
    const sorter = (key, label) => { const b = el("button", { type: "button", class: "qx-sort", "aria-pressed": String(state.sort === key), title: state.sort === key ? "Sorted by this" : "Sort by this" }, label, el("span", { "aria-hidden": "true" }, state.sort === key ? " ↓" : " ↕"));
      b.addEventListener("click", () => { state.sort = key; state.all = false; feed(); }); return b; };
    head(["Who"], ["Circuit"],
      [sorter("left", "Left move"), true, tip("What a left move is", "Qubits saved against the best earlier circuit with no more gates.")],
      [sorter("down", "Down move"), true, tip("What a down move is", "Gates saved against the best earlier circuit with no more qubits. For a hash, Toffoli depth.")],
      ["Numbers", true], [sorter("sent", "Sent (UTC)"), true], [el("span", { class: "sr-only" }, "Links")]);
    const moveCell = (v, arrow, unitLabel) => el("td", { class: "is-num" }, v ? el("b", {}, `${arrow} ${fmt(v.by)} ${unitLabel}`, el("small", {}, ` ${pct(v.cut)}`)) : el("i", {}, "none"));
    const line = ({ name, point: p, move: m, rest }, inner) => {
      const hash = isHash(unitOf(name)), more = rest && rest.length;
      const run = more ? el("button", { type: "button", class: "qx-run", "aria-expanded": String(state.runs.has(p.job_id)), title: `${more + 1} circuits in a row by ${who(p)} on this board` }, `${more + 1} in a row`) : null;
      if (run) run.addEventListener("click", () => { if (state.runs.has(p.job_id)) state.runs.delete(p.job_id); else state.runs.add(p.job_id); feed(); });
      return el("tr", { class: inner ? "is-inner" : "" },
        el("td", {}, inner ? null : el("span", { class: "qx-log-who" }, face(p, 26), el("b", {}, who(p)), el("span", { class: "qx-marks" }, ...marksOf(p)))),
        el("td", {}, inner ? null : el("a", { class: "qx-log-unit", href: `#u=${name}` }, SHORT[name]), tagOf(m), firstTag(p), offTag(name, p), run),
        moveCell(m.left, "←", "Q"), moveCell(m.down, "↓", hash ? "depth" : "T"),
        el("td", { class: "is-num is-code" }, hash ? `depth ${fmt(p.toffoli_depth)} × ${fmt(p.qubits)} Q` : `${fmt(p.toffoli_count)} T × ${fmt(p.qubits)} Q`),
        el("td", { class: "is-num" }, when(p.finished_at)),
        el("td", { class: "is-links" }, el("a", { class: "qx-link", href: `circuit?job=${p.job_id}` }, "What changed")));
    };
    $("feed").replaceChildren(...shown.flatMap((row) => [line(row, false), ...(row.rest && state.runs.has(row.point.job_id) ? row.rest.map((r) => line(r, true)) : [])]));
    $("feed-more").hidden = state.all || rows.length <= 10;
    $("feed-more").textContent = `Show all ${rows.length}`;
  }
  // By model: who did the cutting, as entrants report it. Each advance's cut counts in log terms
  // (halving twice is twice halving once), summed by the model that made it, across every board.
  const FAMILIES = [[/claude|fable|mythos|opus|sonnet|haiku/i, "Claude"], [/gpt|openai|codex|^o[134]\b/i, "GPT"], [/deepseek/i, "DeepSeek"], [/gemini/i, "Gemini"],
    [/glm/i, "GLM"], [/kimi/i, "Kimi"], [/grok/i, "Grok"], [/qwen/i, "Qwen"], [/mistral/i, "Mistral"], [/llama/i, "Llama"], [/minimax/i, "MiniMax"]];
  function models(sent) {
    const label = (p) => {
      const model = (p.model || "").split(/\s*\+\s*|\s*,\s*/)[0].trim();
      if (!model) return "Not reported";
      const name = tools({ model })[0] || model;
      return state.family ? (FAMILIES.find(([pattern]) => pattern.test(name)) || [null, name.split(/[\s-]/)[0]])[1] : name;
    };
    const crowned = new Map((state.points ? state.points.crowns : []).map((c) => [c.job, c]));
    const table = new Map();
    let total = 0;
    for (const { point: p, move: m } of sent) {
      const gain = [m.down, m.left].reduce((sum, v) => sum + (v ? -Math.log(1 - Math.min(v.cut, 99.9999) / 100) : 0), 0);
      const row = table.get(label(p)) || { gain: 0, advances: 0, crowns: 0, people: new Set() };
      row.gain += gain; total += gain;
      if (m.down || m.left) row.advances += 1;
      if (crowned.has(p.job_id)) row.crowns += 1;
      row.people.add(who(p));
      table.set(label(p), row);
    }
    const rows = [...table].sort((a, b) => b[1].gain - a[1].gain || b[1].advances - a[1].advances);
    const tip = (text) => el("button", { type: "button", class: "q-tip", "aria-label": "How this is counted", "data-tip": text }, "i");
    const pick = el("span", { class: "q-toggle is-small", role: "group", "aria-label": "Group by" },
      ...[[true, "Family"], [false, "Model"]].map(([value, text]) => { const b = el("button", { type: "button", "aria-pressed": String(state.family === value) }, text); b.addEventListener("click", () => { state.family = value; feed(); }); return b; }));
    $("feed-table").hidden = !sent.length; $("feed-empty").hidden = sent.length > 0; if (!sent.length) $("feed-empty").textContent = NO_ADVANCE;
    $("feed-head").replaceChildren(el("tr", {}, el("th", { scope: "col" }, pick),
      el("th", { scope: "col" }, "Share of every cut", tip("As entrants report their model. Each advance's cut counts in log terms, so halving twice counts twice halving once, summed across the boards.")),
      el("th", { scope: "col", class: "is-num" }, "Advances"), el("th", { scope: "col", class: "is-num" }, "Crowns"), el("th", { scope: "col", class: "is-num" }, "People")));
    $("feed").replaceChildren(...rows.map(([name, row]) => { const part = total ? (100 * row.gain) / total : 0; return el("tr", {},
      el("td", {}, el("span", { class: "qx-log-who" }, name === "Not reported" ? el("i", {}, name) : chip(name))),
      el("td", {}, el("span", { class: "qx-share" }, el("i", { style: `--w:${part.toFixed(2)}%` }), el("b", {}, part >= 10 ? `${part.toFixed(0)}%` : `${part.toFixed(1)}%`))),
      el("td", { class: "is-num" }, fmt(row.advances)), el("td", { class: "is-num" }, row.crowns ? el("b", {}, String(row.crowns)) : el("i", {}, "none")),
      el("td", { class: "is-num" }, String(row.people.size))); }));
    $("feed-more").hidden = true;
  }
  // The Pareto reading of a board: qubits against the ranked measure. Each accepted circuit is set
  // against the ones before it. A down move cuts the measure at no more qubits; a left move cuts
  // qubits at no more of the measure. A circuit that beats every earlier one on an axis is set
  // against the best before it on that axis. Pareto: no accepted circuit beats it on both.
  // A span of time in its two largest units: "3 h 12 min", "2 d 5 h".
  const lasted = (ms) => { const m = Math.max(0, Math.floor(ms / 6e4)), d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m % 60} min` : `${m} min`; };
  // Barriers: the round numbers (one digit and zeros: 900K, 1M, 2M) on a board's ranked measure. The
  // first circuit under one keeps that mark, and a circuit that crosses several keeps the lowest.
  const round125 = (v) => (v >= 1e6 ? `${v / 1e6}M` : v >= 1e3 ? `${v / 1e3}K` : fmt(v));
  function barriers(name) {
    const unit = unitOf(name), entry = entryOf(name), key = isHash(unit) ? "toffoli_depth" : "toffoli_count";
    const base = entry && entry.baseline, out = { firsts: [], next: null, toGo: 0 };
    if (!base || typeof base[key] !== "number") return out;
    // The marks v with lo < v <= hi.
    const marks = (lo, hi) => { const list = []; for (let e = Math.floor(Math.log10(Math.max(1, lo))); e <= Math.ceil(Math.log10(Math.max(1, hi))); e += 1) for (let m = 1; m <= 9; m += 1) { const v = m * 10 ** e; if (v > lo && v <= hi) list.push(v); } return list; };
    let best = base[key];
    const sent = (entry.frontier || []).filter((p) => p.job_id !== base.job_id && typeof p[key] === "number" && typeof p.finished_at === "number").sort((a, b) => a.finished_at - b.finished_at);
    for (const p of sent) if (p[key] < best) { const crossed = marks(p[key], best); if (crossed.length) out.firsts.push({ under: Math.min(...crossed), point: p, name }); best = p[key]; }
    const below = marks(best / 10, best - 1);
    out.next = below.length ? Math.max(...below) : null; out.toGo = out.next === null ? 0 : best - out.next + 1;
    return out;
  }
  const firstTag = (p) => { const f = state.firsts && state.firsts.get(p.job_id); return f ? el("span", { class: "qx-tag is-first", title: `The first circuit under ${fmt(f.under)} on this board.` }, `First under ${round125(f.under)}`) : null; };
  // Reigns: each stretch one person held a board's record. The week counts the ones that began in it.
  function reigns(name) {
    const entry = entryOf(name), base = entry && entry.baseline;
    const records = ((entry && entry.records) || []).filter((r) => (!base || r.job_id !== base.job_id) && typeof r.finished_at === "number").sort((a, b) => a.finished_at - b.finished_at);
    const runs = [];
    for (const r of records) { const last = runs.at(-1); if (last && last.who === who(r)) continue; if (last) last.end = r.finished_at; runs.push({ who: who(r), start: r.finished_at, end: null }); }
    return { runs };
  }
  // What a circuit took off the whole attack on a real machine: the attack at the board's cheapest
  // circuit just before it, less the attack at this one. Only for a circuit that became the cheapest.
  const offTag = (name, p) => {
    if (!ATTACK[name] || p.broken_by || typeof p.toffoli_count !== "number") return null;
    const before = cheapest(name, p.finished_at - 1);
    if (!before || p.toffoli_count >= before.toffoli_count) return null;
    const off = attackOn(name, before).seconds - attackOn(name, p).seconds;
    const was = attackOn(name, before).seconds, now = attackOn(name, p).seconds, side = name === "ecadd-bn254" ? "SNARK" : "STARK";
    return off > 0 ? el("button", { type: "button", class: "qx-tag is-off", "aria-label": `${span(off)} off the ${side} attack`,
      "data-tip": `${span(off)} off the whole ${side} attack on a real quantum computer: ${span(was)} before this circuit, ${span(now)} with it. ${REAL_MACHINE}` }, `−${span(off)}`) : null;
  };
  const tagOf = (m) => (m.pareto ? el("span", { class: "qx-tag" }, "Pareto")
    : m.repeat ? el("span", { class: "qx-tag is-repeat", title: "The same circuit as an earlier one. The first one sent holds the place." }, "Repeat") : null);
  // Each board's moves are worked out once per read of the board: the page asks for them from the
  // log, the charts and each opened circuit, and blake2s alone has more than a thousand circuits.
  const movesOf = new WeakMap();
  function moves(name) {
    const unit = unitOf(name), entry = entryOf(name);
    if (entry && movesOf.has(entry)) return movesOf.get(entry);
    const key = isHash(unit) ? "toffoli_depth" : "toffoli_count";
    const points = ((entry && entry.frontier) || []).filter((p) => typeof p.qubits === "number" && typeof p[key] === "number")
      .sort((a, b) => a.finished_at - b.finished_at);
    const out = new Map();
    // The same circuit sent again (every count equal to an earlier one's) moves nothing and holds
    // no place: the first one sent does. Anyone can fetch an accepted circuit, so a copy must not
    // share its maker's credit.
    const counts = (p) => ["toffoli_count", "toffoli_depth", "qubits", "clifford_count", "gates"].map((k) => `${typeof p[k]}:${p[k]}`).join("|");
    const sent = new Set(), ks = points.map((p) => p[key]), qs = points.map((p) => p.qubits);
    points.forEach((p, i) => {
      const repeat = sent.has(counts(p));
      sent.add(counts(p));
      // What it is measured against: the fewest earlier Toffolis (or depth) on no more qubits, and
      // the fewest earlier qubits at no more Toffolis; with no such circuit, the fewest of any earlier.
      let cost = Infinity, width = Infinity, anyCost = Infinity, anyWidth = Infinity;
      for (let j = 0; j < i; j += 1) {
        if (ks[j] < anyCost) anyCost = ks[j];
        if (qs[j] < anyWidth) anyWidth = qs[j];
        if (qs[j] <= qs[i] && ks[j] < cost) cost = ks[j];
        if (ks[j] <= ks[i] && qs[j] < width) width = qs[j];
      }
      if (cost === Infinity) cost = anyCost;
      if (width === Infinity) width = anyWidth;
      // On the Pareto frontier: no other circuit at no more Toffolis and no more qubits, fewer of either.
      let beaten = repeat;
      for (let j = 0; j < points.length && !beaten; j += 1) {
        beaten = j !== i && ks[j] <= ks[i] && qs[j] <= qs[i] && (ks[j] < ks[i] || qs[j] < qs[i]);
      }
      out.set(p.job_id, {
        down: Number.isFinite(cost) && cost > p[key] ? { by: cost - p[key], cut: 100 * (cost - p[key]) / cost, from: cost } : null,
        left: Number.isFinite(width) && width > p.qubits ? { by: width - p.qubits, cut: 100 * (width - p.qubits) / width, from: width } : null,
        repeat,
        pareto: !beaten,
      });
    });
    if (entry) movesOf.set(entry, out);
    return out;
  }
  $("feed-more").addEventListener("click", () => { state.all = true; feed(); });
  for (const b of $("feed-views").querySelectorAll("button")) b.addEventListener("click", () => { state.feed = b.dataset.feed; state.all = false; feed(); });

  /* The frontier: one row per circuit; a row opens to its chart. */
  function logTicks(lo, hi) {
    const out = [];
    for (let e = Math.floor(Math.log10(lo)); e <= Math.ceil(Math.log10(hi)); e += 1) for (const m of [1, 2, 5]) { const v = m * 10 ** e; if (v >= lo && v <= hi) out.push(v); }
    if (out.length >= 3) return out.length > 8 ? out.filter((v) => String(v)[0] === "1") : out;
    // A narrow range holds too few 1-2-5 marks, so it gets even round steps instead.
    const raw = (hi - lo) / 4, mag = 10 ** Math.floor(Math.log10(raw)), step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((v) => v >= raw);
    const even = [];
    for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) even.push(v);
    return even;
  }
  // The chart of one board. Over time: every circuit and the best-so-far staircase, in the order
  // sent (evenly spaced) or on the clock over a window. Pareto: qubits against the ranked measure,
  // the frontier's own circuits by default and every circuit on request. The vertical scale is log
  // or linear. A drag selects a window to zoom into; a double click, or the minus button, goes back.
  const RANGES = [["order", "In order"], ["6h", "6H"], ["24h", "24H"], ["7d", "7D"], ["all", "All"]];
  const SPANS = { "6h": 6 * 36e5, "24h": 864e5, "7d": 7 * 864e5 };
  const zoomKey = (name) => `${name}:${state.view}:${state.view === "time" ? state.range : "q"}`;
  function linTicks(lo, hi) {
    const raw = (hi - lo) / 4, mag = 10 ** Math.floor(Math.log10(raw)), step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((v) => v >= raw);
    const out = [];
    for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) out.push(v);
    return out;
  }
  function chart(name, pop) {
    const unit = unitOf(name), entry = entryOf(name);
    const points = ((entry && entry.frontier) || []).filter((p) => typeof p.qubits === "number" && typeof p.toffoli_count === "number");
    const W = 760, H = 250, L = 64, R = 20, T = 18, B = 40;
    const svg = el("svg:svg", { class: "q-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${unit.title}: every accepted circuit` });
    svg.append(el("svg:defs", {}, el("svg:linearGradient", { id: `fill-${name}`, x1: 0, y1: 0, x2: 0, y2: 1 },
      el("svg:stop", { class: "area-top", offset: "0" }), el("svg:stop", { class: "area-bottom", offset: "1" })),
      el("svg:clipPath", { id: `clip-${name}` }, el("svg:rect", { x: L, y: T, width: W - L - R, height: H - T - B }))));
    if (!points.length) { svg.append(el("svg:text", { class: "axis", x: W / 2, y: H / 2, "text-anchor": "middle" }, "No accepted circuit yet.")); return svg; }
    const hash = isHash(unit), time = state.view === "time", clock = time && state.range !== "order", logY = state.scale === "log";
    // In order, circuits sit evenly spaced: a board moves in bursts (hours of nothing, then thirty
    // circuits in an afternoon), and on a clock that is one flat line and a cliff. The ticks give
    // the clock; the windows (6H, 24H, 7D, All) place them on it.
    const sent = [...points].sort((a, b) => a.finished_at - b.finished_at);
    const order = new Map(sent.map((p, i) => [p.job_id, i]));
    const xOf = clock ? (p) => p.finished_at : time ? (p) => order.get(p.job_id) : (p) => p.qubits;
    const yOf = hash ? (p) => p.toffoli_depth : (p) => p.toffoli_count;
    const moved = moves(name);
    const refs = !time && name === "ecadd-bn254" ? REFERENCE : [];
    const startId = entry.baseline && entry.baseline.job_id, recordId = entry.record && entry.record.job_id;
    const now = Date.now(), from = clock ? (SPANS[state.range] ? now - SPANS[state.range] : sent[0].finished_at) : -Infinity;
    // What the chart holds before any zoom: a window's circuits over time, the frontier's own on the
    // Pareto view unless every circuit is asked for.
    const held = points.filter((p) => (time ? p.finished_at >= from : state.every || (moved.get(p.job_id) || {}).pareto || p.job_id === startId));
    // The starting circuit sits about ten times above everything since, and a scale that held it
    // would press every later step into one flat line. Once there are circuits to compare, the scale
    // is theirs, and the start is pinned to the top edge with its figure beside it.
    const since = held.filter((p) => p.job_id !== startId), focus = since.length >= 2;
    // Over time the scale is the staircase's own: a circuit that is worse on this measure (it saved
    // qubits or gates instead) sits on the top edge, and the Pareto view places it.
    const stairs = []; let run = Infinity;
    for (const p of sent) if (p.job_id !== startId && yOf(p) < run) { run = yOf(p); if (p.finished_at >= from) stairs.push(run); else stairs[0] = run; }
    const ys = time && focus && stairs.length ? stairs : [...(focus ? since : held.length ? held : points).map(yOf), ...refs.map((r) => r.t)];
    const xs = [...held.map(xOf), ...refs.map((r) => r.q), ...(!time && !hash ? [unit.qubit_cap] : [])];
    const pad = (lo, hi, by) => [lo / by, hi * by];
    const spread = (lo, hi) => { const gap = (hi - lo || hi || 1) * 0.08; return [Math.max(0, lo - gap), hi + gap]; };
    const full = {
      x: clock ? [from - (now - from) * 0.02, now + (now - from) * 0.02] : time ? [-0.6, Math.max(1, sent.length - 1) + 0.6] : pad(Math.min(...xs), Math.max(...xs), 1.12),
      y: logY ? pad(Math.min(...ys), Math.max(...ys), focus ? 1.12 : 1.35) : spread(Math.min(...ys), Math.max(...ys)),
    };
    const zoom = state.zoom.get(zoomKey(name)) || null;
    const [xLo, xHi] = zoom ? zoom.x : full.x, [yLo, yHi] = zoom ? zoom.y : full.y;
    const logX = !time;
    const frac = (v, lo, hi, log) => (log ? (Math.log(v) - Math.log(lo)) / (Math.log(hi) - Math.log(lo)) : (v - lo) / (hi - lo));
    const back = (f, lo, hi, log) => (log ? Math.exp(Math.log(lo) + f * (Math.log(hi) - Math.log(lo))) : lo + f * (hi - lo));
    const sx = (v) => L + frac(v, xLo, xHi, logX) * (W - L - R);
    const rawY = (v) => H - B - frac(Math.max(v, logY ? yLo / 1e6 : -1e15), yLo, yHi, logY) * (H - T - B);
    // Unzoomed, a circuit above the scale rides its top edge; zoomed, what is outside is outside.
    const sy = (v) => (zoom ? rawY(v) : Math.max(T + 3, rawY(v)));
    const inside = (p) => { const x = sx(xOf(p)), y = rawY(yOf(p)); return x >= L - 1 && x <= W - R + 1 && y <= H - B + 1 && (zoom ? y >= T - 1 : true); };
    svg._view = { full, now: { x: [xLo, xHi], y: [yLo, yHi] }, logX, logY, back, box: { L, R, T, B, W, H } };
    const grid = el("svg:g", { class: "grid" });
    const yTicks = logY ? logTicks(yLo, yHi) : linTicks(yLo, yHi);
    for (const v of yTicks) { grid.append(el("svg:line", { x1: L, x2: W - R, y1: rawY(v), y2: rawY(v) })); svg.append(el("svg:text", { class: "tick", x: L - 8, y: rawY(v) + 4, "text-anchor": "end" }, short(v))); }
    if (!time) for (const v of logTicks(xLo, xHi)) svg.append(el("svg:text", { class: "tick", x: sx(v), y: H - B + 18, "text-anchor": "middle" }, short(v)));
    else if (clock) {
      // Four moments across the window: the day when it changes, the minute otherwise.
      let last = "";
      [0, 1, 2, 3].forEach((k) => {
        const at = xLo + ((xHi - xLo) * (k + 0.02 * (k === 0) - 0.02 * (k === 3))) / 3, label = day(at) === last ? when(at).split(", ")[1] : when(at);
        svg.append(el("svg:text", { class: "tick", x: sx(at), y: H - B + 18, "text-anchor": k === 0 ? "start" : k === 3 ? "end" : "middle" }, label));
        last = day(at);
      });
    } else {
      // Four circuits name their moment: the day when it changes, the minute otherwise.
      const lo = Math.max(0, Math.ceil(xLo)), hi = Math.min(sent.length - 1, Math.floor(xHi));
      let last = "";
      for (const i of [...new Set([0, 1, 2, 3].map((k) => Math.round(lo + ((hi - lo) * k) / 3)))]) {
        const at = sent[i].finished_at, label = day(at) === last ? when(at).split(", ")[1] : when(at);
        svg.append(el("svg:text", { class: "tick", x: sx(i), y: H - B + 18, "text-anchor": i === lo ? "start" : i === hi ? "end" : "middle" }, i === 0 ? `start, ${day(at)}` : label));
        last = day(at);
      }
    }
    svg.append(grid);
    if (!time) svg.append(el("svg:text", { class: "axis", x: W - R, y: H - 6, "text-anchor": "end" }, "qubits"));
    svg.append(el("svg:text", { class: "axis", x: L, y: 12 }, hash ? "Toffoli depth" : "Toffolis"));
    const marks = el("svg:g", { "clip-path": `url(#clip-${name})` });
    svg.append(marks);
    if (!time && !hash) {
      marks.append(el("svg:line", { class: "cap", x1: sx(unit.qubit_cap), x2: sx(unit.qubit_cap), y1: T, y2: H - B }));
      if (sx(unit.qubit_cap) <= W - R + 1 && sx(unit.qubit_cap) >= L) svg.append(el("svg:text", { class: "cap-lbl", x: sx(unit.qubit_cap) - 6, y: T + 12, "text-anchor": "end" }, `cap ${fmt(unit.qubit_cap)}`));
      for (const r of refs) { marks.append(el("svg:rect", { class: "ref", x: sx(r.q) - 5, y: sy(r.t) - 5, width: 10, height: 10, transform: `rotate(45 ${sx(r.q)} ${sy(r.t)})` })); marks.append(el("svg:text", { class: "ref-lbl", x: sx(r.q) - 5, y: sy(r.t) + 19 }, r.name)); }
    }
    // The lines are drawn from every circuit and clipped to the window, so a staircase enters a
    // window at the height it had reached before it.
    const sorted = [...points].sort((a, b) => xOf(a) - xOf(b) || yOf(a) - yOf(b));
    const line = [];
    if (time) {
      // A staircase: the best so far holds until the next circuit beats it, and to the chart's edge.
      let best = Infinity;
      for (const p of sorted) { if (yOf(p) < best) { if (line.length) line.push([xOf(p), best]); best = yOf(p); line.push([xOf(p), best]); } }
      if (line.length) line.push([Math.max(xHi, full.x[1]), best]);
    } else { let best = Infinity; for (const p of sorted) if (yOf(p) < best) { line.push([xOf(p), yOf(p)]); best = yOf(p); } }
    const px = (x) => sx(Math.max(x, logX ? xLo / 1e3 : x)).toFixed(1), py = (y) => sy(y).toFixed(1);
    if (!time && line.length) {
      // The Pareto frontier as a staircase: nothing exists left of its first circuit, and its last
      // circuit holds to the right edge.
      let d = `M${px(line[0][0])},${T}V${py(line[0][1])}`;
      for (const [x, y] of line.slice(1)) d += `H${px(x)}V${py(y)}`;
      marks.append(el("svg:path", { class: "front", d: `${d}H${W - R}` }));
    } else if (line.length > 1) {
      const d = line.map(([x, y], i) => `${i ? "L" : "M"}${px(x)},${py(y)}`).join("");
      marks.append(el("svg:path", { class: "area", fill: `url(#fill-${name})`, d: `${d}L${px(line.at(-1)[0])},${H - B}L${px(line[0][0])},${H - B}Z` }));
      marks.append(el("svg:path", { class: "front", d }));
    }
    // What a circuit moved, drawn when it is pointed at: down from the cost it beat, left from the
    // qubits it beat.
    const trail = el("svg:g", { class: "move", "clip-path": `url(#clip-${name})` });
    svg.append(trail);
    const measure = hash ? "Toffoli depth" : "Toffolis";
    let pinned = null;
    const hide = () => { pop.hidden = true; pinned = null; trail.replaceChildren(); };
    const show = (p, dot) => {
      const m = moved.get(p.job_id) || {}, x = Number(dot.getAttribute("cx")), y = Number(dot.getAttribute("cy"));
      trail.replaceChildren();
      if (!time && m.down) trail.append(el("svg:line", { x1: x, x2: x, y1: sy(m.down.from), y2: y }));
      if (!time && m.left) trail.append(el("svg:line", { x1: sx(m.left.from), x2: x, y1: y, y2: y }));
      pop.replaceChildren(
        el("div", { class: "qx-pop-head" }, el("b", {}, `${fmt(yOf(p))} ${measure}`), tagOf(m)),
        el("small", {}, `${fmt(p.qubits)} qubits${hash ? ` · ${fmt(p.toffoli_count)} Toffolis` : ` · depth ${fmt(p.toffoli_depth)}`}`),
        el("div", { class: "qx-pop-who" }, face(p, 18), el("b", {}, who(p))),
        el("small", {}, p.job_id === startId ? `Starting circuit · ${day(p.finished_at)}` : `Sent ${when(p.finished_at)} UTC`));
      pop.style.left = `${(x / W * 100).toFixed(2)}%`; pop.style.top = `${(y / H * 100).toFixed(2)}%`;
      pop.dataset.side = x > W * 0.5 ? "left" : "right"; pop.dataset.rise = y < H * 0.4 ? "low" : y > H * 0.65 ? "high" : "mid";
      pop.hidden = false;
    };
    for (const p of [...held].sort((a, b) => xOf(a) - xOf(b) || yOf(a) - yOf(b))) {
      if (!inside(p)) continue;
      const m = moved.get(p.job_id) || {};
      const dot = el("svg:circle", { class: `pt${p.job_id === startId ? " is-base" : ""}${p.job_id === recordId ? " is-record" : ""}${m.pareto ? "" : " is-off"}`,
        cx: sx(xOf(p)), cy: sy(yOf(p)), r: m.pareto ? 5 : 3.5, tabindex: 0, role: "button",
        "aria-label": `${who(p)}: ${fmt(p.toffoli_count)} Toffolis, ${fmt(p.qubits)} qubits, depth ${fmt(p.toffoli_depth)}` });
      if (pop) {
        dot.addEventListener("pointerenter", () => { if (!pinned) show(p, dot); });
        dot.addEventListener("pointerleave", () => { if (!pinned) hide(); });
        dot.addEventListener("focus", () => { if (!pinned) show(p, dot); });
        dot.addEventListener("blur", () => { if (!pinned) hide(); });
        // A click pins the card open, so it can be screenshotted; a second click lets it go.
        dot.addEventListener("click", () => { if (pinned === p.job_id) hide(); else { show(p, dot); pinned = p.job_id; } });
      }
      svg.append(dot);
      if (p.job_id === startId || p.job_id === recordId) {
        const far = sx(xOf(p)) > W - 150, above = !zoom && p.job_id === startId && yOf(p) > yHi;
        svg.append(el("svg:text", { class: "lbl", x: sx(xOf(p)) + (far ? -8 : 8), y: sy(yOf(p)) + (above ? 4 : -8), "text-anchor": far ? "end" : "start" },
          p.job_id !== startId ? who(p) : above ? `start, ${short(yOf(p))} ↑` : "start"));
      }
    }
    brush(svg, name);
    return svg;
  }
  // Zooming. A drag across the plot selects a window; a drag that is nearly flat keeps the whole
  // height, one that is nearly upright the whole width. The buttons step in and out about the
  // middle; a double click shows everything again.
  function setZoom(name, x, y) {
    if (x && y) state.zoom.set(zoomKey(name), { x, y }); else state.zoom.delete(zoomKey(name));
    const row = $(`u-${name}`);
    if (row) fill(row);
  }
  function zoomBy(name, svg, factor) {
    const v = svg._view;
    if (!v) return;
    const step = ([lo, hi], [fLo, fHi], log) => {
      const a = log ? Math.log(lo) : lo, b = log ? Math.log(hi) : hi, mid = (a + b) / 2, half = ((b - a) / 2) * factor;
      const out = [mid - half, mid + half].map((t) => (log ? Math.exp(t) : t));
      return [Math.max(out[0], fLo), Math.min(out[1], fHi)];
    };
    const x = step(v.now.x, v.full.x, v.logX), y = step(v.now.y, v.full.y, v.logY);
    const whole = x[0] <= v.full.x[0] && x[1] >= v.full.x[1] && y[0] <= v.full.y[0] && y[1] >= v.full.y[1];
    setZoom(name, whole ? null : x, whole ? null : y);
  }
  function brush(svg, name) {
    const { L, R, T, B, W, H } = svg._view.box;
    const at = (event) => { const r = svg.getBoundingClientRect(); return [((event.clientX - r.left) / r.width) * W, ((event.clientY - r.top) / r.height) * H]; };
    const clampX = (x) => Math.min(W - R, Math.max(L, x)), clampY = (y) => Math.min(H - B, Math.max(T, y));
    let start = null, box = null;
    svg.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || (event.target instanceof Element && event.target.closest(".pt"))) return;
      const [x, y] = at(event);
      if (x < L || x > W - R || y < T || y > H - B) return;
      start = [x, y];
      box = el("svg:rect", { class: "brush", x, y, width: 0, height: 0 });
      svg.append(box);
      svg.setPointerCapture(event.pointerId);
    });
    svg.addEventListener("pointermove", (event) => {
      if (!start) return;
      const [x, y] = at(event), x1 = clampX(x), y1 = clampY(y);
      const flat = Math.abs(y1 - start[1]) < 12, upright = Math.abs(x1 - start[0]) < 12;
      box.setAttribute("x", upright && !flat ? L : Math.min(start[0], x1)); box.setAttribute("width", upright && !flat ? W - L - R : Math.abs(x1 - start[0]));
      box.setAttribute("y", flat ? T : Math.min(start[1], y1)); box.setAttribute("height", flat ? H - T - B : Math.abs(y1 - start[1]));
    });
    const end = (event) => {
      if (!start) return;
      const x = Number(box.getAttribute("x")), y = Number(box.getAttribute("y")), w = Number(box.getAttribute("width")), h = Number(box.getAttribute("height"));
      start = null; box.remove(); box = null;
      if (event.type !== "pointerup" || (w < 12 && h < 12) || w < 4 || h < 4) return;
      const v = svg._view, fx = (p) => (p - L) / (W - L - R), fy = (p) => (H - B - p) / (H - T - B);
      setZoom(name, [v.back(fx(x), ...v.now.x, v.logX), v.back(fx(x + w), ...v.now.x, v.logX)], [v.back(fy(y + h), ...v.now.y, v.logY), v.back(fy(y), ...v.now.y, v.logY)]);
    };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);
    svg.addEventListener("dblclick", () => { if (state.zoom.has(zoomKey(name))) setZoom(name, null, null); });
  }
  function detail(name) {
    const unit = unitOf(name), entry = entryOf(name);
    const views = el("div", { class: "q-toggle", role: "group", "aria-label": "Chart view" },
      ...[["time", "Over time"], ["pareto", "Pareto frontier"]].map(([view, label]) => {
        const b = el("button", { type: "button", "aria-pressed": String(state.view === view) }, label);
        b.addEventListener("click", () => { state.view = view; for (const open of document.querySelectorAll(".qx-unit[open]")) fill(open); });
        return b;
      }));
    const rec = entry && (entry.record || entry.baseline);
    const sent = [...((entry && entry.frontier) || [])].sort((a, b) => b.finished_at - a.finished_at), rows = state.whole.has(name) ? sent : sent.slice(0, 5);
    const users = usersOf(name), hash = isHash(unit), base = entry && entry.baseline;
    const key = hash ? "toffoli_depth" : "toffoli_count";
    const cut = base && rec ? 100 * (1 - rec[key] / base[key]) : 0;
    const moved = moves(name);
    const tip = (label, text) => el("button", { type: "button", class: "q-tip", "aria-label": label, "data-tip": text }, "i");
    const uses = users.length ? el("p", { class: "qx-users" }, el("b", {}, "Who uses this curve"),
      ...users.map((u) => el("a", { class: "qx-link", href: u.links[0][1], target: "_blank", rel: "noopener", title: u.what }, u.who)),
      tip("About this list", "From each project's own documents. This board measures circuits and says nothing about any project's security.")) : null;
    // One card made to be screenshotted. Its top is a record tile that also stands alone as a tight
    // crop: the measure, where it started and where it is, the cut, and who made it with what.
    const measure = hash ? "Toffoli depth" : "Toffolis", label = hash ? "Toffoli depth of one call" : measure;
    const stamp = el("span", { class: "q-stamp", "aria-hidden": "true" }, el("svg:svg", { class: "brand-mark", focusable: "false" }, el("svg:use", { href: "#pf-mark" })), "quantum.provably.fast");
    const startLink = (words) => el("a", { class: "qx-link", href: `circuit?unit=${name}` }, words);
    const repeat = `Faking a proof takes ${callsText()}, one after another.`;
    const line = rec ? el("p", { class: "qx-record-line" }, `${fmt(rec.qubits)} of ${fmt(unit.qubit_cap)} qubits`) : null;
    const tile = el("div", { class: "qx-record" },
      el("div", { class: "qx-record-head" }, el("span", { class: "qx-shot-kind" }, el("i", { "aria-hidden": "true" }), `${SHORT[name]} · ${label}`, tip("What the circuit must compute", unit.statement)), stamp),
      el("div", { class: "qx-record-main" },
        cut > 0 && !hash ? el("b", { class: "qx-record-cut" }, times(base[key] / rec[key])) : null,
        !rec ? el("p", { class: "qx-record-fig" }, el("b", {}, "No circuit yet"))
          : cut > 0 ? el("p", { class: "qx-record-fig" },
            el("span", { class: "qx-record-move" }, el("s", {}, fmt(base[key])), el("i", { "aria-hidden": "true" }, "→"), el("b", {}, fmt(rec[key]))),
            el("small", {}, hash ? "from " : "fewer gates than ", startLink("the starting circuit")))
            : el("p", { class: "qx-record-fig" }, el("span", { class: "qx-record-move" }, el("b", {}, fmt(rec[key]))), el("small", {}, `since ${day(rec.finished_at)} · no advance yet`)),
        rec ? el("div", { class: "qx-record-side" }, line) : null),
      hash && rec ? el("p", { class: "qx-record-calls" }, repeat) : null);
    const slim = [...((entry && entry.frontier) || [])].filter((p) => typeof p.qubits === "number").sort((a, b) => a.qubits - b.qubits || a[key] - b[key])[0];
    const narrow = slim ? el("div", { class: "qx-record is-narrow", title: hash ? `at depth ${fmt(slim.toffoli_depth)}` : `at ${fmt(slim.toffoli_count)} Toffolis` },
      el("span", { class: "qx-shot-kind" }, "Fewest qubits"),
      el("b", {}, fmt(slim.qubits)),
      el("span", { class: "qx-record-who" }, face(slim, 18, Boolean(state.points && state.points.crowns.some((c) => c.slim && c.job === slim.job_id))), el("b", {}, who(slim)))) : null;
    // The least qubits times depth: what a machine pays in space and time together.
    const least = [...((entry && entry.frontier) || [])].filter((p) => typeof p.qubits === "number" && p.toffoli_depth > 0)
      .sort((a, b) => a.qubits * a.toffoli_depth - b.qubits * b.toffoli_depth || a.finished_at - b.finished_at)[0];
    const volume = least ? el("div", { class: "qx-record is-narrow", title: `${fmt(least.qubits)} qubits × depth ${fmt(least.toffoli_depth)}` },
      el("span", { class: "qx-shot-kind" }, "Least qubits × depth"),
      el("b", {}, short(least.qubits * least.toffoli_depth)),
      el("span", { class: "qx-record-who" }, face(least, 18, Boolean(state.points && state.points.crowns.some((c) => c.volume && c.job === least.job_id))), el("b", {}, who(least)))) : null;
    // Where this board stands among the published figures for the same job, on one line with the
    // most gates on the left: for the point addition the 2017 construction, the board's own start and
    // Google's circuit; for multiplication and inversion the start and Qualtran's.
    // Each carries its qubits, because this board spends qubits to save gates.
    const marks = name === "ecadd-bn254" && base && rec ? [{ label: PAPER_ADD.name, t: PAPER_ADD.t, q: PAPER_ADD.q }, { label: "Start", t: base[key], q: base.qubits },
      ...REFERENCE.map((r) => ({ label: r.name, t: r.t, q: r.q })), { label: "This board", t: rec[key], q: rec.qubits, here: true }].sort((a, b) => b.t - a.t)
      : QUALTRAN[name] && base && rec ? [{ label: "Start", t: base[key], q: base.qubits }, { label: "Qualtran", t: QUALTRAN[name].t, q: QUALTRAN[name].q },
        { label: "This board", t: rec[key], q: rec.qubits, here: true }].sort((a, b) => b.t - a.t) : [];
    const span = marks.length ? Math.log(marks[0].t) - Math.log(marks.at(-1).t) : 0;
    const track = marks.length ? el("div", { class: "qx-track", role: "img", "aria-label": marks.map((m) => `${m.label}: ${fmt(m.t)} Toffolis on ${fmt(m.q)} qubits`).join("; ") },
      el("i", { class: "qx-track-line" }),
      ...marks.map((m, i) => el("span", { class: `qx-track-mark${m.here ? " is-here" : ""}${i === 0 ? " is-first" : i === marks.length - 1 ? " is-last" : ""}`,
        style: `--at:${(span ? 100 * (Math.log(marks[0].t) - Math.log(m.t)) / span : 0).toFixed(2)}%` }, ...(m.here ? [el("b", {}, "\u00a0"), el("i", {}), el("small", {}, "\u00a0"), el("em", {}, `${m.label} · ${short(m.t)} · ${fmt(m.q)} Q`)] : [el("b", {}, m.label), el("i", {}), el("small", {}, `${short(m.t)} · ${fmt(m.q)} Q`)])))) : null;
    const pop = el("div", { class: "qx-pop", hidden: "" });
    const plot = chart(name, pop);
    // The chart's own controls, as ecdsa.fail's chart has them: the scale, the window, the zoom.
    const pick = (label, list, now, set) => el("div", { class: "q-toggle is-small", role: "group", "aria-label": label },
      ...list.map(([value, text]) => { const b = el("button", { type: "button", "aria-pressed": String(now === value) }, text); b.addEventListener("click", () => { set(value); fill($(`u-${name}`)); }); return b; }));
    const all = ((entry && entry.frontier) || []).length, zoomed = state.zoom.has(zoomKey(name));
    const step = (text, label, factor) => { const b = el("button", { type: "button", class: "qx-zoom-btn", "aria-label": label, title: label }, text); b.addEventListener("click", () => zoomBy(name, plot, factor)); return b; };
    const bar = el("div", { class: "qx-chart-bar" },
      pick("Vertical scale", [["log", "Log"], ["lin", "Lin"]], state.scale, (v) => { state.scale = v; state.zoom.delete(zoomKey(name)); }),
      state.view === "time" ? pick("Window", RANGES, state.range, (v) => { state.range = v; })
        : pick("Circuits shown", [[false, "Frontier"], [true, `All ${fmt(all)}`]], state.every, (v) => { state.every = v; }),
      el("span", { class: "qx-zoom" }, el("small", {}, zoomed ? "Double-click to reset" : "Drag to zoom"), step("−", "Zoom out", 1.6), step("+", "Zoom in", 1 / 1.6)));
    const shot = el("figure", { class: `qx-shot ${hash ? "is-stark" : "is-curve"}` },
      el("div", { class: "qx-tiles" }, tile, el("div", { class: "qx-record-pair" }, narrow, volume)),
      track,
      el("div", { class: "qx-chart" }, bar, el("div", { class: "qx-plot" }, plot, pop)),
      uses);
    return el("div", { class: "qx-detail" },
      shot,
      el("div", { class: "qx-detail-side" },
        el("div", { class: "qx-detail-tools" }, views),
        el("h4", { class: "qx-steps-head" }, sent.length > rows.length ? `The latest ${rows.length} of ${sent.length} circuits` : rows.length > 1 ? "Every circuit, newest first" : "The circuit to improve on"),
        el("ol", { class: "qx-steps" }, ...rows.map((p) => {
          const first = p.job_id === (entry.baseline || {}).job_id, m = moved.get(p.job_id) || {};
          return el("li", {},
            face(p, 22),
            el("div", { class: "qx-step-who" }, el("b", {}, who(p)), tagOf(m), firstTag(p)),
            el("div", { class: "qx-step-fig" }, el("b", {}, fmt(p[key])),
              m.down ? el("em", {}, `↓ ${hash ? fmt(m.down.by) : pct(m.down.cut)}`) : null, m.left ? el("em", {}, `← ${fmt(m.left.by)} Q`) : null),
            el("small", { class: "qx-step-more" }, `${first ? "starting circuit" : `${when(p.finished_at)} UTC`} · `,
              el("a", { class: "qx-link", href: `circuit?job=${p.job_id}` }, first ? "the starting code" : "what changed"),
              p.lead ? " · " : null, p.lead ? el("a", { class: "qx-link", href: `/workshop#/workshop?node=${p.lead.record_id}`, title: p.lead.title || "" }, "the idea") : null));
        })),
        sent.length > rows.length ? (() => { const more = el("button", { type: "button", class: "qx-more-btn" }, `Show all ${sent.length}`);
          more.addEventListener("click", () => { state.whole.add(name); fill($(`u-${name}`)); }); return more; })() : null));
  }
  function spark(name) {
    const unit = unitOf(name), entry = entryOf(name);
    const key = isHash(unit) ? "toffoli_depth" : "toffoli_count";
    const points = ((entry && entry.frontier) || []).filter((p) => typeof p[key] === "number" && typeof p.finished_at === "number").sort((a, b) => a.finished_at - b.finished_at);
    const W = 132, H = 34, next = barriers(name);
    const svg = el("svg:svg", { class: "qx-spark", viewBox: `0 0 ${W} ${H + 14}`, "aria-hidden": "true", focusable: "false" });
    // A hash row draws no falling line: its records cut the price of a call, and the calls stand.
    if (!points.length || isHash(unit)) return svg;
    if (next.next !== null && points.length > 1) svg.append(el("svg:text", { x: W - 7, y: H + 11, "text-anchor": "end" }, `${fmt(next.toGo)} to go under ${round125(next.next)}`));
    // One step for each circuit that set a new best, evenly spaced and on a log scale: by the clock
    // a board is a flat line and a cliff, and on a plain scale the first cut hides every later one.
    const steps = []; let best = Infinity;
    for (const p of points) if (p[key] < best) { best = p[key]; steps.push(best); }
    // With circuits to compare, the line starts at the first of them: the starting circuit is far above.
    if (steps.length >= 3) steps.shift();
    const top = steps[0], low = Math.min(best, top * 0.999), last = steps.length;
    const x = (i) => 3 + (i / last) * (W - 10), y = (v) => (top === low ? H / 2 : 5 + ((Math.log(top) - Math.log(v)) / (Math.log(top) - Math.log(low))) * (H - 10));
    let d = `M${x(0).toFixed(1)},${y(top).toFixed(1)}`;
    steps.slice(1).forEach((v, i) => { d += `H${x(i + 1).toFixed(1)}V${y(v).toFixed(1)}`; });
    d += `H${x(last).toFixed(1)}`;
    svg.append(el("svg:path", { d }), el("svg:circle", { cx: x(last).toFixed(1), cy: y(best).toFixed(1), r: 3 }));
    return svg;
  }
  const fill = (row) => { row.querySelector(".qx-detail")?.remove(); row.append(detail(row.dataset.unit)); };
  // Each group opens with its mark: a grey point for the curve side, a violet orb for the STARK.
  const GROUPS = { shor: "Pairing SNARK curves", hash: "STARK hashes" };
  const groupHead = (group) => {
    return el("h3", { class: `qx-group ${group === "shor" ? "is-curve" : "is-stark"}` }, el("i", { "aria-hidden": "true" }), el("span", {}, GROUPS[group === "shor" ? "shor" : "hash"]));
  };
  function units() {
    const box = $("unit-list");
    const open = new Set([...box.querySelectorAll(".qx-unit[open]")].map((d) => d.dataset.unit));
    const asked = (location.hash.match(/^#u=([a-z0-9-]+)$/) || [])[1];
    if (asked && unitOf(asked)) open.add(asked);
    box.replaceChildren();
    let group = "";
    const told = new Set();
    for (const name of ORDER) {
      const unit = unitOf(name), entry = entryOf(name);
      if (unit.column !== group) { group = unit.column; box.append(groupHead(group)); }
      const base = entry && entry.baseline, rec = entry && (entry.record || entry.baseline);
      const hash = isHash(unit), key = hash ? "toffoli_depth" : "toffoli_count";
      const cut = base && rec ? 100 * (1 - rec[key] / base[key]) : 0;
      const row = el("details", { class: `qx-unit ${hash ? "is-stark" : "is-curve"}${cut > 0 ? " is-cut" : ""}`, id: `u-${name}`, "data-unit": name },
        el("summary", { title: "Open the chart and every circuit" },
          el("span", { class: "qx-unit-name" }, el("b", {}, SHORT[name]), told.has(USED[name]) ? null : (told.add(USED[name]), el("small", {}, mark(USED[name]), USED[name]))),
          el("span", { class: "qx-unit-fig" }, el("b", {}, rec ? short(rec[key]) : "open", rec ? el("small", {}, hash ? "depth per call" : "gates") : null),
            el("small", {}, rec ? `${fmt(rec.qubits)} of ${fmt(unit.qubit_cap)} qubits` : "no circuit yet")),
          spark(name),
          hash ? el("span", { class: "qx-unit-cut is-calls", role: "img", "aria-label": `Faking a proof takes ${callsText()}, one after another` },
            el("b", {}, `× ${named(calls(SOUNDNESS_BITS))}`), el("small", {}, "calls per fake proof",
              el("button", { type: "button", class: "q-tip", "aria-label": "Where 2^48 comes from", "data-tip": "2^48 hash calls: what a quantum search needs to fake a proof at Stwo's default 96 bits of security (Chiesa, Manohar and Spooner, 2019). A cheaper hash circuit lowers the price of a call, never the number of calls." }, "i")))
            : el("span", { class: "qx-unit-cut", role: "img", "aria-label": cut > 0 ? `${times(base[key] / rec[key])} fewer gates than the starting circuit, ${pct(cut)} below it` : "at its starting circuit" },
              el("b", {}, cut > 0 ? times(base[key] / rec[key]) : "Start"), el("small", {}, cut > 0 ? "fewer than at the start" : "no advance yet")),
          el("span", { class: "qx-unit-who" }, rec ? face(rec, 28, Boolean(base && rec.job_id !== base.job_id && rec.github_login)) : null, el("small", {}, rec ? who(rec) : "", rec ? el("span", { class: "qx-marks" }, ...marksOf(rec)) : null)),
          // Where the row has no room for the line and the face: who holds it and the next barrier, in words.
          (() => { const next = barriers(name), held = Boolean(base && rec && rec.job_id !== base.job_id && rec.github_login);
            return rec && (held || next.next !== null) ? el("span", { class: "qx-unit-next" }, held ? face(rec, 18, true) : null,
              el("small", {}, [held ? who(rec) : "", next.next !== null && held && !hash ? `${fmt(next.toGo)} to go under ${round125(next.next)}` : ""].filter(Boolean).join(" · "))) : null; })(),
          el("span", { class: "qx-open" }, el("span", { class: "when-shut" }, "Open chart"), el("span", { class: "when-open" }, "Close"), el("i", { "aria-hidden": "true" })),
          // The whole attack this board prices, on a real machine, at its cheapest circuit (see machine).
          (() => { const cheap = ATTACK[name] && cheapest(name); if (!cheap) return null; const real = attackOn(name, cheap);
            return el("span", { class: "qx-unit-machine" }, "On a real quantum computer, the whole attack: ", el("b", {}, span(real.seconds)), " on at least ", el("b", {}, named(real.qubits)), " physical qubits",
              el("button", { type: "button", class: "q-tip", "aria-label": "How this is counted", "data-tip": REAL_MACHINE }, "i")); })(),
          // The same job in Google Quantum AI's Qualtran library, against this board's cheapest circuit.
          (() => { const lib = QUALTRAN[name], cheap = lib && cheapest(name); if (!cheap) return null;
            const ratio = lib.t / cheap.toffoli_count;
            return el("span", { class: "qx-unit-machine" }, el("b", {}, `${(ratio >= 1 ? ratio : 1 / ratio).toFixed(1)} times ${ratio >= 1 ? "fewer" : "more"} gates`),
              " than Google's Qualtran library",
              el("button", { type: "button", class: "q-tip", "aria-label": "How Qualtran is counted", "data-tip": `Qualtran 0.7.0, by Google Quantum AI, counted with its own gate counter: Toffolis, ANDs and controlled swaps, one Toffoli each. ${name.startsWith("modmul") ? "Its out-of-place Montgomery multiplier, at the fewest bits it accepts for this prime and its best window" : "Its Kaliski inverse"}: ${fmt(lib.t)} gates on ${fmt(lib.q)} qubits. This board's cheapest: ${fmt(cheap.toffoli_count)} on ${fmt(cheap.qubits)}. This board spends qubits to save gates.` }, "i")); })()));
      row.addEventListener("toggle", () => { if (row.open) fill(row); else row.querySelector(".qx-detail")?.remove(); });
      box.append(row);
      if (open.has(name)) row.open = true;
    }
    if (asked && unitOf(asked)) $(`u-${asked}`).scrollIntoView({ block: "start" });
  }

  // Points, medals and crowns: the engine provably.fast/standings runs (points.js, copied here when
  // the site is exported), over these boards alone. A figure here is this site's part of the one there.
  function standing() {
    const P = globalThis.PfPoints;
    if (!P || !state.board || !state.board.units) return null;
    try { return P.compute({ pq: [], stwo: null, starks: null, quantum: P.quantumSlim(state.board) }); } catch { return null; }
  }
  const person = (login) => (state.points && state.points.people.find((p) => p.name.toLowerCase() === String(login).toLowerCase())) || null;

  function render() {
    state.points = standing();
    state.firsts = new Map(ORDER.flatMap((name) => barriers(name).firsts).map((f) => [f.point.job_id, f]));
    // Each part draws on its own, so one that fails (a page and a script from two deploys, say)
    // leaves the others drawn.
    for (const part of [claim, moved, reach, feed, units, week, ai, cite]) {
      try { part(); } catch (error) { console.error(`quantum: ${part.name} failed`, error); }
    }
    const sent = ORDER.reduce((n, name) => { const e = entryOf(name) || {}; return n + (e.frontier || []).filter((p) => !e.baseline || p.job_id !== e.baseline.job_id).length; }, 0);
    $("eyebrow").textContent = sent ? `Live · ${fmt(sent)} circuit${sent === 1 ? "" : "s"}` : "Live";
  }

  // The week so far, Monday to Sunday in UTC, as one card made to be screenshotted: what was sent,
  // what moved, and where each board and the number at the top stood on Monday.
  function week() {
    const now = Date.now(), d = new Date(now), start = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
    const inWeek = (t) => typeof t === "number" && t >= start;
    const sent = ORDER.flatMap((name) => { const e = entryOf(name) || {}; return (e.frontier || []).filter((p) => (!e.baseline || p.job_id !== e.baseline.job_id) && inWeek(p.finished_at)); });
    $("week").hidden = !sent.length;
    if (!sent.length) return;
    const crowns = ORDER.reduce((n, name) => n + reigns(name).runs.filter((run) => inWeek(run.start)).length, 0);
    const firsts = [...state.firsts.values()].filter((f) => inWeek(f.point.finished_at));
    const tile = (figure, label) => el("div", {}, el("b", {}, fmt(figure)), el("small", {}, label));
    // The number at the top since the week began, or since the point-addition board opened if that
    // was later: both ends priced the same way, by the circuits accepted by then.
    const top = (by) => { const add = cheapest("ecadd-bn254", by), call = cheapest("blake2s", by); return add && call ? topText(calls(SOUNDNESS_BITS) * call.toffoli_count / (2 * CURVE_BITS * add.toffoli_count)) : null; };
    const opened = ((entryOf("ecadd-bn254") || {}).baseline || {}).finished_at;
    const was = typeof opened === "number" ? top(Math.max(start, opened)) : null, is = top();
    const span = `${day(start)} to ${day(start + 6 * 864e5)}`;
    $("week-card").replaceChildren(
      el("div", { class: "qx-weekcard-head" }, el("h2", { id: "week-title" }, "This week"), el("span", {}, span),
        el("span", { class: "q-stamp", "aria-hidden": "true" }, el("svg:svg", { class: "brand-mark", focusable: "false" }, el("svg:use", { href: "#pf-mark" })), "quantum.provably.fast")),
      el("div", { class: "qx-weekcard-tiles" }, tile(sent.length, sent.length === 1 ? "circuit accepted" : "circuits accepted"),
        tile(new Set(sent.map(who)).size, "people"), tile(crowns, crowns === 1 ? "time a crown changed hands" : "times a crown changed hands"), tile(firsts.length, firsts.length === 1 ? "barrier crossed" : "barriers crossed")),
      was && is ? el("p", { class: "qx-weekcard-top" }, "The number at the top: ", ...(was === is ? [el("b", {}, is), ", unmoved."] : [el("s", {}, was), " → ", el("b", {}, is), "."])) : null);
  }

  // How the number at the top moved: a step at every circuit that lowered either side's fewest
  // gates (a cheaper point addition raises it, a cheaper BLAKE2s call lowers it), from the day both
  // boards had a circuit, priced as the number itself is. A broken circuit never counted.
  function moved() {
    const add = entryOf("ecadd-bn254") || {}, hash = entryOf("blake2s") || {};
    // Before the live boards load there is no history (the build's board has none): the chart keeps the build's.
    if ((add.record || {}).job_id === "built" || !add.frontier || !hash.frontier) return;
    const circuits = (e) => [e.baseline, e.record, ...(e.frontier || [])].filter((p) => p && !p.broken_by && typeof p.toffoli_count === "number" && typeof p.finished_at === "number");
    const adds = circuits(add), calls48 = calls(SOUNDNESS_BITS), hashes = circuits(hash);
    const events = [...adds.map((p) => ({ p, side: "add" })), ...hashes.map((p) => ({ p, side: "hash" }))].sort((a, b) => a.p.finished_at - b.p.finished_at);
    let bestAdd = null, bestHash = null;
    const steps = [];
    for (const { p, side } of events) {
      if (side === "add" && (!bestAdd || p.toffoli_count < bestAdd.toffoli_count)) bestAdd = p;
      else if (side === "hash" && (!bestHash || p.toffoli_count < bestHash.toffoli_count)) bestHash = p;
      else continue;
      if (bestAdd && bestHash) steps.push({ t: p.finished_at, ratio: calls48 * bestHash.toffoli_count / (2 * CURVE_BITS * bestAdd.toffoli_count) });
    }
    // Every move of the number, one step for each new best circuit on either board, on a plain axis
    // from zero; the room above the line is the dog's, who sits where it ends. Until the boards
    // load, the chart is the build's.
    $("claim-moved").hidden = steps.length < 2;
    if (steps.length < 2) return;
    const first = steps[0], last = steps.at(-1), ahead = last.ratio >= first.ratio, top = Math.max(...steps.map((s) => s.ratio));
    const W = 300, H = 200, padT = 84, padB = 4, padL = 2, padR = 2;
    const x = (i) => padL + (i / (steps.length - 1)) * (W - padL - padR);
    const y = (r) => padT + (1 - r / top) * (H - padT - padB);
    let d = `M${x(0).toFixed(1)},${y(first.ratio).toFixed(1)}`;
    steps.forEach((s, i) => { if (i) d += ` H${x(i).toFixed(1)} V${y(s.ratio).toFixed(1)}`; });
    $("rise-line").setAttribute("d", d);
    $("rise-area").setAttribute("d", `${d} V${H} H${x(0).toFixed(1)} Z`);
    $("rise-pet").style.left = `${(x(steps.length - 1) / W * 100).toFixed(2)}%`;
    $("rise-pet").style.top = `${(y(last.ratio) / H * 100).toFixed(2)}%`;
    // Where the number began and where it is now, under the chart, the start marked on the line.
    $("rise-start").style.left = `${(x(0) / W * 100).toFixed(2)}%`;
    $("rise-start").style.top = `${(y(first.ratio) / H * 100).toFixed(2)}%`;
    $("rise-from-x").textContent = `${inWords(first.ratio)} times`;
    $("rise-to-x").textContent = `${inWords(last.ratio)} times`;
    // Two or three faint lines at round values (1, 2 or 5 times a power of ten), labelled at the left.
    const k = 10 ** Math.floor(Math.log10(top / 2)), f = top / 2 / k, step = k * (f >= 5 ? 5 : f >= 2 ? 2 : 1);
    const ticks = Array.from({ length: Math.floor(top / step) }, (_, i) => step * (i + 1));
    $("rise-grid").replaceChildren(...ticks.map((v) => el("svg:line", { x1: 0, x2: W, y1: y(v).toFixed(1), y2: y(v).toFixed(1), "vector-effect": "non-scaling-stroke" })));
    $("rise-ticks").replaceChildren(...ticks.map((v) => el("span", { style: `top: ${(y(v) / H * 100).toFixed(2)}%` }, inWords(v).replace(/\.0(?= )/, ""))));
    $("rise-from").textContent = day(first.t);
    $("rise-title").textContent = ahead ? "The bunker keeps pulling ahead" : "The gap is closing";
    $("rise-plot").setAttribute("aria-label", `From ${inWords(first.ratio)} times on ${day(first.t)} to ${inWords(last.ratio)} times now, one step for each new best circuit.`);
  }

  // The AI leaderboard: which models made the records, as their makers report them, and apart from
  // them the tools those circuits were built in (an agent, Qiskit, the kit). A record is a circuit
  // that took its board's record and was never broken; "holds" counts the boards whose record it
  // still is. This week (Monday, UTC) or all time; a card made to be screenshotted, with its text
  // ready to post.
  function ai() {
    const d = new Date(), start = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
    const records = ORDER.flatMap((name) => {
      const e = entryOf(name) || {}, base = e.baseline && e.baseline.job_id, held = e.record && e.record.job_id;
      return (e.records || []).filter((r) => r && r.job_id !== base && !r.broken_by).map((r) => ({ name, r, holds: r.job_id === held }));
    });
    $("ai").hidden = !records.length;
    if (!records.length) return;
    const thisWeek = records.filter(({ r }) => r.finished_at >= start);
    if (state.aiWeek === null) state.aiWeek = thisWeek.length >= 3;
    const shown = state.aiWeek ? thisWeek : records;
    const first = (text) => text.split(/\s*\+\s*|\s*,\s*/)[0].replace(/\s*\(.*\)\s*$/, "").trim();
    // One name per model however it was typed: deepseek-flash is DeepSeek Flash, GPT-6.2-astra is GPT-6.2 Astra.
    const cap = (w) => w[0].toUpperCase() + w.slice(1);
    const modelOf = (r) => {
      const m = r.model ? first(r.model) : "";
      if (!m) return null;
      const gpt = m.match(/^gpt-([\d.]+)-([a-z]+)$/i), seek = m.match(/^deepseek-([a-z]+)$/i);
      return gpt ? `GPT-${gpt[1]} ${cap(gpt[2].toLowerCase())}` : seek ? `DeepSeek ${cap(seek[1].toLowerCase())}` : tools({ model: m })[0] || m;
    };
    // The tool by what it is, however its maker described it ("codex-cli gpt-6.2-astra (...)" is Codex).
    const TOOLS = [[/claude[- ]?code/i, "Claude Code"], [/codex/i, "Codex"], [/cursor/i, "Cursor"], [/deepseek/i, "DeepSeek"], [/gemini/i, "Gemini CLI"],
      [/qiskit/i, "Qiskit"], [/cirq/i, "Cirq"], [/qualtran/i, "Qualtran"], [/^qkit\b/i, "qkit"]];
    const toolOf = (r) => { const h = r.harness ? first(r.harness) : ""; return !h ? null : (TOOLS.find(([pattern]) => pattern.test(h)) || [null, tools({ harness: h })[0] || h])[1]; };
    const tally = (key) => {
      const table = new Map();
      for (const { name, r, holds } of shown) {
        const label = key(r) || "Not reported", row = table.get(label) || { records: 0, boards: new Set(), holds: 0, people: new Set() };
        row.records += 1; row.boards.add(name); if (holds) row.holds += 1; row.people.add(who(r));
        table.set(label, row);
      }
      // Not reported is no model: it goes last, unranked.
      const quiet = (label) => (label === "Not reported" ? 1 : 0);
      return [...table].sort((a, b) => quiet(a[0]) - quiet(b[0]) || b[1].records - a[1].records || b[1].holds - a[1].holds || a[0].localeCompare(b[0]));
    };
    const models = tally(modelOf), made = tally(toolOf);
    const list = (rows) => {
      // Bars against the top named entry: "Not reported" is no rival, so its bar is capped and muted.
      const most = Math.max(1, ...rows.filter(([label]) => label !== "Not reported").map(([, row]) => row.records));
      return el("ol", { class: "qx-ai-list" }, ...rows.map(([label, row], i) => el("li", { class: label === "Not reported" ? "is-quiet" : "" },
        el("span", { class: "qx-ai-rank" }, label === "Not reported" ? "" : String(i + 1)),
        el("span", { class: "qx-ai-name" }, label === "Not reported" ? el("i", {}, label) : chip(label)),
        el("b", { class: "qx-ai-n" }, fmt(row.records)),
        el("span", { class: "qx-ai-bar", "aria-hidden": "true" }, el("i", { style: `--w:${Math.min(100, (100 * row.records) / most).toFixed(1)}%` })),
        el("small", { class: "qx-ai-more" }, [`${row.boards.size} ${row.boards.size === 1 ? "board" : "boards"}`, row.holds ? `holds ${row.holds}` : null,
          `${row.people.size} ${row.people.size === 1 ? "person" : "people"}`].filter(Boolean).join(" · ")))));
    };
    const when = el("span", { class: "q-toggle is-small", role: "group", "aria-label": "Which records" },
      ...[[true, "This week"], [false, "All time"]].map(([value, text]) => {
        const b = el("button", { type: "button", "aria-pressed": String(state.aiWeek === value) }, text);
        b.addEventListener("click", () => { state.aiWeek = value; ai(); });
        return b;
      }));
    // The post, in plain text: the top models by records, and where to see the rest.
    const named3 = models.filter(([label]) => label !== "Not reported").slice(0, 3);
    const post = `Which AI makes quantum circuit records? ${state.aiWeek ? "This week" : "So far"} on quantum.provably.fast: `
      + named3.map(([label, row], i) => `${i + 1}. ${label}, ${row.records} ${row.records === 1 ? "record" : "records"}`).join("; ")
      + ". As each maker reports it. https://quantum.provably.fast/#ai";
    const copy = el("button", { type: "button", class: "q-btn" }, "Copy the post");
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(post); copy.textContent = "Copied"; } catch { copy.textContent = "Select and copy"; }
      setTimeout(() => { copy.textContent = "Copy the post"; }, 1800);
    });
    $("ai-card").replaceChildren(
      el("div", { class: "qx-weekcard-head" }, el("h2", { id: "ai-title" }, "Which AI makes the records"), when,
        el("span", { class: "q-stamp", "aria-hidden": "true" }, el("svg:svg", { class: "brand-mark", focusable: "false" }, el("svg:use", { href: "#pf-mark" })), "quantum.provably.fast")),
      el("p", { class: "qx-ai-sub" }, `${fmt(shown.length)} ${shown.length === 1 ? "record" : "records"} ${state.aiWeek ? "this week" : "so far"}, by the model each maker names. Broken records don't count.`),
      shown.length ? el("div", { class: "qx-ai-boards" },
        el("div", {}, el("h3", {}, "Models"), list(models)),
        el("div", {}, el("h3", {}, "Tools"), list(made))) : el("p", { class: "qx-ai-sub" }, "No record yet this week."),
      el("div", { class: "qx-ai-foot" }, copy));
  }

  // The records as they stand, as a LaTeX table (booktabs) and a BibTeX entry, for a paper.
  function cite() {
    const today = new Date().toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
    const tex = (text) => String(text).replace(/[_&%#]/g, "\\$&");
    const rows = ORDER.map((name) => {
      const unit = unitOf(name), e = entryOf(name) || {}, key = isHash(unit) ? "toffoli_depth" : "toffoli_count", rec = e.record || e.baseline;
      return e.baseline && rec ? `${tex(SHORT[name])} (${isHash(unit) ? "Toffoli depth" : "Toffolis"}) & ${fmt(e.baseline[key])} & ${fmt(rec[key])} & ${fmt(rec.qubits)} & ${tex(who(rec))} \\\\` : null;
    }).filter(Boolean);
    if (!rows.length) return;
    $("cite-table").textContent = ["% quantum.provably.fast, " + today + ". Needs \\usepackage{booktabs}.", "\\begin{tabular}{lrrrl}", "\\toprule",
      "Circuit & Starting circuit & Record & Qubits & By \\\\", "\\midrule", ...rows, "\\bottomrule", "\\end{tabular}"].join("\n");
    $("cite-bibtex").textContent = ["@misc{quantumprovablyfast,", "  title = {quantum.provably.fast: quantum circuits for the curves under pairing SNARKs and the hashes under STARKs},",
      "  author = {{provably.fast contributors}},", `  year = {${new Date().getUTCFullYear()}},`, "  howpublished = {\\url{https://quantum.provably.fast}},", `  note = {Accessed ${today}}`, "}"].join("\n");
  }

  // News while the page is open: the board is read again every two minutes, what changed is said in
  // a line that slides in and leaves, and the page redraws. A hidden tab reads nothing.
  const seen = () => ({ top: $("claim-ratio").textContent, count: ORDER.reduce((n, name) => n + ((entryOf(name) || {}).frontier || []).length, 0),
    firsts: new Set(state.firsts ? state.firsts.keys() : []),
    held: new Map(ORDER.map((name) => { const e = entryOf(name) || {}, r = e.record || e.baseline; return [name, r ? { job: r.job_id, who: who(r), start: !e.baseline || r.job_id === e.baseline.job_id } : null]; })) });
  function news(before, after) {
    const lines = [];
    if (before.top !== after.top) lines.push(`The number at the top moved to ${after.top}.`);
    for (const [job, f] of state.firsts) if (!before.firsts.has(job)) lines.push(`${who(f.point)} is first under ${round125(f.under)} on ${SHORT[f.name]}.`);
    for (const name of ORDER) {
      const was = before.held.get(name), now = after.held.get(name);
      // A record that falls to a break hands the crown back: nobody took it.
      const broken = was && !was.start && ((entryOf(name) || {}).frontier || []).some((p) => p.job_id === was.job && p.broken_by);
      if (broken && now && was.job !== now.job) {
        lines.push(now.start ? `${was.who}'s ${SHORT[name]} record was caught in risk review.` : `${was.who}'s ${SHORT[name]} record was caught in risk review. The crown goes back to ${now.who}.`);
        continue;
      }
      if (!now || now.start || (was && was.job === now.job)) continue;
      lines.push(was && !was.start && was.who !== now.who ? `${now.who} took the ${SHORT[name]} crown from ${was.who}.` : was && was.who === now.who ? `${now.who} lowered the ${SHORT[name]} record again.` : `${now.who} took the ${SHORT[name]} crown.`);
    }
    if (!lines.length && after.count > before.count) lines.push(`${after.count - before.count} new circuit${after.count - before.count === 1 ? "" : "s"} on the board.`);
    return lines.slice(0, 4);
  }
  function say(lines) {
    let box = $("news");
    if (!box) { box = el("div", { class: "qx-news", id: "news", role: "status", "aria-live": "polite" }); document.body.append(box); }
    lines.forEach((text, i) => setTimeout(() => { const line = el("p", {}, text); box.append(line); setTimeout(() => line.remove(), 12_000); }, i * 900));
  }
  // The board names itself (ETag): read again, an unchanged one answers 304 with no body, not 3 MB.
  let boardTag = null;
  async function readBoard() {
    try {
      const response = await fetch("/api/participation/quantum/results", { headers: { accept: "application/json", ...(boardTag ? { "if-none-match": boardTag } : {}) } });
      if (!response.ok) return null;
      const board = await response.json();
      boardTag = response.headers.get("etag");
      return board;
    } catch { return null; }
  }
  async function watch() {
    if (document.visibilityState !== "visible") return;
    const live = await readBoard();
    if (!live || !live.units) return;
    const before = seen(), stamp = (b) => ORDER.map((name) => { const e = (b.units || {})[name] || {}; return `${(e.frontier || []).length}:${(e.record || {}).job_id || ""}:${(e.breaks || []).length}`; }).join("|");
    if (stamp(live) === stamp(state.board)) return;
    state.board = live; render();
    say(news(before, seen()));
  }

  // The prompt copies in one click; a link to a folded section (#scoring) or a circuit (#u=) opens it.
  $("prompt-copy").addEventListener("click", async () => {
    const button = $("prompt-copy");
    try { await navigator.clipboard.writeText($("prompt-text").textContent); button.textContent = "Copied"; } catch { button.textContent = "Select and copy"; }
    setTimeout(() => { button.textContent = "Copy"; }, 1600);
  });
  window.addEventListener("hashchange", () => {
    const circuit = (location.hash.match(/^#u=([a-z0-9-]+)$/) || [])[1];
    if (circuit && state.units && unitOf(circuit)) { const row = $(`u-${circuit}`); row.open = true; row.scrollIntoView({ block: "start" }); return; }
    const target = document.getElementById(location.hash.slice(1));
    if (target && target.tagName === "DETAILS") { target.open = true; target.scrollIntoView({ block: "start" }); }
  });

  // Any tool that writes gates and any agent can take part. The page names some with their marks,
  // as examples, and says so: each list ends in "any other".
  for (const [id, names, rest] of [["with-tools", ["Qiskit", "Cirq", "Qualtran", "OpenQASM 3", "Claude", "OpenAI", "Gemini"], "any other"]]) {
    $(id).replaceChildren(...names.map(chip), el("span", { class: "qx-chip is-open" }, rest));
  }

  // The held-out seeds, from the platform's list: the one in use by its SHA-256, the retired ones in
  // full, newest first. The page ships with the list as it was built.
  async function seeds() {
    const list = await json("/api/participation/quantum/seeds");
    if (!list || !list.current || !Array.isArray(list.retired)) return;
    const hex = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    const until = (ms) => `${day(ms)} ${new Date(ms).getUTCFullYear()}, ${new Date(ms).toISOString().slice(11, 16)} UTC`;
    const rows = [hex(list.current.sha256) ? el("li", {}, `Seed ${list.current.number}, in use: SHA-256 `, el("code", {}, list.current.sha256)) : null,
      ...list.retired.filter((r) => hex(r.seed) && Number.isFinite(r.until)).map((r) => el("li", {}, `Seed ${r.number}, until ${until(r.until)}: `, el("code", {}, r.seed)))];
    $("seeds").replaceChildren(...rows.filter(Boolean));
  }
  async function main() {
    seeds();
    // The three reads start together: the board draws from the copy made at build, then the live one.
    const [units, atBuild, results] = [json("/data/units.json"), json("/data/board-at-build.json"), readBoard()];
    state.units = await units;
    if (!state.units) { $("unit-list").replaceChildren(el("p", { class: "qx-empty" }, el("b", {}, "The board could not be read just now."), el("span", {}, "Reload in a minute."))); return; }
    const built = await atBuild;
    if (built && built.rows) {
      state.board = { units: Object.fromEntries(built.rows.map((r) => [r.unit, r.toffoli_count === null ? null : {
        record: { toffoli_count: r.toffoli_count, qubits: r.qubits, toffoli_depth: r.toffoli_depth, job_id: "built" },
        baseline: { toffoli_count: r.toffoli_count, qubits: r.qubits, toffoli_depth: r.toffoli_depth, job_id: "built" }, records: [], attack_count: r.attacks,
        fewest: r.fewest ? { ...r.fewest, job_id: "built-fewest" } : null, frontier: [], breaks: [] }])) };
    }
    render();
    const live = await results;
    if (live && live.units) { state.board = live; render(); }
    setInterval(watch, 120_000);
    const folded = document.getElementById(location.hash.slice(1));
    if (folded && folded.tagName === "DETAILS") folded.open = true;
  }
  main();
})();
