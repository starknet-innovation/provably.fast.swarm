// quantum.provably.fast/circuit?job=ID (or ?unit=NAME for a board's starting circuit): one circuit,
// answered the way a reader asks. Who made it and what it cut; its numbers beside the circuit it
// beat and the starting circuit; how its board is ranked; what it is made of, subroutine by
// subroutine, and what changed against the one it beat; and, for a starting circuit, the code that
// builds it. The circuit files are the ones the evaluator scored, read from the public results.
(() => {
  "use strict";
  const { $, el, json, fmt, short, pct, day, when, SHORT, USED, who, face, mark, made, fromPapers } = window.Q;
  const SOURCE = { modmul: "units/modmul.py", modinv: "units/modinv.py", ecadd: "units/ecadd.py", blake2s: "units/blake2s.py", poseidon2_m31: "units/poseidon2.py" };
  const isHash = (unit) => unit.rank[0] === "toffoli_depth";
  const signed = (now, was) => { const d = (100 * (now - was)) / was; return Math.abs(d) < 0.005 ? "same" : `${d < 0 ? "-" : "+"}${pct(Math.abs(d))}`; };

  // A circuit file as text: gzip or plain, as it was sent.
  async function circuitText(path) {
    const response = await fetch(path, { headers: { accept: "application/gzip, text/plain" } });
    if (!response.ok) throw new Error(String(response.status));
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes[0] !== 0x1f || bytes[1] !== 0x8b) return new TextDecoder().decode(bytes);
    return new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  }

  // The parts of a circuit: its subroutines (DEF ... END) and its top level. For each, the Toffolis
  // written in it, how many times it runs once every CALL is followed, and so the Toffolis it
  // accounts for. A static count: a gate under a measured condition counts as written.
  function parts(text) {
    const main = { name: "top level", qubits: null, own: 0, calls: new Map() };
    const defs = new Map();
    let at = main;
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      if (!line || line[0] === "#") continue;
      const space = line.indexOf(" ");
      const op = space < 0 ? line : line.slice(0, space);
      if (op === "DEF") { const [, name, qubits] = line.split(" "); at = { name, qubits: Number(qubits), own: 0, calls: new Map() }; defs.set(name, at); }
      else if (op === "END") at = main;
      else if (op === "CCX" || op === "CCZ") at.own += 1;
      else if (op === "CALL") { const name = line.split(" ", 2)[1]; at.calls.set(name, (at.calls.get(name) || 0) + 1); }
    }
    const runs = new Map([[main.name, 1]]);
    const follow = (part, times) => { for (const [name, n] of part.calls) { const sub = defs.get(name); if (sub) { runs.set(name, (runs.get(name) || 0) + times * n); follow(sub, times * n); } } };
    follow(main, 1);
    const list = [main, ...defs.values()].map((p) => ({ name: p.name, qubits: p.qubits, own: p.own, runs: runs.get(p.name) || 0, total: p.own * (runs.get(p.name) || 0) }))
      .filter((p) => p.total > 0);
    return { list, toffolis: list.reduce((n, p) => n + p.total, 0) };
  }

  const card = (title, ...children) => el("section", { class: "qc-card" }, el("h2", {}, title), ...children);

  function numbers(p, beat, start) {
    const rows = [["Toffolis", "toffoli_count"], ["Qubits", "qubits"], ["Toffoli depth", "toffoli_depth"]];
    const others = [beat && beat.job_id !== p.job_id ? ["The one it beat", beat] : null, start && start.job_id !== p.job_id ? ["Starting circuit", start] : null].filter(Boolean);
    return card("Its numbers", el("div", { class: "qc-scroll" }, el("table", { class: "qc-table" },
      el("thead", {}, el("tr", {}, el("th", {}, ""), el("th", {}, "This circuit"), ...others.map(([label, o]) => el("th", {}, label, el("small", {}, who(o)))))),
      el("tbody", {}, ...rows.map(([label, key]) => el("tr", {}, el("th", {}, label), el("td", {}, el("b", {}, fmt(p[key]))),
        ...others.map(([, o]) => { const d = typeof o[key] === "number" && typeof p[key] === "number" ? signed(p[key], o[key]) : ""; return el("td", {}, fmt(o[key]), d ? el("small", { class: d[0] === "-" ? "is-down" : d[0] === "+" ? "is-up" : "" }, d === "same" ? "same" : `${d.slice(1)} ${d[0] === "-" ? "less" : "more"} here`) : null); })))))));
  }

  function made_of(mine, theirs, beatWho) {
    const before = theirs ? new Map(theirs.list.map((x) => [x.name, x])) : null;
    const names = [...mine.list.map((x) => x.name), ...(theirs ? theirs.list.filter((x) => !mine.list.some((m) => m.name === x.name)).map((x) => x.name) : [])];
    const now = new Map(mine.list.map((x) => [x.name, x]));
    const top = Math.max(...mine.list.map((x) => x.total), ...(theirs ? theirs.list.map((x) => x.total) : [0]), 1);
    const state = (name) => { if (!before) return null; const a = before.get(name), b = now.get(name); return !a ? ["new", "is-new"] : !b ? ["removed", "is-gone"] : a.total !== b.total || a.own !== b.own ? [signed(b.total, a.total || 1), b.total < a.total ? "is-down" : "is-up"] : ["same", ""]; };
    const rows = names.map((name) => ({ name, a: before && before.get(name), b: now.get(name) })).sort((x, y) => ((y.b || y.a).total) - ((x.b || x.a).total));
    const line = ({ name, a, b }) => { const s = state(name); return el("tr", { class: b ? "" : "is-gone" },
      el("th", {}, el("code", {}, name)),
      el("td", {}, b ? el("span", { class: "qc-share" }, el("i", { style: `--w:${Math.max(1, (100 * b.total) / top)}%` }), fmt(b.total)) : ""),
      before ? el("td", {}, a ? fmt(a.total) : "") : null, s ? el("td", {}, s[0] === "same" ? el("small", {}, "same") : el("small", { class: s[1] }, s[0])) : null); };
    const body = el("tbody", {}, ...rows.slice(0, 10).map(line));
    const more = rows.length > 10 ? el("button", { type: "button", class: "qx-more-btn" }, `Show all ${fmt(rows.length)}`) : null;
    if (more) more.addEventListener("click", () => { body.replaceChildren(...rows.map(line)); more.remove(); });
    return card(before ? "What changed" : "What it is made of",
      el("p", { class: "qc-note" }, before ? `Its subroutines, beside the one it beat (${beatWho}). ${fmt(mine.toffolis)} Toffolis as written; the evaluator counts the ones that run.`
        : `Its subroutines. ${fmt(mine.toffolis)} Toffolis as written; the evaluator counts the ones that run.`),
      el("div", { class: "qc-scroll" }, el("table", { class: "qc-table qc-parts" },
        el("thead", {}, el("tr", {}, el("th", {}, "Part"), el("th", {}, "Toffolis"), before ? el("th", {}, "Before") : null, before ? el("th", {}, "") : null)), body)),
      more);
  }

  async function source(unit, name) {
    const file = SOURCE[unit.kind];
    if (!file) return null;
    const response = await fetch(`/kit/src/${file}`).catch(() => null);
    if (!response || !response.ok) return null;
    return card("The code that builds it", el("p", { class: "qc-note" }, "The kit builds it:"),
      el("pre", { class: "qc-cmd" }, `python3 -m qkit build ${name} -o start.kmx.gz`),
      el("pre", { class: "qc-code" }, await response.text()),
      el("p", { class: "qc-more" }, el("a", { class: "qx-link", href: `/kit/src/${file}` }, file.split("/").pop()), el("a", { class: "qx-link", href: "/kit/src/arith.py" }, "arith.py"), el("a", { class: "qx-link", href: "/kit/src/circuit.py" }, "circuit.py"), el("a", { class: "qx-link", href: "/kit/qkit-kit.zip" }, "The whole kit")));
  }

  async function main() {
    const query = new URLSearchParams(location.search);
    const [units, board] = await Promise.all([json("/data/units.json"), json("/api/participation/quantum/results")]);
    const box = $("circuit");
    if (!units || !board || !board.units) { box.replaceChildren(el("p", { class: "qx-empty" }, el("b", {}, "The board could not be read just now."), el("span", {}, "Reload in a minute."))); return; }
    let name = query.get("unit"), p = null;
    if (name && board.units[name]) p = board.units[name].baseline;
    else for (const [unit, entry] of Object.entries(board.units)) { const hit = (entry.frontier || []).find((x) => x.job_id === query.get("job")); if (hit) { name = unit; p = hit; } }
    if (!p || !units.units[name]) { box.replaceChildren(el("p", { class: "qx-empty" }, el("b", {}, "No such circuit."), el("span", {}, el("a", { class: "qx-link", href: "/#frontier" }, "See the frontier")))); return; }
    const unit = units.units[name], entry = board.units[name], start = entry.baseline;
    const key = isHash(unit) ? "toffoli_depth" : "toffoli_count", measure = isHash(unit) ? "Toffoli depth" : "Toffolis";
    const earlier = (entry.frontier || []).filter((x) => x.finished_at < p.finished_at && typeof x[key] === "number").sort((a, b) => a[key] - b[key] || a.finished_at - b.finished_at);
    const beat = earlier[0] || null;
    const isStart = start && p.job_id === start.job_id;
    const cut = beat && p[key] < beat[key] ? (100 * (beat[key] - p[key])) / beat[key] : 0;
    document.title = `${SHORT[name]} by ${who(p)} | quantum.provably.fast`;
    box.replaceChildren(
      el("header", { class: "qc-head" },
        el("p", { class: "qc-unit" }, mark(USED[name]), `${SHORT[name]} · ${USED[name]}`),
        el("h1", {}, isStart ? "The starting circuit" : cut ? el("span", {}, isHash(unit) ? "Down by " : "Cut by ", el("b", { class: "qc-cut" }, isHash(unit) ? fmt(beat[key] - p[key]) : pct(cut))) : "A circuit on the frontier"),
        el("p", { class: "qc-line" }, ...(isStart ? ["Built", ...fromPapers(name), ", with no tricks. Every record on this board is measured against it."] : [
           cut ? `${short(beat[key])} to ${short(p[key])} ${measure}, against ${beat.job_id === start.job_id ? "the starting circuit" : `${who(beat)}'s record`}.` : (p.title || "")])),
        el("div", { class: "qc-who" }, face(p, 40), el("span", {}, el("b", {}, who(p)), el("small", {}, ...made(p), `${when(p.finished_at)} UTC`)),
          el("a", { class: "q-btn", href: p.circuit_path }, "Download the circuit")),
        !isStart && p.title ? el("p", { class: "qc-title" }, "The maker's note: ", el("q", {}, p.title)) : null,
        // The lead it tests: the idea, written down in the arena's research graph.
        p.lead ? el("p", { class: "qc-title" }, "The idea it tests: ", el("a", { class: "qx-link", href: `/workshop#/workshop?node=${p.lead.record_id}` }, p.lead.title || "its lead")) : null),
      numbers(p, beat, start),
      el("p", { class: "qc-wait", id: "parts-wait" }, "Reading the circuit file."));
    // The two circuit files are read together: 1.6 to 1.9 MB each, 4 to 9 s each one after the other.
    try {
      const [mine, theirs] = await Promise.all([circuitText(p.circuit_path), beat && !isStart ? circuitText(beat.circuit_path) : null]);
      $("parts-wait").replaceWith(made_of(parts(mine), theirs === null ? null : parts(theirs), beat ? who(beat) : ""));
    } catch { $("parts-wait").textContent = "The circuit file could not be read just now. Its download link above still works."; }
    if (isStart) { const code = await source(unit, name); if (code) box.append(code); }
  }
  main();
})();
