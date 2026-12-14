#!/usr/bin/env node
// The season-1 report (internal #645): four public pages. Prose is hand-written in
// src/retrospective/report/; every number comes from season1.json ({{v:path}},
// {{fact:…}}) and every citation ([[id]]) must name a source in the pinned
// inputs, or the build fails.
import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const DATA = resolve(ROOT, "../artifacts/retrospective/season-1");
export const REPORT_DIR = "retrospective/season-1/report";
// Citations to the maintainers' own exports (job ledger, page requests): checked, never linked.
const MAINTAINER_EXPORTS = new Set(["export", "pageviews"]);
export const OUTPUT = `${REPORT_DIR}/index.html`;
// The report's pages: src/retrospective/report/<name>.html under the shared _header.html.
export const REPORT_PAGES = [
  { name: "overview", dir: "", title: "Overview", description: "The maintainers' retrospective of season 1: what moved the Stwo whole-proof frontier, what didn't, and how far it generalises." },
  { name: "mechanisms", dir: "mechanisms/", title: "Mechanisms", description: "Season 1, change by change: the seven kinds of change behind the Stwo whole-proof frontier, each proof byte-identical, and what the gate measured." },
  { name: "findings", dir: "findings/", title: "Findings", description: "Season 1's findings: where Stwo's proof time goes, from Merkle commitment to BLAKE2s, and the measured negatives behind each lesson." },
  { name: "record", dir: "record/", title: "Record", description: "Season 1's record: who moved the Stwo whole-proof frontier, step by step, each frontier built on the one before." },
];
const STWO = "https://stwo.provably.fast";
const FORK = "https://github.com/starknet-innovation/proving/commit";
const GIB = 2 ** 30;
const escape = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const day = (iso) => new Date(iso).toISOString().slice(0, 10);
const short = (sha) => sha.slice(0, 8);
const fixed = (value, digits) => Number(value).toFixed(digits);

// Sources outside this repository, pinned to exact commits (src/retrospective/external-sources.json).
export function externalSources(registry) {
  if (registry?.schema_version !== 1 || typeof registry.repositories !== "object" || !Array.isArray(registry.sources)) throw new Error("invalid external sources");
  const out = new Map();
  for (const source of registry.sources) {
    const repository = registry.repositories[source.repository];
    if (!repository || !/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repository.url) || !/^[0-9a-f]{40}$/.test(repository.commit)) throw new Error(`external source ${source.id} names no pinned repository`);
    if (!/^[a-z0-9-]+$/.test(source.id) || out.has(`ext:${source.id}`) || !/^[\w./-]+$/.test(source.path) || source.path.includes("..") || typeof source.label !== "string") throw new Error(`invalid external source ${source.id}`);
    out.set(`ext:${source.id}`, { url: `${repository.url}/blob/${repository.commit}/${source.path}`, label: `${source.label} (${repository.url.split("/").pop()} @ ${repository.commit.slice(0, 8)})` });
  }
  return out;
}

// Every ID a citation may name, with the public page it links to.
export function citableSources(season1, publicDocuments, external = new Map()) {
  const sources = new Map(external);
  const add = (id, url, label) => { if (!sources.has(id)) sources.set(id, { url, label }); };
  for (const document of publicDocuments) {
    for (const record of document.records ?? []) add(record.record_id, `${STWO}/#/workshop?node=${record.record_id}`, `Graph record: ${record.title}`);
    for (const thread of document.threads ?? []) add(thread.thread_id, `${STWO}/threads/${thread.thread_id}`, `Thread: ${thread.title}`);
    for (const post of document.posts ?? []) if (post.author) add(post.post_id, `${STWO}/threads/${post.thread_id}`, `Post in thread ${post.thread_id}`);
  }
  for (const { reported_values: entry } of season1.frontier_lineage) add(`commit:${entry.commit}`, `${FORK}/${entry.commit}`, `Frontier commit ${short(entry.commit)}`);
  for (const { reported_values: row } of season1.leaderboard_observations) add(`result:${row.result_digest}`, `${STWO}/#/records/${row.result_digest}`, `Leaderboard result ${row.result_digest.slice(0, 12)}`);
  return sources;
}

function value(season1, path) {
  const found = path.split(".").reduce((node, key) => (node !== null && typeof node === "object" && key in node ? node[key] : undefined), season1);
  if (typeof found === "number") return Number.isInteger(found) ? found.toLocaleString("en-GB") : fixed(found, 3);
  if (typeof found === "string") return escape(found);
  throw new Error(`unknown or non-scalar report value ${path}`);
}

// Frontier steps in order, each with its recorded date and whether the memory track had begun.
export function frontierSteps(season1) {
  const activity = season1.public_activity;
  const recorded = new Map(activity.frontier_recorded.map((entry) => [entry.frontier, entry]));
  const memoryRule = activity.rule_changes.find((change) => change.pr === 538);
  if (!memoryRule) throw new Error("the memory-track rule (internal #538) is missing from the rule changes");
  if (season1.frontier_lineage.length < 2) throw new Error("the frontier history needs a base and at least one step");
  return season1.frontier_lineage.map(({ reported_values: entry }, index) => {
    const when = recorded.get(entry.commit);
    if (!when) throw new Error(`frontier ${short(entry.commit)} has no recorded date`);
    return { index, ...entry, recordedAt: when.recorded_at, backfilled: when.backfilled,
             memoryTrack: !when.backfilled && Date.parse(when.recorded_at) > Date.parse(memoryRule.committed_at) };
  });
}

// An axis that holds every value: the default range, widened to the next 0.1 when data falls outside it.
export function ratioRange(values, low, high) {
  if (values.some((v) => typeof v !== "number" || !Number.isFinite(v) || v <= 0)) throw new Error("invalid ratio for a chart");
  if (!values.length) return [low, high];
  return [Math.min(low, Math.floor(Math.min(...values) * 10) / 10), Math.max(high, Math.ceil(Math.max(...values) * 10) / 10)];
}

function gridLines(low, high, x1, x2, y) {
  const lines = [];
  for (let r = Math.ceil(low * 5) / 5; r <= high + 1e-9; r = Math.round((r + 0.2) * 10) / 10) {
    lines.push(`<line class="rc-grid" x1="${x1}" x2="${x2}" y1="${y(r)}" y2="${y(r)}"/><text class="rc-tick" x="${x1 - 8}" y="${y(r) + 4}" text-anchor="end">${fixed(r, 1)}×</text>`);
  }
  return lines.join("");
}


// The frontier timeline: proof time above, gate peak memory below, on one shared step axis. Each
// frontier holds until the next promotion, so both are drawn as steps. Two measures, two panels;
// never two scales on one axis.
function timelineChart(steps, ledger, base) {
  const width = 720, left = 58, right = 30, plotW = width - left - right;
  const x = (i) => left + (i * plotW) / (steps.length - 1);
  const split = steps.find((step) => step.memoryTrack);
  const promoted = new Map((ledger?.promotions ?? []).map((entry) => [entry.frontier, entry]));
  const panels = [];
  let top = 58;
  const panel = (height, values, { low, high, ticks, tick, value, unit, reference, labels, tone }) => {
    const y = (v) => top + ((high - v) * height) / (high - low);
    const grid = ticks.map((t) => `<line class="rc-grid" x1="${left}" x2="${left + plotW}" y1="${y(t).toFixed(1)}" y2="${y(t).toFixed(1)}"/><text class="rc-tick" x="${left - 8}" y="${(y(t) + 4).toFixed(1)}" text-anchor="end">${tick(t)}</text>`).join("");
    const ref = reference === undefined ? "" : `<line class="rc-ref" x1="${left}" x2="${left + plotW}" y1="${y(reference.value).toFixed(1)}" y2="${y(reference.value).toFixed(1)}"/><text class="rc-ref-label" x="${(left + plotW * 0.28).toFixed(1)}" y="${(y(reference.value) - 7).toFixed(1)}">${reference.label}</text>`;
    // A step path through the known values; a step with no value breaks the line.
    let path = "", previous = null;
    values.forEach((v, i) => {
      if (v === null) { previous = null; return; }
      if (previous === null) path += `M${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      else path += `H${x(i).toFixed(1)}V${y(v).toFixed(1)}`;
      previous = v;
    });
    const last = values.length - 1;
    if (previous !== null) path += `H${(x(last) + 10).toFixed(1)}`;
    const marks = values.map((v, i) => {
      const step = steps[i];
      const title = escape(`Step ${i} · ${short(step.commit)} · ${v === null ? "not measured" : `${value(v)}${unit}`}${step.backfilled ? " · date backfilled" : ` · recorded ${day(step.recordedAt)}`}`);
      if (v === null) return `<a href="${FORK}/${step.commit}"><title>${title}</title><circle class="rc-hit" cx="${x(i).toFixed(1)}" cy="${(top + height).toFixed(1)}" r="11"/><circle class="rc-dot is-untimed" cx="${x(i).toFixed(1)}" cy="${(top + height).toFixed(1)}" r="3.5"/></a>`;
      return `<a href="${FORK}/${step.commit}"><title>${title}</title><circle class="rc-hit" cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="11"/><circle class="rc-dot ${step.memoryTrack ? "is-memory" : "is-time"}" cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="4.5"/></a>`;
    }).join("");
    // A label on the last step is right-aligned so it stays inside the chart.
    const notes = labels.map(({ index, text, below }) => `<text class="rc-annot" x="${(x(index) + (index === last ? 6 : 0)).toFixed(1)}" y="${(y(values[index]) + (below ? 20 : -12)).toFixed(1)}" text-anchor="${index === last ? "end" : "middle"}">${text}</text>`).join("");
    panels.push(`<g class="rc-panel ${tone}"><text class="rc-panel-title" x="${left}" y="${(top - 12).toFixed(1)}">${unit === "×" ? "Proof time, × the unmodified prover" : "Peak memory at the gate, GiB"}</text>${grid}${ref}<path class="rc-step-line" d="${path}"/>${marks}${notes}</g>`);
    top += height + 54;
  };
  const times = steps.map((step) => (typeof step.ratio === "number" ? step.ratio : null));
  const timed = times.map((v, i) => [v, i]).filter(([v]) => v !== null);
  const best = timed.filter(([, i]) => !steps[i].memoryTrack).reduce((low, item) => (item[0] < low[0] ? item : low));
  const [low, high] = ratioRange(timed.map(([v]) => v), 0.4, 1.05);
  panel(170, times, { low, high, ticks: [0.4, 0.6, 0.8, 1.0].filter((t) => t >= low && t <= high), tick: (v) => `${fixed(v, 1)}×`, value: (v) => fixed(v, 3), unit: "×",
    reference: { value: 1, label: "unmodified prover" }, tone: "is-timepanel",
    labels: [{ index: best[1], text: `${fixed(best[0], 3)}× fastest`, below: true }, { index: steps.length - 1, text: `${fixed(times.at(-1), 3)}× final` }] });
  if (ledger) {
    const peaks = steps.map((step) => (promoted.get(step.commit)?.peak_memory_bytes ? promoted.get(step.commit).peak_memory_bytes / GIB : null));
    const known = peaks.map((v, i) => [v, i]).filter(([v]) => v !== null);
    if (known.length) {
      const maxGib = Math.ceil(Math.max(...known.map(([v]) => v)) / 2) * 2;
      const first = known[0], last = known.at(-1);
      panel(150, peaks, { low: 0, high: maxGib, ticks: Array.from({ length: maxGib / 2 + 1 }, (_, i) => i * 2), tick: (v) => String(v), value: (v) => fixed(v, 2), unit: " GiB", tone: "is-peakpanel",
        labels: [{ index: first[1], text: `${fixed(first[0], 2)} GiB` }, { index: last[1], text: `${fixed(last[0], 2)} GiB final` }] });
    }
  }
  const bottom = top - 54 + 26;
  const height = bottom + 26;
  const band = split ? `<rect class="rc-track-band" x="${(x(split.index) - plotW / (steps.length - 1) / 2).toFixed(1)}" y="22" width="${(left + plotW - x(split.index) + plotW / (steps.length - 1) / 2 + 10).toFixed(1)}" height="${(bottom - 22).toFixed(1)}"/><text class="rc-track-label" x="${(x(split.index) - plotW / (steps.length - 1) / 2 + 8).toFixed(1)}" y="16">Memory track →</text><text class="rc-track-label" x="${left}" y="16">← Time track</text>` : "";
  const ticks = steps.map((step) => `<text class="rc-tick" x="${x(step.index).toFixed(1)}" y="${(bottom + 4).toFixed(1)}" text-anchor="middle">${step.index}</text>`).join("");
  return `<figure class="rc-figure"><svg class="rc-chart" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="rc-timeline-title"><title id="rc-timeline-title">Frontier timeline: proof time${ledger ? " and gate peak memory" : ""} of each promoted frontier, by step</title>${band}${panels.join("")}${ticks}<text class="rc-axis" x="${(left + plotW / 2).toFixed(1)}" y="${(height - 4).toFixed(1)}" text-anchor="middle">frontier step</text></svg><figcaption>Each frontier holds until the next promotion, so both measures are drawn as steps. Proof time is a multiple of the unmodified prover's (lower is faster); peak memory is the promoting job's gate measurement. Hollow marks were promoted without a measurement. From step ${split ? split.index : "–"} the objective was peak memory within the unmodified prover's time, so time rises again by design. Hover a mark for its commit; the <a href="${base}record/#s3">full lineage table</a> is on the Record page.</figcaption></figure>`;
}

function activityChart(activity, opened, closed, ledger, views) {
  const days = [];
  for (let at = Date.parse(`${opened}T00:00:00Z`); at <= Date.parse(`${closed}T00:00:00Z`); at += 86_400_000) days.push(new Date(at).toISOString().slice(0, 10));
  const series = [...(ledger ? [["Submitted jobs", ledger.jobs.by_day, "is-jobs"]] : []),
    ["Graph records admitted", activity.graph.by_admitted_day, "is-graph"], ["Bulletin posts", activity.threads.posts_by_day, "is-posts"],
    ...(views ? [["Site page requests", views.site_pages_by_day, "is-pages"]] : [])];
  const width = 720, band = 92, left = 52, right = 16, top = 16, rules = 34;
  const height = top + band * series.length + rules + 24;
  const step = (width - left - right) / days.length;
  const bars = series.map(([label, counts, tone], row) => {
    const max = Math.max(1, ...days.map((d) => counts[d] ?? 0));
    const base = top + band * (row + 1) - 18;
    const rects = days.map((d, i) => {
      const n = counts[d] ?? 0;
      const h = (n / max) * (band - 34);
      return `<rect class="rc-bar ${tone}" x="${(left + i * step + 1).toFixed(1)}" y="${(base - h).toFixed(1)}" width="${(step - 2).toFixed(1)}" height="${h.toFixed(1)}"><title>${d}: ${n}</title></rect>`;
    }).join("");
    return `<text class="rc-label" x="${left}" y="${base - band + 30}">${label} (max ${max} a day)</text><line class="rc-grid" x1="${left}" x2="${width - right}" y1="${base}" y2="${base}"/>${rects}`;
  }).join("");
  const ruleY = top + band * series.length + 4;
  const marks = activity.rule_changes.map((change, i) => {
    const at = (Date.parse(change.committed_at) - Date.parse(`${days[0]}T00:00:00Z`)) / 86_400_000;
    if (at < 0 || at > days.length) return "";
    return `<a href="#rule-${i + 1}"><title>${escape(`${i + 1}. ${change.title}`)}</title><line class="rc-rule" x1="${(left + at * step).toFixed(1)}" x2="${(left + at * step).toFixed(1)}" y1="${ruleY}" y2="${ruleY + 14}"/><text class="rc-tick" x="${(left + at * step).toFixed(1)}" y="${ruleY + 26}" text-anchor="middle">${i + 1}</text></a>`;
  }).join("");
  const dayTicks = days.filter((_, i) => i % 2 === 0).map((d) => `<text class="rc-tick" x="${(left + (days.indexOf(d) + 0.5) * step).toFixed(1)}" y="${height - 4}" text-anchor="middle">${d.slice(5)}</text>`).join("");
  return `<figure class="rc-figure"><svg class="rc-chart" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="rc-activity-title"><title id="rc-activity-title">Daily public activity with rule changes</title>${bars}<text class="rc-label" x="${left - 8}" y="${ruleY + 12}" text-anchor="end">rules</text>${marks}${dayTicks}</svg><figcaption>Public research activity per UTC day. Numbered ticks are the rule and gate changes in the table below. ${ledger ? "Submitted jobs come from the maintainer export." : "Submission volume is pending the maintainer export."}</figcaption></figure>`;
}

function scatterChart(observations) {
  const rows = observations.map(({ reported_values: row }) => row).filter((row) => row.peak_memory_bytes && typeof row.ratio === "number");
  const width = 720, height = 300, left = 56, right = 16, top = 16, bottom = 44;
  const peaks = rows.map((row) => row.peak_memory_bytes / GIB);
  const maxPeak = Math.ceil(Math.max(2, ...peaks));
  const [low, high] = ratioRange(rows.map((row) => row.ratio), 0.4, 1.1);
  const x = (gib) => left + (gib / maxPeak) * (width - left - right);
  const y = (r) => top + ((high - r) * (height - top - bottom)) / (high - low);
  const grid = gridLines(low, high, left, width - right, y);
  const xticks = Array.from({ length: maxPeak + 1 }, (_, g) => g).filter((g) => maxPeak <= 8 || g % 2 === 0).map((g) => `<text class="rc-tick" x="${x(g)}" y="${height - bottom + 18}" text-anchor="middle">${g}</text>`).join("");
  const dots = rows.map((row) => `<a href="${STWO}/#/records/${row.result_digest}"><title>${escape(`${fixed(row.peak_memory_bytes / GIB, 2)} GiB, ${fixed(row.ratio, 3)}× time (${row.status})`)}</title><circle class="rc-dot${row.status === "VALID_NOT_FASTER" ? " is-untimed" : ""}" cx="${x(row.peak_memory_bytes / GIB).toFixed(1)}" cy="${y(row.ratio).toFixed(1)}" r="5"/></a>`).join("");
  return `<figure class="rc-figure"><svg class="rc-chart" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="rc-scatter-title"><title id="rc-scatter-title">Peak memory against proof time, leaderboard results</title>${grid}${xticks}${dots}<text class="rc-axis" x="${(left + width - right) / 2}" y="${height - 6}" text-anchor="middle">peak memory (GiB)</text></svg><figcaption>Peak memory against proof time for the ${rows.length} results retained on the public leaderboard snapshot. This is the top of the board, not the season's submissions; the full scatter needs the maintainer export.</figcaption></figure>`;
}

function lineageTable(steps, ledger) {
  const promoted = new Map((ledger?.promotions ?? []).map((entry) => [entry.frontier, entry]));
  // Only a consented login is ever named; every other promotion reads "not public".
  const by = (step) => {
    if (!step.job) return "–";
    const entry = promoted.get(step.commit);
    if (!entry) throw new Error(`frontier ${short(step.commit)} has no promotion in the ledger`);
    return entry.github_login ? `<a href="https://github.com/${escape(entry.github_login)}">${escape(entry.github_login)}</a>` : "not public";
  };
  const peak = (step) => (promoted.get(step.commit)?.peak_memory_bytes ? `${fixed(promoted.get(step.commit).peak_memory_bytes / GIB, 2)} GiB` : "–");
  const rows = steps.map((step) => `<tr><td>${step.index}</td><td><a href="${FORK}/${step.commit}"><code>${short(step.commit)}</code></a></td><td>${step.parent ? `<code>${short(step.parent)}</code>` : "–"}</td><td>${step.backfilled ? `by ${day(step.recordedAt)} (backfilled)` : day(step.recordedAt)}</td><td>${typeof step.ratio === "number" ? `${fixed(step.ratio, 3)}×` : "not timed"}</td>${ledger ? `<td>${peak(step)}</td>` : ""}<td>${step.memoryTrack ? "memory" : "time"}</td>${ledger ? `<td>${by(step)}</td>` : ""}<td>${step.write_up ? `<a href="${STWO}/threads/${step.write_up}">write-up</a>` : "–"}</td></tr>`).join("");
  return `<div class="rc-scroll"><table class="data"><caption>Promoted frontiers. Dates are when each step was recorded in this repository; the first steps were backfilled together.${ledger ? " Peak is the promoting job's gate measurement; a name appears only where the account chose a public profile." : ""}</caption><thead><tr><th scope="col">Step</th><th scope="col">Commit</th><th scope="col">Built on</th><th scope="col">Recorded</th><th scope="col">Time</th>${ledger ? '<th scope="col">Peak</th>' : ""}<th scope="col">Track</th>${ledger ? '<th scope="col">Promoted by</th>' : ""}<th scope="col">Write-up</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}


// Every measured job of the season: peak against time relative to that job's own frontier.
function ledgerScatterChart(ledger) {
  const rows = ledger.measured.filter((row) => row.peak_memory_bytes && typeof row.measured_ratio === "number");
  const width = 720, height = 300, left = 56, right = 16, top = 16, bottom = 44;
  const maxPeak = Math.ceil(Math.max(2, ...rows.map((row) => row.peak_memory_bytes / GIB)));
  const [low, high] = ratioRange(rows.map((row) => row.measured_ratio), 0.6, 1.4);
  const x = (gib) => left + (gib / maxPeak) * (width - left - right);
  const y = (r) => top + ((high - r) * (height - top - bottom)) / (high - low);
  const xticks = Array.from({ length: maxPeak + 1 }, (_, g) => g).filter((g) => maxPeak <= 8 || g % 2 === 0).map((g) => `<text class="rc-tick" x="${x(g)}" y="${height - bottom + 18}" text-anchor="middle">${g}</text>`).join("");
  const dots = rows.map((row) => `<circle class="rc-dot${row.state === "MEASURED_IMPROVEMENT" ? "" : " is-untimed"}" cx="${x(row.peak_memory_bytes / GIB).toFixed(1)}" cy="${y(row.measured_ratio).toFixed(1)}" r="4"><title>${escape(`${fixed(row.peak_memory_bytes / GIB, 2)} GiB, ${fixed(row.measured_ratio, 3)}× its frontier (${row.state})`)}</title></circle>`).join("");
  return `<figure class="rc-figure"><svg class="rc-chart" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="rc-ledger-title"><title id="rc-ledger-title">Peak memory against time, every measured job</title>${gridLines(low, high, left, width - right, y)}<line class="rc-split" x1="${left}" x2="${width - right}" y1="${y(1)}" y2="${y(1)}"/>${xticks}${dots}<text class="rc-axis" x="${(left + width - right) / 2}" y="${height - 6}" text-anchor="middle">peak memory (GiB)</text></svg><figcaption>Each of the ${rows.length} measured jobs that reported both a time and a peak (of ${ledger.measured.length} measured). Time is relative to the frontier the job was measured against, so points from different frontiers share an axis but not a baseline; the dashed line is that frontier. Filled points are measured improvements.</figcaption></figure>`;
}

// The season's verdicts: every job's final state, rejections by phase, and the commonest reasons.
function verdictTable(ledger) {
  const stateRows = Object.entries(ledger.jobs.by_state).sort((a, b) => b[1] - a[1]).map(([state, n]) => `<tr><td>${escape(state)}</td><td>${n.toLocaleString("en-GB")}</td><td>${fixed((100 * n) / ledger.jobs.total, 1)}%</td></tr>`).join("");
  const phases = Object.entries(ledger.jobs.rejected_by_phase).sort((a, b) => b[1] - a[1]).map(([phase, n]) => `${phase === "None" ? "no phase recorded" : escape(phase.toLowerCase())} ${n.toLocaleString("en-GB")}`).join(", ");
  const reasons = Object.entries(ledger.jobs.by_reason_code).filter(([code]) => code !== "None").sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 10).map(([code, n]) => `<li><code>${escape(code)}</code> ${n.toLocaleString("en-GB")}</li>`).join("");
  return `<div class="rc-scroll"><table class="data"><caption>Final state of every season-1 job.</caption><thead><tr><th scope="col">State</th><th scope="col">Jobs</th><th scope="col">Share</th></tr></thead><tbody>${stateRows}</tbody></table></div>${phases ? `<p>Rejections by phase: ${phases}.</p>` : ""}<h3>Most frequent reasons</h3><ul>${reasons}</ul>`;
}

// Thanks to every account that chose a public profile, alphabetically so no one is ranked.
function thanksList(ledger) {
  const named = ledger.jobs.named;
  if (!Array.isArray(named) || named.length !== ledger.jobs.named_accounts) throw new Error("ledger names no consented accounts to thank");
  const people = named.map((login) => {
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(login)) throw new Error(`invalid login ${login}`);
    return `<li><a href="https://github.com/${login}"><img src="https://avatars.githubusercontent.com/${login}?size=96" width="48" height="48" alt="" loading="lazy" referrerpolicy="no-referrer"><span>${login}</span></a></li>`;
  }).join("");
  const others = ledger.distinct_accounts - named.length;
  return `<ul class="rc-thanks">${people}</ul>${others > 0 ? `<p>And ${others}[[export]] more ${others === 1 ? "account" : "accounts"} that took part without a public profile.</p>` : ""}`;
}

function rulesTable(changes) {
  const rows = changes.map((change, i) => `<tr id="rule-${i + 1}"><td>${i + 1}</td><td>${day(change.committed_at)}</td><td>${escape(change.title)}</td><td>${change.pr ? `#${change.pr}` : `<code>${short(change.commit)}</code>`}</td></tr>`).join("");
  return `<div class="rc-scroll"><table class="data"><caption>Rule and gate changes in force during the season, dated by when they reached the main branch (UTC), not when they deployed.</caption><thead><tr><th scope="col">#</th><th scope="col">Date</th><th scope="col">Change</th><th scope="col">Source</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// Headline figures, each carrying the citation of the row it was read from.
export function facts(season1, steps) {
  const timed = (track) => steps.filter((step) => typeof step.ratio === "number" && step.memoryTrack === track);
  const lowestBy = (items, key) => {
    if (!items.length) throw new Error(`no values for ${key}`);
    return items.reduce((low, item) => (item[key] < low[key] ? item : low));
  };
  const best = lowestBy(timed(false), "ratio");
  const last = steps[steps.length - 1];
  const memoryStart = steps.find((step) => step.memoryTrack);
  const rows = season1.leaderboard_observations.map(({ reported_values: row }) => row);
  // The lowest timed peak: an INCONCLUSIVE row has a peak but no time to state beside it.
  const lowest = lowestBy(rows.filter((row) => row.peak_memory_bytes && typeof row.ratio === "number"), "peak_memory_bytes");
  const framed = rows.filter((row) => row.frontier_peak_memory_bytes);
  if (!framed.length) throw new Error("no frontier peak reported");
  const highestFrontier = framed.reduce((high, row) => (row.frontier_peak_memory_bytes > high.frontier_peak_memory_bytes ? row : high));
  const gib = (bytes) => `${fixed(bytes / GIB, 2)} GiB`;
  const cite = (step) => `[[commit:${step.commit}]]`;
  if (typeof last.ratio !== "number") throw new Error("the final frontier has no recorded time");
  return {
    "fact:steps": String(steps.length - 1),
    "fact:time_best": `${fixed(best.ratio, 3)}×${cite(best)}`,
    "fact:time_best_step": String(best.index),
    "fact:memory_start_step": memoryStart ? String(memoryStart.index) : "–",
    "fact:final_ratio": `${fixed(last.ratio, 3)}×${cite(last)}`,
    "fact:final_step": String(last.index),
    "fact:observations": String(rows.length),
    "fact:peak_lowest": `${gib(lowest.peak_memory_bytes)}[[result:${lowest.result_digest}]]`,
    "fact:peak_lowest_ratio": `${fixed(lowest.ratio, 3)}×`,
    "fact:peak_frontier_highest": `${gib(highestFrontier.frontier_peak_memory_bytes)}[[result:${highestFrontier.result_digest}]]`,
  };
}

// Season totals from the maintainer export; each carries the export citation.
function ledgerFacts(ledger) {
  const count = (n) => `${n.toLocaleString("en-GB")}[[export]]`;
  const peakOf = (entry) => {
    if (!entry?.peak_memory_bytes) throw new Error("no promoted frontier with a gate peak");
    return `${fixed(entry.peak_memory_bytes / GIB, 2)} GiB (frontier <code>${short(entry.frontier)}</code>)[[export]]`;
  };
  return {
    "fact:jobs": count(ledger.jobs.total),
    "fact:accounts": count(ledger.distinct_accounts),
    "fact:job_accounts": count(ledger.jobs.distinct_accounts),
    "fact:named_accounts": count(ledger.jobs.named_accounts),
    "fact:promotions": count(ledger.promotions.length),
    "fact:measured": count(["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE"].reduce((n, state) => n + (ledger.jobs.by_state[state] ?? 0), 0)),
    "fact:improvements": count(ledger.jobs.by_state.MEASURED_IMPROVEMENT ?? 0),
    "fact:rejected": count(ledger.jobs.by_state.REJECTED ?? 0),
    "fact:infrastructure": count(ledger.jobs.by_state.INFRASTRUCTURE_FAILED ?? 0),
    "fact:lead_linked": count(ledger.jobs.lead_linked),
    "fact:proposals": count(ledger.proposals.total),
    "fact:proposals_admitted": count(ledger.proposals.by_state.ADMITTED ?? 0),
    "fact:proposal_accounts": count(ledger.proposals.distinct_accounts),
    "fact:peak_first_promoted": peakOf(ledger.promotions.find((entry) => entry.peak_memory_bytes)),
    "fact:peak_last_promoted": peakOf(ledger.promotions.at(-1)),
  };
}

// How the research graph fed each frontier promoted after it opened, linked to its mechanisms.
function lineageGraphTable(steps, lineage, catalogue, base) {
  const mechanisms = new Map();
  for (const [, id, name, prefix] of catalogue.matchAll(/<details class="rc-mech" id="([a-z-]+)">\s*<summary><span class="rc-mech-name">([^<]+)<\/span> <span class="rc-status [^"]+">[^<]*?\{\{frontier:([0-9a-f]+)\}\}/g)) {
    const step = steps.find((candidate) => candidate.commit.startsWith(prefix));
    if (!step) throw new Error(`mechanism ${id} names no frontier`);
    mechanisms.set(step.commit, [...(mechanisms.get(step.commit) ?? []), `<a href="${base}mechanisms/#${id}">${escape(name)}</a>`]);
  }
  const opened = Date.parse(lineage.graph_opened);
  const rows = steps.map((step, index) => ({ step, entry: lineage.frontiers[index] }))
    .filter(({ step, entry }) => entry.records > 0 || entry.tested_a_lead || (!step.backfilled && Date.parse(step.recordedAt) >= opened));
  if (rows.some(({ step, entry }) => entry.frontier !== step.commit)) throw new Error("lineage does not follow the frontier history");
  const body = rows.map(({ step, entry }) => `<tr><td><a href="${FORK}/${step.commit}">${step.index} · <code>${short(step.commit)}</code></a></td><td>${(mechanisms.get(step.commit) ?? ["–"]).join(", ")}</td><td>${entry.tested_a_lead ? "yes" : "no"}</td><td>${entry.records}</td><td>${entry.contributors}</td><td>${entry.earliest ? day(entry.earliest) : "–"}</td></tr>`).join("");
  return `<div class="rc-scroll"><table class="data"><caption>Frontiers promoted after the research graph opened on ${day(lineage.graph_opened)}: the graph records each descends from, and how many contributors wrote them.</caption><thead><tr><th scope="col">Step</th><th scope="col">Mechanisms</th><th scope="col">Tested a lead</th><th scope="col">Records in its lineage</th><th scope="col">Contributors</th><th scope="col">Earliest record</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

// Page requests as the report states them: the first week against the last three days.
function pageViewText(views) {
  if (!views) return "Page views were not recorded by the application.";
  const days = Object.entries(views.site_pages_by_day).sort(([a], [b]) => (a < b ? -1 : 1));
  if (days.length < 10) throw new Error("too few days of page requests to compare");
  const mean = (entries) => Math.round(entries.reduce((sum, [, n]) => sum + n, 0) / entries.length).toLocaleString("en-GB");
  return `Requests for the site's pages rose from about ${mean(days.slice(0, 7))} a day in the first week to about ${mean(days.slice(-3))} a day in the last three days, ${views.by_category.site_pages.toLocaleString("en-GB")} in all[[pageviews]]. They are requests, not visitors, and include crawlers; almost all of the ${views.requests.toLocaleString("en-GB")} requests the hosts served were API calls[[pageviews]].`;
}

// How many catalogue mechanisms carry each generalisation rating (counted from the mechanisms page).
export function ratingFacts(catalogue) {
  const count = (kind) => String((catalogue.match(new RegExp(`<p class="rc-general"><strong>Generalises:</strong> <span class="rc-rating is-${kind}">`, "g")) ?? []).length);
  return { "fact:rating_broad": count("broad"), "fact:rating_partial": count("partial"), "fact:rating_host": count("host-specific"), "fact:rating_untested": count("untested") };
}

// <!--ledger-->…<!--/ledger--> renders only with the maintainer export, <!--pending-->…<!--/pending--> only without it.
export function selectVariants(template, hasLedger) {
  const out = template.replace(/<!--(ledger|pending)-->([\s\S]*?)<!--\/\1-->/g, (_, kind, inner) => {
    if (/<!--\/?(ledger|pending)-->/.test(inner)) throw new Error("nested report variants");
    return (kind === "ledger") === hasLedger ? inner : "";
  });
  if (/<!--\/?(ledger|pending)-->/.test(out)) throw new Error("unbalanced report variant");
  return out;
}

// Report figures render to static markup at build time (src/retrospective/figures/*.mjs, drawn
// with the vendored Anatomy kit). The page ships no figure script, so a figure may carry none.
const FIGURE_TAGS = new Set(["svg", "g", "path", "circle", "ellipse", "rect", "line", "polyline", "polygon", "text", "tspan",
  "title", "desc", "defs", "lineargradient", "radialgradient", "stop", "clippath", "figure", "figcaption", "div", "span", "sup",
  "strong", "em", "b", "i", "p", "small", "button", "output"]);
const FIGURE_ATTRIBUTE = /^(aria-[a-z-]+|data-[a-z0-9-]+|class|id|role|title|viewbox|xmlns|d|cx|cy|r|rx|ry|x|y|x1|y1|x2|y2|dx|dy|width|height|points|transform|fill|stroke|stroke-width|stroke-linecap|stroke-linejoin|stroke-dasharray|stroke-dashoffset|stroke-miterlimit|opacity|fill-opacity|stroke-opacity|fill-rule|clip-rule|offset|stop-color|stop-opacity|gradientunits|gradienttransform|clip-path|clippathunits|text-anchor|dominant-baseline|font-size|font-weight|vector-effect|tabindex|focusable|preserveaspectratio|type|disabled|for|lang|visibility|display|pointer-events|shape-rendering|paint-order)$/;

// Report figures render to static markup at build time (src/retrospective/figures/*.mjs, drawn
// with the vendored Anatomy kit). Every tag and attribute must be on an allowlist: no script, no
// event handler, no link or reference to anything outside the figure, no encoded values.
export function checkFigure(name, html) {
  if (typeof html !== "string" || !/<svg[\s>]/.test(html)) throw new Error(`figure ${name} renders no SVG`);
  if (/<!|<\?/.test(html)) throw new Error(`figure ${name} carries a comment or declaration`);
  for (const [, closing, tag, rest] of html.matchAll(/<(\/?)([^\s>/]+)([^>]*)>/g)) {
    if (!FIGURE_TAGS.has(tag.toLowerCase())) throw new Error(`figure ${name} uses <${tag}>`);
    if (closing) continue;
    let attributes = rest.replace(/\/\s*$/, "");
    for (const [whole, attribute, value = ""] of attributes.matchAll(/\s+([^\s="'<>]+)(?:\s*=\s*"([^"]*)")?(?=\s|$)/g)) {
      attributes = attributes.replace(whole, "");
      if (!FIGURE_ATTRIBUTE.test(attribute.toLowerCase())) throw new Error(`figure ${name} uses attribute ${attribute}`);
      if (/&#|&[a-z]+;(?<!&amp;|&quot;|&lt;|&gt;)|javascript:|data:|url\((?!#)/i.test(value)) throw new Error(`figure ${name} has an encoded or external value in ${attribute}`);
    }
    if (attributes.trim()) throw new Error(`figure ${name} has an unquoted or malformed attribute: ${attributes.trim().slice(0, 40)}`);
  }
  return html;
}

// A figure may ship one first-party module script, <name>.live.js, that animates its static
// markup in the page. It is served beside the report (CSP allows 'self'), never inlined, and may
// import only the vendored kit.
export function checkLiveScript(name, source) {
  if (typeof source !== "string" || !source.trim()) throw new Error(`live script ${name} is empty`);
  if (/\beval\s*\(|new\s+Function|\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write|setAttribute\(\s*["']style["']|setAttribute\(\s*["']on/i.test(source)) {
    throw new Error(`live script ${name} uses a forbidden API`);
  }
  // The deploy gate serves no .mjs and no vendor/ path, so a live script stands alone.
  if (/(?:^|[;\s])import\s*[\s{*"'`(]|\bfrom\s*["'`]/.test(source)) throw new Error(`live script ${name} imports a module`);
  if (/https?:\/\/|javascript:/i.test(source)) throw new Error(`live script ${name} names a remote or script URL`);
  return source;
}

export async function loadLiveScripts(figures, directory = resolve(ROOT, "src/retrospective/figures")) {
  const live = new Map();
  for (const name of figures.keys()) {
    const source = await readFile(resolve(directory, `${name}.live.js`), "utf8").catch(() => null);
    if (source === null) continue;
    if (!figures.get(name).includes(`data-figure="${name}"`)) throw new Error(`figure ${name} has a live script but no data-figure="${name}" root`);
    live.set(name, checkLiveScript(name, source));
  }
  return live;
}

export async function loadFigures(directory = resolve(ROOT, "src/retrospective/figures")) {
  const names = (await readdir(directory).catch(() => [])).filter((name) => /^[a-z0-9-]+\.mjs$/.test(name)).sort();
  const figures = new Map();
  for (const file of names) {
    const module = await import(pathToFileURL(resolve(directory, file)).href);
    const name = file.slice(0, -4);
    const first = module.render();
    if (module.render() !== first) throw new Error(`figure ${name} is not deterministic`);
    figures.set(name, checkFigure(name, first));
  }
  return figures;
}

export function renderReport({ season1, publicDocuments, template, shell, brandMark, external = new Map(), figures = new Map(), live = new Map(),
                               page = REPORT_PAGES[0], catalogue = "" }) {
  const base = page.dir ? "../" : "./";
  const activity = season1.public_activity;
  if (!activity) throw new Error("season1.json has no public_activity; build it with --public-inputs");
  // Counts from a partial capture would read as season totals.
  const complete = activity.capture?.complete ?? {};
  if (!Object.keys(complete).length || Object.values(complete).some((value) => value !== true)) throw new Error("the public capture is incomplete");
  const sources = citableSources(season1, publicDocuments, external);
  const ledger = season1.ledger ?? null;
  if (ledger) sources.set("export", { url: `${base}record/#s11-export`, label: `Maintainer export of the season-1 job ledger, exported ${ledger.source.exported_at} (manifest ${ledger.source.manifest_sha256.slice(0, 12)})` });
  const views = season1.page_views ?? null;
  if (views) sources.set("pageviews", { url: `${base}record/#s11-pageviews`, label: `Cloudflare zone analytics, requests per path per UTC day (${views.source.dataset}), pulled ${views.source.generated_at}` });
  const steps = frontierSteps(season1);
  const { opened, closed } = season1.campaign;
  const blocks = {
    "chart:frontier": () => timelineChart(steps, ledger, base),
    "chart:activity": () => activityChart(activity, opened, closed, ledger, views),
    "text:pageviews": () => pageViewText(views),
    ...(season1.lineage ? (() => {
      const lineage = season1.lineage;
      const last = lineage.frontiers.at(-1);
      const pct = (n, d) => `${Math.round((100 * n) / d)}%`;
      return {
        "table:lineage_graph": () => lineageGraphTable(steps, lineage, catalogue, base),
        "fact:final_lineage": () => `${last.records} graph records by ${last.contributors} contributors`,
        "text:lineage": () => `Since the graph opened on ${day(lineage.graph_opened)}, ${lineage.jobs_since_graph.tested_a_lead.toLocaleString("en-GB")} of ${lineage.jobs_since_graph.total.toLocaleString("en-GB")} jobs tested a lead from it[[export]], and frontiers late in the season drew on more of it: the final frontier descends from ${last.records} graph records written by ${last.contributors} contributors. Of ${lineage.edges.total.toLocaleString("en-GB")} links between records, ${pct(lineage.edges.across_contributors, lineage.edges.total)} connect records by different contributors; ${lineage.edges.by_type.COMBINES ?? 0} combine earlier records and ${lineage.edges.by_type.REFUTES ?? 0} record that one refutes another.`,
      };
    })() : {}),
    "text:pageviews_method": () => (views ? `<p id="s11-pageviews">Page requests come from Cloudflare's zone analytics for both hosts, as requests per path per UTC day. Only requests to the site's own page routes count as page requests; API calls, data files, assets and scanner probes are counted apart. They are requests, not visitors, and include crawlers; ${views.sampled_host_days} of ${views.host_days} host-days were sampled, so those counts are Cloudflare's estimates[[pageviews]].</p>` : ""),
    "text:record_gaps": () => (views ? "Refusals before a job existed and compute cost were not recorded, and page views exist only as request counts, crawlers included" : "Refusals before a job existed, compute cost and page views were not recorded"),
    "chart:scatter": () => scatterChart(season1.leaderboard_observations),
    "table:lineage": () => lineageTable(steps, ledger),
    ...(ledger ? {
      "chart:scatter_all": () => ledgerScatterChart(ledger),
      "table:verdicts": () => verdictTable(ledger),
      "list:thanks": () => thanksList(ledger),
      ...Object.fromEntries(Object.entries(ledgerFacts(ledger)).map(([key, text]) => [key, () => text])),
    } : {}),
    "table:rules": () => rulesTable(activity.rule_changes),
    ...Object.fromEntries(Object.entries(facts(season1, steps)).map(([key, text]) => [key, () => text])),
    ...Object.fromEntries(Object.entries(ratingFacts(catalogue)).map(([key, text]) => [key, () => text])),
    "link:base": () => base,
    "nav:pages": () => `<nav class="rc-tabs" aria-label="Report pages"><ul>${REPORT_PAGES.map((other) => `<li><a href="${base}${other.dir}"${other.name === page.name ? ' aria-current="page"' : ""}>${other.title}</a></li>`).join("")}</ul></nav>`,
    "nav:contents": () => "\u0000CONTENTS\u0000",
  };
  const cited = [];
  let usesFigures = false;
  const liveUsed = new Set();
  let body = selectVariants(template, Boolean(ledger)).replace(/\{\{([a-z]+:[A-Za-z0-9_.-]+)\}\}/g, (_, token) => {
    if (token.startsWith("v:")) return value(season1, token.slice(2));
    // A frontier named in prose: checked against the history, rendered with its step number.
    if (token.startsWith("frontier:")) {
      const prefix = token.slice("frontier:".length);
      const matches = /^[0-9a-f]{8,40}$/.test(prefix) ? steps.filter((step) => step.commit.startsWith(prefix)) : [];
      if (matches.length !== 1) throw new Error(`report names no single frontier ${prefix}`);
      return `<a class="rc-step" href="${FORK}/${matches[0].commit}">step ${matches[0].index} · <code>${short(matches[0].commit)}</code></a>`;
    }
    if (token === "list:sources") return "\u0000SOURCES\u0000";
    if (token.startsWith("figure:")) {
      const name = token.slice("figure:".length);
      if (!figures.has(name)) throw new Error(`unknown report figure ${name}`);
      usesFigures = true;
      if (live.has(name)) liveUsed.add(name);
      return figures.get(name);
    }
    if (!blocks[token]) throw new Error(`unknown report block ${token}`);
    return blocks[token]();
  });
  if (/\{\{|\}\}/.test(body)) throw new Error("malformed report token");
  // Each page's contents list is its own sections, in order.
  // A page with a single section lists its subheadings instead, giving each one an id.
  const plain = (heading) => heading.replace(/<span class="rc-pending">[\s\S]*?<\/span>/g, "").replace(/<sup[\s\S]*?<\/sup>/g, "").replace(/<[^>]+>/g, "").trim();
  let contents = [...body.matchAll(/<section id="([a-z0-9-]+)"[^>]*>\s*<h2>([\s\S]*?)<\/h2>/g)].map(([, id, heading]) => [id, plain(heading)]);
  if (contents.length <= 1) {
    contents = [];
    body = body.replace(/<h3( id="([a-z0-9-]+)")?>([\s\S]*?)<\/h3>/g, (_, hasId, id, heading) => {
      const slug = id ?? plain(heading).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      contents.push([slug, plain(heading)]);
      return `<h3 id="${slug}">${heading}</h3>`;
    });
  }
  if (new Set(contents.map(([id]) => id)).size !== contents.length) throw new Error(`duplicate heading ids on the ${page.name} page`);
  contents = contents.map(([id, heading]) => `<li><a href="#${id}">${escape(heading)}</a></li>`);
  body = body.replace("\u0000CONTENTS\u0000", () => `<nav class="rc-toc" aria-label="On this page"><p class="rc-toc-title">On this page</p><ol>${contents.join("")}</ol></nav>`);
  body = body.replace(/\[\[([^\]]+)\]\]/g, (_, id) => {
    const source = sources.get(id);
    if (!source) throw new Error(`citation names no pinned source: ${id}`);
    // The maintainers' exports are not public, so their figures carry no link; Method describes them.
    if (MAINTAINER_EXPORTS.has(id)) return "";
    if (!cited.includes(id)) cited.push(id);
    const n = cited.indexOf(id) + 1;
    return `<sup class="cite"><a href="${source.url}" title="${escape(source.label)}">${n}</a></sup>`;
  });
  if (/\[\[|\]\]/.test(body)) throw new Error("malformed citation");
  const list = `<ol class="rc-sources">${cited.map((id) => `<li><a href="${sources.get(id).url}">${escape(sources.get(id).label)}</a></li>`).join("")}</ol>`;
  body = body.replace("\u0000SOURCES\u0000", () => list);
  return shell.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => {
    const values = { TITLE: page.dir ? `Season 1 report: ${page.title}` : "Season 1 report", DESCRIPTION: page.description, BRAND_MARK: brandMark, NAV_CURRENT: "false", CONTENT: body.trimEnd() };
    if (!(key in values)) throw new Error(`unknown template field ${key}`);
    return values[key];
  })
    // Each page's own address and share card, for search engines and link previews (test-seo.mjs).
    .replace("</title>", () => {
      const url = `https://provably.fast/retrospective/season-1/report/${page.dir}`, title = page.dir ? `Season 1 report: ${page.title}` : "Season 1 report";
      return `</title>\n    <link rel="canonical" href="${url}">\n    <meta property="og:type" content="article">\n    <meta property="og:url" content="${url}">\n    <meta property="og:title" content="${escape(title)} · provably.fast">\n    <meta property="og:description" content="${escape(page.description)}">\n    <meta property="og:image" content="https://provably.fast/assets/og-hub-sky-5.png">\n    <meta name="twitter:card" content="summary_large_image">`;
    })
    .replace(/(<link rel="stylesheet" href="\/v2\.css">)/, usesFigures ? `$1\n    <link rel="stylesheet" href="${base}anatomy/iso.css">` : "$1")
    .replace("</body>", () => `${[...liveUsed].sort().map((name) => `    <script type="module" src="${base}${name}.live.js"></script>\n`).join("")}</body>`);
}

// The public packet must be the one season1.json was built from.
export async function loadInputs(data = DATA) {
  const season1 = JSON.parse(await readFile(resolve(data, "season1.json"), "utf8"));
  const manifestBytes = await readFile(resolve(data, "public/manifest.json"));
  const pinned = season1.public_activity?.capture?.manifest_sha256;
  if (createHash("sha256").update(manifestBytes).digest("hex") !== pinned) throw new Error("public packet does not match season1.json");
  const manifest = JSON.parse(manifestBytes);
  const present = (await readdir(resolve(data, "public"))).filter((name) => name !== "manifest.json").sort();
  if (JSON.stringify(present) !== JSON.stringify(Object.keys(manifest.files).sort())) throw new Error("public packet file set does not match its manifest");
  const publicDocuments = [];
  for (const name of present) {
    const bytes = await readFile(resolve(data, "public", name));
    if (createHash("sha256").update(bytes).digest("hex") !== manifest.files[name].sha256) throw new Error(`public packet digest mismatch: ${name}`);
    if (name !== "git-facts.json") publicDocuments.push(JSON.parse(bytes));
  }
  return { season1, publicDocuments };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.some((arg) => arg !== "--check")) throw new Error("usage: build-retrospective-report.mjs [--check]");
  const pages = resolve(ROOT, "src/retrospective/report");
  const [{ season1, publicDocuments }, header, shell, app, registry, figures, ...bodies] = await Promise.all([
    loadInputs(),
    readFile(resolve(pages, "_header.html"), "utf8"),
    readFile(resolve(ROOT, "src/retrospective/shell.html"), "utf8"),
    readFile(resolve(ROOT, "app.html"), "utf8"),
    readFile(resolve(ROOT, "src/retrospective/external-sources.json"), "utf8").then(JSON.parse),
    loadFigures(),
    ...REPORT_PAGES.map((page) => readFile(resolve(pages, `${page.name}.html`), "utf8")),
  ]);
  const live = await loadLiveScripts(figures);
  const brandMark = app.match(/<symbol id="pf-mark"[\s\S]*?<\/symbol>/)?.[0];
  if (!brandMark) throw new Error("app.html has no brand mark");
  const catalogue = bodies[REPORT_PAGES.findIndex((page) => page.name === "mechanisms")];
  const outputs = new Map();
  for (const [index, page] of REPORT_PAGES.entries()) {
    outputs.set(`${REPORT_DIR}/${page.dir}index.html`, renderReport({ season1, publicDocuments, template: header + bodies[index], shell, brandMark,
      external: externalSources(registry), figures, live, page, catalogue }));
  }
  // vendor/ never deploys, so the kit stylesheet and licence are copied beside the report, and each
  // live script used by any page sits at the report root.
  const all = [...outputs.values()].join("");
  if (/href="(\.\.?\/)anatomy\/iso\.css"/.test(all)) {
    outputs.set(`${REPORT_DIR}/anatomy/iso.css`, await readFile(resolve(ROOT, "vendor/anatomy/iso.css"), "utf8"));
    outputs.set(`${REPORT_DIR}/anatomy/LICENSE.txt`, await readFile(resolve(ROOT, "vendor/ANATOMY-LICENSE"), "utf8"));
  }
  for (const [name, source] of live) if (all.includes(`${name}.live.js"`)) outputs.set(`${REPORT_DIR}/${name}.live.js`, source);
  for (const [name, content] of outputs) {
    const path = resolve(ROOT, name);
    if (args.includes("--check")) {
      if (await readFile(path, "utf8").catch(() => null) !== content) throw new Error(`${name} is stale; run node scripts/build-retrospective-report.mjs`);
    } else {
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, content);
    }
  }
  process.stdout.write(`retrospective report draft: ${args.includes("--check") ? "checked" : "generated"} (${REPORT_PAGES.length} pages)\n`);
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) await main();
