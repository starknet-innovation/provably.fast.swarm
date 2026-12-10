#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { renderRetrospectives } from "./build-retrospective.mjs";
import { DATA, REPORT_PAGES, checkFigure, checkLiveScript, externalSources, loadFigures, loadInputs, ratioRange, renderReport, selectVariants } from "./build-retrospective-report.mjs";
import { PUBLIC_FILES } from "./deploy-manifest.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const history = JSON.parse(await readFile(resolve(ROOT, "data/campaigns.json"), "utf8"));
const [shell, index, season] = await Promise.all(["shell.html", "index.html", "season-1.html"].map((name) => readFile(resolve(ROOT, "src/retrospective", name), "utf8")));
const render = (data) => renderRetrospectives(data, shell, index, season, "<symbol id=\"pf-mark\"></symbol>");
// The season page links to the report only once the report is allowlisted.
{
  const draftPage = render(history).get("retrospective/season-1/index.html");
  assert.match(draftPage, />Private draft</);
  assert.doesNotMatch(draftPage, /href="report\/"/);
  const published = renderRetrospectives(history, shell, index, season, "<symbol id=\"pf-mark\"></symbol>", { reportPublished: true }).get("retrospective/season-1/index.html");
  assert.match(published, /<a class="retro-read" href="report\/">Read the report/);
}
const campaign = (data) => data.campaigns.find((entry) => entry.campaign_id === "stwo-privacy-whole-proof-internal-v1");
const altered = structuredClone(history);
campaign(altered).opened = "2026-09-30";
assert.notEqual(render(altered).get("retrospective/season-1/index.html"), render(history).get("retrospective/season-1/index.html"), "registry dates must control generated pages");
campaign(altered).status = "OPEN";
campaign(altered).closed = null;
// An open challenge on a site carries its versioned rules (internal #1187); borrow the open Stwo challenge's.
campaign(altered).rules = structuredClone(altered.campaigns.find((entry) => entry.campaign_id === "stwo-privacy-mainnet-whole-proof-v1").rules);
for (const html of render(altered).values()) {
  assert.match(html, />Closing</);
  assert.doesNotMatch(html, />Finished</);
}
const missing = structuredClone(history);
missing.campaigns = missing.campaigns.filter((entry) => entry.campaign_id !== campaign(history).campaign_id);
assert.throws(() => render(missing), /missing retrospective campaign/);
const duplicate = structuredClone(history);
duplicate.campaigns.push(campaign(duplicate));
assert.throws(() => render(duplicate), /CAMPAIGN_HISTORY_INVALID/);
campaign(altered).opened = "2026-02-30";
// The registry validator refuses an impossible date before the page builder sees it.
assert.throws(() => render(altered), /CAMPAIGN_HISTORY_INVALID/);
const reversed = structuredClone(history);
campaign(reversed).closed = "2026-09-01";
assert.throws(() => render(reversed), /closes before it opens/);
assert.equal((render(history).get("retrospective/season-1/index.html").match(/class="retro-proposed">(proposed|Private draft)/g) ?? []).length, 2);
assert.doesNotMatch(render(history).get("retrospective/season-1/index.html"), /href="[^"]*\/(report|prover)\//);

// Exercise real directory URLs and redirects, not just the path helper.
const child = spawn(process.execPath, [resolve(ROOT, "scripts/serve-v2.mjs"), "--port", "0"], { stdio: ["ignore", "pipe", "pipe"] });
const exited = new Promise((resolveExit) => child.once("exit", resolveExit));
try {
  const origin = await new Promise((resolveOrigin, reject) => {
    const timeout = setTimeout(() => reject(new Error("preview server did not start")), 5000);
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const match = output.match(/http:\/\/127\.0\.0\.1:\d+/);
      if (match) { clearTimeout(timeout); resolveOrigin(match[0]); }
    });
    child.once("error", (error) => { clearTimeout(timeout); reject(error); });
    child.once("exit", (code) => { clearTimeout(timeout); reject(new Error(`preview exited ${code}`)); });
  });
  for (const path of ["/retrospective/", "/retrospective/season-1/"]) {
    const response = await fetch(origin + path);
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type"), /text\/html/);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("cross-origin-embedder-policy"), null);
    assert.match(await response.text(), /Past seasons/);
    const redirect = await fetch(origin + path.slice(0, -1) + "?demo=1", { redirect: "manual" });
    assert.equal(redirect.status, 308);
    assert.equal(redirect.headers.get("location"), path + "?demo=1");
  }
  // The report is public and indexable.
  const report = await fetch(origin + "/retrospective/season-1/report/");
  assert.equal(report.status, 200);
  assert.doesNotMatch(await report.text(), /noindex/);
  assert.equal((await fetch(origin + "/%ZZ")).status, 400);
  assert.equal((await fetch(origin + "/retrospective/season-1/")).status, 200, "bad requests must not crash the preview");
} finally {
  child.kill("SIGTERM");
  await exited;
}

// The report is public: every page, its figures' scripts and the kit stylesheet ship together.
for (const page of ["", "mechanisms/", "findings/", "record/"]) assert.ok(PUBLIC_FILES.includes(`retrospective/season-1/report/${page}index.html`), `report page ${page || "overview"} is allowlisted`);
for (const asset of ["like-for-like.live.js", "sparse-merkle.live.js", "striped-commitment.live.js", "anatomy/iso.css", "anatomy/LICENSE.txt"]) assert.ok(PUBLIC_FILES.includes(`retrospective/season-1/report/${asset}`), `${asset} ships with the report`);
// The private report draft: numbers come from season1.json and citations must name pinned sources.
{
  const { season1, publicDocuments } = await loadInputs();
  const shellText = await readFile(resolve(ROOT, "src/retrospective/shell.html"), "utf8");
  const registry = JSON.parse(await readFile(resolve(ROOT, "src/retrospective/external-sources.json"), "utf8"));
  const external = externalSources(registry);
  const figures = await loadFigures();
  assert.deepEqual([...figures.keys()], ["like-for-like", "sparse-merkle", "striped-commitment"]);
  const draft = (template, data = season1) => renderReport({ season1: data, publicDocuments, template, shell: shellText, brandMark: "<symbol id=\"pf-mark\"></symbol>", external, figures });
  // Figures are static markup: no script, no handlers; the kit stylesheet loads only with one.
  const figure = '<div class="iso rc-anatomy"><svg class="iso-svg"></svg></div>';
  const figured = renderReport({ season1, publicDocuments, template: "<p>{{figure:demo}}</p>", shell: shellText, brandMark: "", external, figures: new Map([["demo", figure]]) });
  assert.match(figured, /<link rel="stylesheet" href="\.\/anatomy\/iso\.css">/);
  checkFigure("text", '<svg role="img" aria-label="x"><text x="1"> only = this</text><path d="M0 0" fill="url(#g)"/></svg>');
  assert.doesNotMatch(draft("<p></p>"), /anatomy\/iso\.css/);
  assert.throws(() => renderReport({ season1, publicDocuments, template: "<p>{{figure:missing}}</p>", shell: shellText, brandMark: "", external }), /unknown report figure/);
  for (const bad of ['<svg></svg><script>x</script>', '<svg onload="x()"></svg>', '<svg><a href="javascript:x"></a></svg>', '<div></div>',
                     '<svg/onload=alert(1)>', '<svg><a xlink:href="java&#9;script:x"></a></svg>', '<svg><set attributeName="href" to="x"/></svg>',
                     '<svg><animate attributeName="href" values="&#106;"/></svg>', '<svg><a href="data:text/html,x"></a></svg>',
                     '<svg><style>@import url(https://x)</style></svg>', '<svg><use href="https://x"/></svg>', '<svg><embed></svg>',
                     '<svg><object></object></svg>', '<svg><path fill="url(https://x)"/></svg>', '<svg><!-- x --></svg>', '<svg><g class=x></g></svg>']) {
    assert.throws(() => checkFigure("bad", bad), /figure bad/);
  }
  // Live figure scripts: first-party modules beside the report, importing only the vendored kit.
  checkLiveScript("ok", 'const root = document.querySelector("[data-figure=ok]");\nconst important = "imports are words";');
  assert.throws(() => checkLiveScript("bad", 'import { iso } from "/vendor/anatomy/iso-kit.mjs";'), /imports a module/);
  assert.throws(() => checkLiveScript("bad", 'const k = await import("./x.js");'), /imports a module/);
  for (const bad of ['el.setAttribute("href", "javascript:x")', 'eval("x")', 'x.innerHTML = y', 'new Function("x")', 'el.setAttribute("style", "x")', 'el.setAttribute("onclick", "x")',
                     'import x from "https://cdn.example/x.js"', 'import x from "./other.js"', 'fetch("https://example.com")', '']) {
    assert.throws(() => checkLiveScript("bad", bad), /live script bad/, bad);
  }
  const animated = renderReport({ season1, publicDocuments, template: "<p>{{figure:demo}}</p>", shell: shellText, brandMark: "", external,
    figures: new Map([["demo", '<div class="iso rc-anatomy" data-figure="demo"><svg></svg></div>']]), live: new Map([["demo", "export {};"]]) });
  assert.match(animated, /<script type="module" src="\.\/demo\.live\.js"><\/script>\n<\/body>/);
  // External sources resolve only to pinned commits; anything else refuses.
  assert.match(draft("<p>[[ext:wasm-frontier-gap]]</p>"), /href="https:\/\/github\.com\/starknet-innovation\/snip-36-prover-wasm\/blob\/[0-9a-f]{40}\/docs\/port\/frontier-gap\.md"/);
  assert.throws(() => draft("<p>[[ext:wasm-unknown]]</p>"), /citation names no pinned source/);
  for (const broken of [{ ...registry, repositories: { snip36: { ...registry.repositories.snip36, commit: "main" } } },
                        { ...registry, sources: [...registry.sources, { ...registry.sources[0] }] },
                        { ...registry, sources: [{ ...registry.sources[0], path: "../secrets" }] }]) {
    assert.throws(() => externalSources(broken), /external source|invalid external/);
  }
  // The four report pages, rendered as the build renders them.
  const pagesDir = resolve(ROOT, "src/retrospective/report");
  const header = await readFile(resolve(pagesDir, "_header.html"), "utf8");
  const bodies = Object.fromEntries(await Promise.all(REPORT_PAGES.map(async (page) => [page.name, await readFile(resolve(pagesDir, `${page.name}.html`), "utf8")])));
  const renderPages = (data = season1) => Object.fromEntries(REPORT_PAGES.map((page) => [page.name, renderReport({ season1: data, publicDocuments,
    template: header + bodies[page.name], shell: shellText, brandMark: "<symbol id=\"pf-mark\"></symbol>", external, figures, live: new Map(), page, catalogue: bodies.mechanisms })]));
  const renderAll = (data) => Object.values(renderPages(data)).join("\n");
  const rendered = renderPages();
  for (const page of REPORT_PAGES) {
    assert.match(rendered[page.name], new RegExp(`<a href="(\\.\\.?/)${page.dir}" aria-current="page">${page.title}</a>`), `${page.name} marks its tab`);
    assert.match(rendered[page.name], /<nav class="rc-toc" aria-label="On this page">[\s\S]*?<li><a href="#/, `${page.name} lists its contents`);
  }
  assert.match(rendered.overview, /<section id="takeaways"/);
  const ratings = [...rendered.overview.matchAll(/Of 22 mechanisms, (\d+) generalise broadly and (\d+) partly; (\d+) depend on the host and (\d+) are untested/g)];
  assert.equal(ratings.length, 1);
  assert.equal(ratings[0].slice(1).reduce((sum, n) => sum + Number(n), 0), 22, "rating counts cover every mechanism");
  assert.match(rendered.mechanisms, /<link rel="stylesheet" href="\.\.\/anatomy\/iso\.css">/);
  const html = renderAll();
  assert.doesNotMatch(html, /noindex|Private draft|Not for publication/);
  assert.doesNotMatch(html, /\[\[|\{\{|github-\d|participant_[0-9a-f]{12}/, "no raw tokens or contributor identifiers");
  assert.doesNotMatch(html, /\bd9 v2\b|\bC9b\b|PS3IDx/, "no participant codenames");
  const record = publicDocuments.find((document) => document.records?.length).records[0].record_id;
  assert.match(draft(`<p>x [[${record}]] y [[${record}]]</p>`), /<sup class="cite"><a href="https:\/\/stwo\.provably\.fast\/#\/workshop\?node=rgr1_[0-9a-f]{64}"[^>]*>1<\/a><\/sup> y <sup class="cite"><a[^>]*>1</);
  assert.throws(() => draft(`<p>[[rgr1_${"0".repeat(64)}]]</p>`), /citation names no pinned source/);
  assert.throws(() => draft("<p>[[commit:abc]]</p>"), /citation names no pinned source/);
  assert.throws(() => draft("<p>{{v:public_activity.graph.missing}}</p>"), /unknown or non-scalar report value/);
  assert.throws(() => draft("<p>{{v:public_activity.graph}}</p>"), /unknown or non-scalar report value/);
  assert.throws(() => draft("<p>{{chart:unknown}}</p>"), /unknown report block/);
  assert.match(draft("<p>{{frontier:7af94e1a}}</p>"), /<a class="rc-step" href="https:\/\/github\.com\/starknet-innovation\/proving\/commit\/7af94e1a[0-9a-f]{32}">step \d+ · <code>7af94e1a<\/code><\/a>/);
  assert.throws(() => draft("<p>{{frontier:deadbeef}}</p>"), /no single frontier/);
  assert.throws(() => draft("<p>{{frontier:7af9}}</p>"), /no single frontier/);
  // §4 labels every mechanism with a status and both descriptions.
  const mechanisms = [...html.matchAll(/<details class="rc-mech" id="([a-z-]+)">([\s\S]*?)<\/details>/g)];
  assert.equal(mechanisms.length, 22);
  for (const [, id, inner] of mechanisms) {
    assert.match(inner, /<summary><span class="rc-mech-name">[^<]+<\/span> <span class="rc-status is-(promoted|part|not)">[\s\S]*?<span class="rc-rating is-[a-z-]+">[^<]+<\/span><\/summary>/, id);
    assert.match(inner, /What it does:[\s\S]*At the gate:[\s\S]*In the browser:[\s\S]*Generalises:<\/strong> <span class="rc-rating is-(broad|partial|host-specific|untested)">/, id);
  }
  assert.throws(() => draft("<p>{{v:campaign.opened</p>"), /malformed report token/);
  const changed = structuredClone(season1);
  changed.public_activity.graph.records += 1;
  assert.match(draft("<p>{{v:public_activity.graph.records}}</p>", changed), new RegExp(`<p>${(season1.public_activity.graph.records + 1).toLocaleString("en-GB")}</p>`));
  // A participant-written title is data: replacement patterns in it must not rewrite the page.
  const titled = structuredClone(publicDocuments);
  const cited = titled.find((document) => document.records?.length).records[0];
  cited.title = "speedup $' tail $& $$";
  const sourced = renderReport({ season1, publicDocuments: titled, template: `<p>[[${cited.record_id}]]</p>{{list:sources}}`, shell: shellText, brandMark: "" });
  assert.match(sourced, /speedup \$&#39; tail \$&amp; \$\$/);
  assert.doesNotMatch(sourced, /\u0000/);
  const partial = structuredClone(season1);
  partial.public_activity.capture.complete.posts = false;
  assert.throws(() => draft("<p></p>", partial), /capture is incomplete/);
  assert.deepEqual(ratioRange([0.5, 1.226], 0.4, 1.1), [0.4, 1.3]);
  assert.deepEqual(ratioRange([0.31], 0.4, 1.05), [0.3, 1.05]);
  assert.throws(() => ratioRange([NaN], 0.4, 1.1), /invalid ratio/);
  assert.doesNotMatch(html, /cy="-/, "every chart point lies inside its chart");
  // The packet must be exactly the pinned one.
  const copy = await mkdtemp(resolve(tmpdir(), "retro-report-"));
  try {
    await cp(DATA, copy, { recursive: true });
    await writeFile(resolve(copy, "public/graph-9999.json"), "{}");
    await assert.rejects(loadInputs(copy), /file set/);
    await rm(resolve(copy, "public/graph-9999.json"));
    await writeFile(resolve(copy, "public/graph-0000.json"), "{}");
    await assert.rejects(loadInputs(copy), /digest mismatch/);
  } finally {
    await rm(copy, { recursive: true, force: true });
  }
  // With the maintainer export, the provisional sections fill from the ledger.
  const withLedger = structuredClone(season1);
  const promoting = season1.frontier_lineage.map(({ reported_values: entry }) => entry).filter((entry) => entry.job);
  withLedger.ledger = {
    source: { manifest_sha256: "a".repeat(64), exported_at: "2026-10-20T00:00:00Z" },
    jobs: { total: 412, by_state: { MEASURED_IMPROVEMENT: 40, VALID_NOT_FASTER: 200, INCONCLUSIVE: 30, REJECTED: 120, INFRASTRUCTURE_FAILED: 22 },
            by_reason_code: { BUILD_FAILED: 70, PATCH_OUTSIDE_POLICY: 50, FASTER_IN_EVERY_SESSION: 40, None: 0 },
            rejected_by_phase: { BUILD: 70, ADMISSION: 50, None: 3 }, by_day: { "2026-10-01": 30, "2026-10-08": 90 },
            lead_linked: 77, distinct_accounts: 19, named_accounts: 6, named: ["alice", "bob", "carol", "dave", "erin", "frank"] },
    proposals: { total: 350, by_state: { ADMITTED: 345, REJECTED: 5 }, by_day: {}, distinct_accounts: 12 },
    distinct_accounts: 21,
    measured: [{ job: "j1", day: "2026-10-02", state: "MEASURED_IMPROVEMENT", campaign_digest: "c".repeat(64), measured_ratio: 0.8, measured_ratio_ci95: [0.79, 0.81], peak_memory_bytes: 3 * 2 ** 30 },
               { job: "j2", day: "2026-10-03", state: "VALID_NOT_FASTER", campaign_digest: "c".repeat(64), measured_ratio: 1.9, measured_ratio_ci95: [1.8, 2.0], peak_memory_bytes: 2 ** 30 }],
    promotions: promoting.map((entry, i) => ({ frontier: entry.commit, job: entry.job, state: "MEASURED_IMPROVEMENT",
                                               github_login: i === 0 ? "alice" : null, lead_record: null, peak_memory_bytes: (10 - i / 2) * 2 ** 30 })),
    coverage: {},
  };
  const full = renderAll(withLedger);
  assert.doesNotMatch(full, /[Pp]ending the maintainer export|needs? the maintainer export/);
  // With the export, no section stays provisional.
  assert.deepEqual([...full.matchAll(/<section id="(s\d+)"><h2>[^<]*<span class="rc-pending">provisional/g)].map((m) => m[1]), []);
  // Export figures are shown without a citation link, and the export is not listed as a source.
  assert.match(full, /412 jobs/);
  assert.doesNotMatch(full, /href="[^"]*#s11-(export|pageviews)"|Maintainer export of the season-1 job ledger|Cloudflare zone analytics, requests per path/);
  assert.match(full, /id="s11-export"/);
  assert.match(full, /<a href="https:\/\/github\.com\/alice">alice<\/a>/);
  // The thanks list names exactly the consented accounts, alphabetically, with their GitHub avatars.
  assert.deepEqual([...full.matchAll(/<li><a href="https:\/\/github\.com\/([^"]+)"><img src="https:\/\/avatars\.githubusercontent\.com\/\1\?size=96"/g)].map((m) => m[1]), ["alice", "bob", "carol", "dave", "erin", "frank"]);
  assert.match(full, /And 15 more accounts that took part without a public profile/);
  assert.equal((full.match(/>not public</g) ?? []).length, promoting.length - 1, "unconsented submitters are never named");
  assert.match(full, /Submitted jobs \(max 90 a day\)/);
  assert.match(full, /Peak memory at the gate, GiB/);
  assert.match(full, /Proof time, × the unmodified prover/);
  // Lineage from the public graph, linked to the catalogue's mechanisms.
  assert.match(rendered.record, /How the graph fed the frontier/);
  assert.match(rendered.record, /<td><a href="\.\.\/mechanisms\/#mech-finer-circuit-stripes">Finer circuit stripes and a capped lookahead<\/a><\/td><td>yes<\/td><td>\d+<\/td><td>\d+<\/td>/);
  assert.match(full, /Final state of every season-1 job/);
  assert.match(full, /no phase recorded 3/);
  assert.doesNotMatch(full, /cy="-|>None</);
  const withoutLedger = structuredClone(season1);
  delete withoutLedger.ledger;
  const pendingOnly = renderAll(withoutLedger);
  assert.match(pendingOnly, /Pending the maintainer export/);
  assert.doesNotMatch(pendingOnly, /s11-export|Promoted by|Submitted jobs/);
  const unpromoted = structuredClone(withLedger);
  unpromoted.ledger.promotions.pop();
  assert.throws(() => renderAll(unpromoted), /has no promotion in the ledger/);
  assert.throws(() => selectVariants("<!--ledger--><!--pending--><!--/pending--><!--/ledger-->", true), /nested/);
  assert.throws(() => selectVariants("<!--ledger-->open", true), /unbalanced/);
  assert.equal(selectVariants("a<!--ledger-->L<!--/ledger--><!--pending-->P<!--/pending-->b", false), "aPb");
  const unpinned = structuredClone(season1);
  delete unpinned.public_activity;
  assert.throws(() => draft("<p></p>", unpinned), /no public_activity/);
}
process.stdout.write("retrospective metadata and local routes: ok\n");
