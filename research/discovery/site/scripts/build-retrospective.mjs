#!/usr/bin/env node
import { readFile, mkdir, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { validateCampaignHistory } = createRequire(import.meta.url)(resolve(ROOT, "presentation.js"));
const CAMPAIGN = "stwo-privacy-whole-proof-internal-v1";
const escape = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const date = (value) => {
  const parsed = new Date(`${value}T00:00:00Z`);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== value) throw new Error("invalid season date");
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }).format(parsed);
};
const fill = (template, values) => template.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => {
  if (!(key in values)) throw new Error(`unknown template field ${key}`);
  return values[key];
});

// The season page links to the report only once the report deploys, so the public page never
// carries a dead link; until then it says the report is a draft in review.
export const REPORT_PAGE = "retrospective/season-1/report/index.html";
export function reportSlot(published) {
  const text = "A neutral account of the approaches, results and lessons from both tracks: what worked, what didn't, how far it generalises, and how the shared research graph fed the frontier.";
  return published
    ? `<article class="retro-slot"><span class="retro-slot-number" aria-hidden="true">01</span><div><div class="retro-slot-heading"><h3><a href="report/">Retrospective report</a></h3><span class="retro-status-published">Published</span></div><p>${text}</p><p><a class="retro-read" href="report/">Read the report <span aria-hidden="true">→</span></a></p></div></article>`
    : `<article class="retro-slot"><span class="retro-slot-number" aria-hidden="true">01</span><div><div class="retro-slot-heading"><h3>Retrospective report</h3><span class="retro-proposed">Private draft</span></div><p>${text} It is drafted and in independent review; a link appears here when it is published.</p></div></article>`;
}

export function renderRetrospectives(history, shell, index, season, brandMark, { reportPublished = false } = {}) {
  validateCampaignHistory(history);
  const campaign = history.campaigns.find((entry) => entry.campaign_id === CAMPAIGN);
  if (!campaign) throw new Error(`missing retrospective campaign ${CAMPAIGN}`);
  if (campaign.closed && campaign.closed < campaign.opened) throw new Error("season closes before it opens");
  const metadata = {
    CAMPAIGN_ID: escape(campaign.campaign_id),
    CAMPAIGN_TITLE: escape(campaign.title),
    STATUS: campaign.status === "CLOSED" ? "Finished" : "Closing",
    DATES: escape(`${date(campaign.opened)} – ${campaign.closed ? date(campaign.closed) : "closing"}`),
  };
  const report = reportPublished ? "report is published" : "report is in review";
  // Each page's own address and share card, as build-retrospective-report.mjs gives the report (test-seo.mjs).
  const page = (path, values) => fill(shell, { BRAND_MARK: brandMark, ...values }).replace("</title>", () => {
    const url = `https://provably.fast/${path}`, title = escape(values.TITLE), description = escape(values.DESCRIPTION);
    return `</title>\n    <link rel="canonical" href="${url}">\n    <meta property="og:type" content="website">\n    <meta property="og:url" content="${url}">\n    <meta property="og:title" content="${title} · provably.fast">\n    <meta property="og:description" content="${description}">\n    <meta property="og:image" content="https://provably.fast/assets/og-hub-sky.png">\n    <meta name="twitter:card" content="summary_large_image">`;
  });
  return new Map([
    ["retrospective/index.html", page("retrospective/", { TITLE: "Past seasons", DESCRIPTION: "Reports and demos from past provably.fast research seasons.", NAV_CURRENT: "page", CONTENT: fill(index, { ...metadata, REPORT: report }).trimEnd() })],
    ["retrospective/season-1/index.html", page("retrospective/season-1/", { TITLE: "Season 1: whole Stwo proofs", DESCRIPTION: `The first whole-proof season: proof time, then peak memory. The retrospective ${report}; a browser demo is proposed.`, NAV_CURRENT: "true", CONTENT: fill(season, { ...metadata, REPORT_SLOT: reportSlot(reportPublished) }).trimEnd() })],
  ]);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.some((arg) => arg !== "--check")) throw new Error("usage: build-retrospective.mjs [--check]");
  const [history, shell, index, season, app] = await Promise.all([
    readFile(resolve(ROOT, "data/campaigns.json"), "utf8"),
    ...["shell.html", "index.html", "season-1.html"].map((name) => readFile(resolve(ROOT, "src/retrospective", name), "utf8")),
    readFile(resolve(ROOT, "app.html"), "utf8"),
  ]);
  const mark = app.match(/<symbol id="pf-mark"[\s\S]*?<\/symbol>/)?.[0];
  if (!mark) throw new Error("app.html has no brand mark");
  const { PUBLIC_FILES } = await import("./deploy-manifest.mjs");
  for (const [name, content] of renderRetrospectives(JSON.parse(history), shell, index, season, mark, { reportPublished: PUBLIC_FILES.includes(REPORT_PAGE) })) {
    const path = resolve(ROOT, name);
    if (args.includes("--check")) {
      if (await readFile(path, "utf8").catch(() => null) !== content) throw new Error(`${name} is stale; run node scripts/build-retrospective.mjs`);
    } else {
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, content);
    }
  }
  process.stdout.write(`retrospective pages: ${args.includes("--check") ? "checked" : "generated"}\n`);
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) await main();
