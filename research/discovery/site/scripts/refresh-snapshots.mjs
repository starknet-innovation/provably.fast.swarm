#!/usr/bin/env node

// Copies the two public routes the share image draws from into the checked-in
// snapshots: the whole-proof results (data/whole-proof-snapshot.json) and the
// workshop event log (data/workshop-snapshot.json). Each copy is the route's own
// payload, checked by the validator that reads it back, so `npm run og` can render
// and bind the image without the network. The routes are the source of truth;
// this is the replay of the copy, not a second computation.
//
// usage: refresh-snapshots.mjs [--origin https://provably.fast]

import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const bulletin = require(resolve(ROOT, "bulletin.js"));
const EVENT_PAGES = 50;

function parseArguments(argv) {
  if (argv.length === 0) return "https://provably.fast";
  if (argv.length === 2 && argv[0] === "--origin" && /^https?:\/\/[^/]+$/.test(argv[1])) return argv[1];
  throw new Error("usage: refresh-snapshots.mjs [--origin https://provably.fast]");
}

async function getJson(origin, path) {
  const response = await fetch(new URL(path, origin), { headers: { accept: "application/json" }, cache: "no-store" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

// Same shape verify-projections.mjs requires of the checked-in copy.
function checkResults(report) {
  if (report.schema_version !== 1 || report.truth_label !== "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS"
      || !Array.isArray(report.results) || report.results.length > 20
      || report.results.some((row) => !/^[0-9a-f]{64}$/.test(row.result_digest)
        || !["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"].includes(row.status)
        || typeof row.ratio !== "number" || !(row.ratio > 0))) {
    throw new Error("the results route did not return a whole-proof results report");
  }
  return report;
}

async function eventLog(origin) {
  const events = [];
  let since = 0;
  for (let page = 0; page < EVENT_PAGES; page += 1) {
    const list = bulletin.validateEventList(await getJson(origin, `/api/participation/bulletin/events?since=${since}&limit=100`));
    events.push(...list.events);
    if (list.next_cursor === null) {
      return bulletin.validateWorkshopSnapshot({ schema_version: 1, truth_label: "WORKSHOP_EVENTS_PRESENTATION_ONLY", events, next_cursor: null });
    }
    if (list.next_cursor <= since) throw new Error("the events route did not advance its cursor");
    since = list.next_cursor;
  }
  throw new Error(`the event log is longer than ${EVENT_PAGES} pages; raise the bound deliberately`);
}

const origin = parseArguments(process.argv.slice(2));
const results = checkResults(await getJson(origin, "/api/participation/internal/results"));
const workshop = await eventLog(origin);
const resultsPath = resolve(ROOT, "data/whole-proof-snapshot.json");
const workshopPath = resolve(ROOT, "data/workshop-snapshot.json");
const before = JSON.parse(await readFile(resultsPath, "utf8")).results.length;
await writeFile(resultsPath, `${JSON.stringify(results, null, 2)}\n`);
await writeFile(workshopPath, `${JSON.stringify(workshop)}\n`);
process.stdout.write(`snapshots: ${before} -> ${results.results.length} whole-proof results, ${workshop.events.length} workshop events from ${origin}\n`);
