#!/usr/bin/env node

// verify-projections.mjs finds the mathematics challenge by its id, so a second challenge with
// no evaluator (kind MATHEMATICS, as scripts/challenges.py writes it) passes, while a wrong kind
// or site on the starks entry still fails. Runs the real script on a copy of the site with an
// edited data/campaigns.json.

import assert from "node:assert/strict";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const scratch = await mkdtemp(resolve(tmpdir(), "pvfast-verify-projections-"));
const site = resolve(scratch, "site");

try {
  await cp(ROOT, site, { recursive: true, filter: (path) => basename(path) !== "node_modules" });
  await cp(resolve(ROOT, "../proof_workload"), resolve(scratch, "proof_workload"), { recursive: true });
  const registry = JSON.parse(await readFile(resolve(ROOT, "data/campaigns.json"), "utf8"));
  const starks = registry.campaigns.find((entry) => entry.campaign_id === "proven-mca-graph-v1");
  const others = registry.campaigns.filter((entry) => entry !== starks);

  function check(campaigns) {
    return writeFile(resolve(site, "data/campaigns.json"), `${JSON.stringify({ ...registry, campaigns }, null, 1)}\n`)
      .then(() => spawnSync(process.execPath, [resolve(site, "scripts/verify-projections.mjs")], { encoding: "utf8" }));
  }

  // A second challenge with no evaluator, listed before starks.
  const second = { ...starks, campaign_id: "a-second-mathematics-v1", title: "A second challenge",
    site: "second.provably.fast", topic: "SECOND", graph_digest: "b".repeat(64), brief: "second-agent.md",
    rules: { ...starks.rules, page: "rules/second.md" } };
  const passed = await check([second, ...others, starks]);
  assert.equal(passed.status, 0, passed.stderr);

  // The starks entry is still held to its kind and its site.
  const { kind: _kind, ...measured } = starks;
  for (const wrong of [{ ...measured, host: "a host", files: "some files" }, { ...starks, site: "second.provably.fast" }]) {
    const failed = await check([...others, wrong]);
    assert.notEqual(failed.status, 0);
    assert.match(failed.stderr, /the mathematics challenge on starks\.provably\.fast/);
  }
  const missing = await check([second, ...others]);
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /the mathematics challenge on starks\.provably\.fast/);
} finally {
  await rm(scratch, { recursive: true, force: true });
}

process.stdout.write("projection check with a second challenge of kind MATHEMATICS: ok\n");
