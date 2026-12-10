#!/usr/bin/env node

import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyOgProvenance } from "./verify-og-provenance.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
await verifyOgProvenance(root);

const fixture = await mkdtemp(resolve(tmpdir(), "pf-og-provenance-"));
try {
  await mkdir(resolve(fixture, "assets"));
  for (const path of ["og-card.html", "assets/og.png", "assets/og.provenance.json"]) {
    await writeFile(resolve(fixture, path), await readFile(resolve(root, path)));
  }
  await verifyOgProvenance(fixture);
  // A card edited without a new render, or an image swapped by hand, is refused.
  await writeFile(resolve(fixture, "og-card.html"), "changed card\n");
  await assert.rejects(verifyOgProvenance(fixture), /share image is stale/);
  await writeFile(resolve(fixture, "og-card.html"), await readFile(resolve(root, "og-card.html")));
  await writeFile(resolve(fixture, "assets/og.png"), "changed image\n");
  await assert.rejects(verifyOgProvenance(fixture), /share image is stale/);
  await writeFile(resolve(fixture, "assets/og.provenance.json"), "{\"image_sha256\":\"x\"}\n");
  await assert.rejects(verifyOgProvenance(fixture), /malformed/);
} finally {
  await rm(fixture, { recursive: true, force: true });
}
process.stdout.write("share image provenance tests: ok\n");
