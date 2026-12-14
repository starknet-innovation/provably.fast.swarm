#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

// The share image is og-card.html rendered (npm run og): both must be the pair the sidecar records.
export async function verifyOgProvenance(root = ROOT) {
  const provenance = JSON.parse(await readFile(resolve(root, "assets/og.provenance.json"), "utf8"));
  if (Object.keys(provenance).sort().join(",") !== "card_sha256,image_sha256") {
    throw new Error("share image provenance is malformed");
  }
  const card = digest(await readFile(resolve(root, "og-card.html")));
  const image = digest(await readFile(resolve(root, "assets/og.png")));
  if (provenance.card_sha256 !== card || provenance.image_sha256 !== image) {
    throw new Error("share image is stale for its card; run npm run og");
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await verifyOgProvenance();
  process.stdout.write("share image provenance: ok\n");
}
