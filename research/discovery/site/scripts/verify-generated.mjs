#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const manifest = JSON.parse(await readFile(resolve(ROOT, "assets/runtime.manifest.json"), "utf8"));
const checks = [
  ["world_source_sha256", "src/world-runtime.js"],
  ["world_runtime_sha256", "assets/world-runtime.js"],
  ["motion_source_sha256", "src/motion-runtime.js"],
  ["motion_runtime_sha256", "assets/motion-runtime.js"],
  ["package_lock_sha256", "package-lock.json"],
  ["vendored_elk_sha256", "vendor/elk.bundled.cjs"],
];
if (manifest.schema_version !== 4 || manifest.generated_by !== "site/scripts/build.mjs") throw new Error("unsupported runtime manifest");
// The manifest records what the bundles redistribute, so the deployment can
// require a license text for each. An empty map means the detector silently
// stopped working and every transitive dependency would ship uncredited.
if (!manifest.redistributed || typeof manifest.redistributed !== "object" || !Object.keys(manifest.redistributed).length) {
  throw new Error("runtime manifest records no redistributed packages");
}
for (const [name, entry] of Object.entries(manifest.redistributed)) {
  if (typeof entry?.version !== "string" || typeof entry?.license !== "string") throw new Error(`runtime manifest has no version and license for ${name}`);
}
for (const [field, path] of checks) {
  if (manifest[field] !== digest(await readFile(resolve(ROOT, path)))) throw new Error(`stale generated asset: ${path}`);
}
process.stdout.write("generated assets: ok\n");
