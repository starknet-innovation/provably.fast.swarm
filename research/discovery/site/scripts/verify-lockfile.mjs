#!/usr/bin/env node

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packageManifest = JSON.parse(await readFile(resolve(ROOT, "package.json"), "utf8"));
const lock = JSON.parse(await readFile(resolve(ROOT, "package-lock.json"), "utf8"));
const root = lock.packages && lock.packages[""];
const canonicalEntries = (value) => Object.entries(value || {}).sort(([left], [right]) => left.localeCompare(right));

if (lock.lockfileVersion !== 3 || lock.name !== packageManifest.name || lock.version !== packageManifest.version || !root) throw new Error("package lock root does not match package manifest");
for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
  const declared = packageManifest[field] || {};
  const locked = root[field] || {};
  if (JSON.stringify(canonicalEntries(declared)) !== JSON.stringify(canonicalEntries(locked))) throw new Error(`package lock ${field} do not match package manifest`);
  for (const [name, version] of Object.entries(declared)) {
    const entry = lock.packages[`node_modules/${name}`];
    if (!entry || entry.version !== version) throw new Error(`package lock does not pin ${name} at ${version}`);
  }
}

process.stdout.write("package lock consistency: ok\n");
