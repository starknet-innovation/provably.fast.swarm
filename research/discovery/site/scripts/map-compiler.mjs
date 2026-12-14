#!/usr/bin/env node
// Deterministic research-map compiler: graph projection + world ledger export
// -> data/world.json. Same inputs always produce byte-identical output. This
// is presentation geometry only: it never computes a verdict, never widens
// evidence, and never binds marker state to anything the projection does not
// already carry.

import { createRequire } from "node:module";
import { readFile, rename, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SITE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// The layout itself lives in world-compiler.js, which the page also runs.
const { createWorld, canonicalBytes } = createRequire(import.meta.url)("../world-compiler.js");

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag || !flag.startsWith("--") || !value) {
      throw new Error("usage: map-compiler.mjs --projection PATH --map PATH --output PATH");
    }
    options[flag.slice(2)] = value;
  }
  if (!options.projection || !options.map || !options.output) {
    throw new Error("usage: map-compiler.mjs --projection PATH --map PATH --output PATH");
  }
  return options;
}


async function writeAtomic(path, bytes) {
  const target = resolve(path);
  const temporary = `${target}.${process.pid}.tmp`;
  await writeFile(temporary, bytes, { encoding: "utf8", mode: 0o644 });
  await rename(temporary, target);
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const projection = JSON.parse(await readFile(resolve(options.projection), "utf8"));
  const mapExport = JSON.parse(await readFile(resolve(options.map), "utf8"));
  await writeAtomic(resolve(options.output), canonicalBytes(await createWorld(projection, mapExport)));
}

if (resolve(process.argv[1] || "") === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`world generation failed: ${error.message}\n`);
    process.exitCode = 1;
  });
}

export { canonicalBytes, createWorld, SITE_ROOT };
