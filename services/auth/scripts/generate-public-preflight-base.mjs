#!/usr/bin/env node
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const root = process.argv[2];
if (!root) {
  throw new Error("usage: generate-public-preflight-base.mjs <pinned-source-root>");
}

const currentFiles = {
  "crates/stwo/src/prover/backend/simd/fft/ifft.rs":
    "998ce93d1ccbbb6e25875222ed844095ba0cc8c4",
  "crates/stwo/src/prover/backend/simd/fft/rfft.rs":
    "b522d7633f327e87e3bd6ada1bbe2713c6a4af60",
};
const stagedFiles = {
  ...currentFiles,
  "crates/stwo/src/prover/backend/simd/fft/mod.rs":
    "469ee98724df8ca97ec5c7a8040c6002f1645a07",
  "crates/stwo/src/prover/backend/simd/m31.rs":
    "4d662ccbebe3850af5ef6930641cb189f842870e",
};

function gitBlobDigest(bytes) {
  return createHash("sha1")
    .update(`blob ${bytes.length}\0`)
    .update(bytes)
    .digest("hex");
}

async function loadSources(files) {
  const sources = {};
  for (const [path, expected] of Object.entries(files)) {
    const bytes = await readFile(resolve(root, path));
    const actual = gitBlobDigest(bytes);
    if (actual !== expected) {
      throw new Error(`${path}: expected blob ${expected}, received ${actual}`);
    }
    sources[path] = bytes.toString("utf8");
  }
  return sources;
}

const currentSources = await loadSources(currentFiles);
const stagedSources = await loadSources(stagedFiles);
const generated =
  "// Generated from the frozen public upstream blobs. Do not edit.\n" +
  `export const PUBLIC_PREFLIGHT_BASE = ${JSON.stringify(currentSources, null, 2)} as const;\n` +
  `export const STAGED_PUBLIC_PREFLIGHT_BASE = ${JSON.stringify(stagedSources, null, 2)} as const;\n`;
await writeFile(new URL("../src/public-preflight-base.ts", import.meta.url), generated);
