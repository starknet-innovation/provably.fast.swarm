#!/usr/bin/env node

// Deterministic Cloudflare Pages build for research/discovery/site.
//
// Order matters. The lockfile is checked before anything is built, the
// generated runtime bundles are rebuilt from source and compared against the
// reviewed bytes before it can be published, the site tests run against the
// tree that is about to ship, and only then is dist/ assembled from the
// reviewed allowlist in deploy-manifest.mjs.
//
// dist/ is rebuilt from empty every time, so a file removed from the allowlist
// disappears from the next deployment instead of lingering.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, lstat, mkdir, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { PUBLIC_FILES, forbid, validateManifest } from "./deploy-manifest.mjs";
import { localSitePath } from "./site-paths.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");

function run(command, args) {
  const result = spawnSync(command, args, { cwd: ROOT, encoding: "utf8", stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} failed with status ${result.status}`);
}

const node = (script, ...args) => run(process.execPath, [resolve(HERE, script), ...args]);

// The install must have honoured .npmrc. A dependency install script is
// arbitrary code with repository write access, so refuse to build rather than
// publish a tree that may have been produced with them enabled.
async function assertInstallScriptsDisabled() {
  const npmrc = await readFile(resolve(ROOT, ".npmrc"), "utf8").catch(() => "");
  if (!/^\s*ignore-scripts\s*=\s*true\s*$/m.test(npmrc)) {
    throw new Error("site/.npmrc must set ignore-scripts=true before a deployable build");
  }
}

async function walk(directory, base = directory) {
  const out = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const absolute = join(directory, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(absolute, base)));
    else out.push(relative(base, absolute));
  }
  return out.sort();
}

// Copy exactly the allowlist, refusing any entry a forbidden rule also matches.
//
// The forbidden gate can only see the path it is given, so it cannot tell that
// an allowlisted name points somewhere else. lstat() rejects a symlink before
// copyFile() would dereference it, and the realpath check rejects any source
// that resolves outside the site root -- without both, replacing v2.css
// with a link to package-lock.json would publish the lockfile's contents under
// a public name.
const ROOT_REAL = await realpath(ROOT);

// Browsers keep scripts and stylesheets for hours, but always revalidate the
// page. A deployed page that names last deployment's v2.js would run old code
// against new markup, so every local script and stylesheet reference in the
// published page carries its file's digest. The source pages are untouched.
export const PAGES = ["index.html", "standings.html", "updates.html", "you.html", "stwo-on-ethereum.html", "app.html", "retrospective/index.html", "retrospective/season-1/index.html",
  "retrospective/season-1/report/index.html", "retrospective/season-1/report/mechanisms/index.html",
  "retrospective/season-1/report/findings/index.html", "retrospective/season-1/report/record/index.html"];

export function fingerprintAssets(html, digestOf, page = "index.html") {
  return html.replace(/(<(?:script|link)\b[^>]*\b(?:src|href)=")([^"?#:]+\.(?:js|css))(")/g,
    (reference, before, path, after) => {
      const resolved = localSitePath(path, page);
      const digest = resolved ? digestOf(resolved) : null;
      return digest ? `${before}${path}?v=${digest}${after}` : reference;
    });
}

async function fingerprintPage(destination) {
  const digests = new Map();
  for (const path of PUBLIC_FILES.filter((name) => /\.(?:js|css)$/.test(name))) {
    digests.set(path, createHash("sha256").update(await readFile(resolve(destination, path))).digest("hex").slice(0, 12));
  }
  for (const name of PAGES) {
    const page = resolve(destination, name);
    await writeFile(page, fingerprintAssets(await readFile(page, "utf8"), (path) => digests.get(path) ?? null, name));
  }
}

export async function buildDist(destination) {
  validateManifest();
  await rm(destination, { recursive: true, force: true });
  await mkdir(destination, { recursive: true });
  for (const path of PUBLIC_FILES) {
    const reason = forbid(path);
    if (reason) throw new Error(`allowlisted path ${path} is also forbidden: ${reason}`);
    const source = resolve(ROOT, path);
    const info = await lstat(source).catch(() => null);
    if (!info) throw new Error(`allowlisted path ${path} is missing from the site tree`);
    if (info.isSymbolicLink()) throw new Error(`allowlisted path ${path} is a symlink; refusing to publish its target`);
    if (!info.isFile()) throw new Error(`allowlisted path ${path} is not a regular file`);
    const real = await realpath(source);
    if (real !== resolve(ROOT_REAL, path)) throw new Error(`allowlisted path ${path} resolves outside the site root to ${real}`);
    const target = resolve(destination, path);
    await mkdir(dirname(target), { recursive: true });
    await copyFile(source, target);
  }
  await fingerprintPage(destination);
  const written = await walk(destination);
  const expected = [...PUBLIC_FILES].sort();
  const extra = written.filter((path) => !expected.includes(path));
  if (extra.length) throw new Error(`dist contains files outside the allowlist: ${extra.join(", ")}`);
  if (written.length !== expected.length) throw new Error("dist does not match the allowlist");
  return written;
}

async function main() {
  // Cheapest, most structural check first: a malformed allowlist must not be
  // discovered after a bundle rebuild has already run.
  validateManifest();
  await assertInstallScriptsDisabled();

  node("verify-lockfile.mjs");
  node("build.mjs", "--check");
  node("verify-generated.mjs");
  node("build-retrospective.mjs", "--check");
  // Refuse to publish data the site's own shipped validators reject, so a
  // stale or hand-edited projection fails here instead of in a browser.
  node("verify-projections.mjs");
  node("test-og-provenance.mjs");
  node("verify-og-provenance.mjs");

  node("test-layout.mjs");
  node("test-layout-validator.mjs");
  node("test-presentation.mjs");
  node("test-build-boundary.mjs");
  node("test-deploy-boundary.mjs");

  const written = await buildDist(resolve(ROOT, "dist"));
  process.stdout.write(`site dist: ok (${written.length} files)\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await main();
