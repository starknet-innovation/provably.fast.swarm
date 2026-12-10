#!/usr/bin/env node

// The deployment boundary, tested from both sides.
//
// Omission: the required set is derived from the source the browser actually
// parses -- script/link/img references in app.html and fetch() targets in the
// allowlisted scripts -- not restated here. Adding an asset to the page without
// adding it to the allowlist fails, which is the failure that would otherwise
// reach production as a 404.
//
// Inclusion: every allowlisted path, and every file a real build writes, is
// checked against the forbidden rules and against a set of private files known
// to exist in the site tree.

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, readdir, writeFile, mkdir, symlink, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { copyFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { PUBLIC_FILES, FORBIDDEN_PATTERNS, LICENSE_FILES, forbid, validateManifest, licensePathFor } from "./deploy-manifest.mjs";
import { buildDist, fingerprintAssets, PAGES } from "./build-dist.mjs";
import { localSitePath } from "./site-paths.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const allow = new Set(PUBLIC_FILES);

const EXTERNAL = /^(#|https?:|data:|mailto:|\/\/)/;
// A challenge site serves these itself, not from a published file: its Rules page from its Worker
// (site-host/worker.js forwards it to thread-pages/worker.js, internal #1187), and its join prompt from the
// files its export writes (site-host/join.py). Without one, v2.js shows the agent brief.
const SITE_SERVED = /^\/(rules|join-prompt\.txt)$/;

function add(found, raw, from = "index.html") {
  const value = raw.trim();
  // A link into /api/ goes to the worker, as fetches there do (fetchesIn), not to a published file.
  if (!value || EXTERNAL.test(value) || value.startsWith("/api/") || SITE_SERVED.test(value)) return;
  // A link to the site root is the front page itself.
  const path = localSitePath(value, from);
  if (!path) return;
  // Pages serves an extension-less link from name.html when that file is published, as it
  // serves /standings from standings.html; otherwise from the directory's index.
  const page = path.endsWith("/index.html") ? `${path.slice(0, -"/index.html".length)}.html` : null;
  found.add(page && allow.has(page) ? page : path);
}

// Both quote styles and srcset, so a reference written differently is still
// required to be in the allowlist rather than silently unchecked.
function referencesIn(html, from = "index.html") {
  const found = new Set();
  for (const match of html.matchAll(/(?:src|href)\s*=\s*["']([^"']+)["']/g)) add(found, match[1], from);
  for (const match of html.matchAll(/srcset\s*=\s*["']([^"']+)["']/g)) {
    for (const candidate of match[1].split(",")) add(found, candidate.trim().split(/\s+/)[0], from);
  }
  return found;
}

// Stylesheets can pull assets the HTML never names. A quoted url() is taken whole,
// so a url() nested inside an inline data: SVG is not read as a separate path.
function urlsIn(css, from) {
  const found = new Set();
  for (const match of css.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^"')\s]+))\s*\)/g)) {
    add(found, match[1] ?? match[2] ?? match[3], from);
  }
  return found;
}

// Single quotes and backticks too; a template literal with no interpolation is
// still a literal path. v2.js reads its data files through getJson(), so that
// counts as a fetch. /api/ belongs to the worker, not to the published files.
function fetchesIn(source) {
  const found = new Set();
  for (const match of source.matchAll(/(?:fetch|getJson)\(\s*["'`]([^"'`$]+)["'`]/g)) {
    if (!match[1].startsWith("/api/")) add(found, match[1]);
  }
  return found;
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

// 1. The allowlist covers everything each page asks the browser to load.
for (const page of PAGES) {
  assert.ok(allow.has(page), `${page} is a page but the deployment allowlist omits it`);
  const htmlRefs = [...referencesIn(await readFile(resolve(ROOT, page), "utf8"), page)];
  assert.ok(htmlRefs.length > 0, `${page} parsed to zero references; the extractor is broken`);
  for (const reference of htmlRefs) {
    assert.ok(allow.has(reference), `${page} loads ${reference} but the deployment allowlist omits it`);
  }
}

// 2. The allowlist covers everything the shipped scripts fetch at runtime.
const scripts = PUBLIC_FILES.filter((path) => path.endsWith(".js"));
let fetchCount = 0;
for (const script of scripts) {
  for (const target of fetchesIn(await readFile(resolve(ROOT, script), "utf8"))) {
    fetchCount += 1;
    assert.ok(allow.has(target), `${script} fetches ${target} but the deployment allowlist omits it`);
  }
}
assert.ok(fetchCount > 0, "no runtime fetches found; the extractor is broken");

// 2b. The allowlist covers anything the shipped stylesheets pull in.
for (const sheet of PUBLIC_FILES.filter((path) => path.endsWith(".css"))) {
  for (const target of urlsIn(await readFile(resolve(ROOT, sheet), "utf8"), sheet)) {
    assert.ok(allow.has(target), `${sheet} references ${target} but the deployment allowlist omits it`);
  }
}

// 3. No allowlisted path is also forbidden, and none escapes the site root.
assert.equal(validateManifest(), PUBLIC_FILES.length, "validateManifest must accept the shipped allowlist");
for (const path of PUBLIC_FILES) {
  assert.equal(forbid(path), null, `allowlisted path ${path} matches a forbidden rule`);
  assert.ok(!path.startsWith("/") && !path.split("/").includes(".."), `allowlisted path ${path} escapes the site root`);
}
assert.equal(new Set(PUBLIC_FILES).size, PUBLIC_FILES.length, "the allowlist contains duplicates");

// 4. Private files that really exist in this tree stay out of the allowlist.
for (const path of [
  "package.json",
  "package-lock.json",
  ".npmrc",
  "src/world-runtime.js",
  "src/motion-runtime.js",
  "vendor/elk.bundled.cjs",
  "scripts/build.mjs",
  "scripts/build-dist.mjs",
  "scripts/deploy-manifest.mjs",
  "scripts/test-deploy-boundary.mjs",
  "assets/runtime.manifest.json",
]) {
  assert.ok(!allow.has(path), `${path} must not be published`);
  assert.ok(forbid(path), `${path} is private but no forbidden rule covers it`);
}

// 4a. A bundle version bump must replace, not accumulate, the executable
// participant archive in the deploy allowlist. Otherwise the projection gate
// either blocks production or an obsolete unchecked client remains public.
const participantManifest = JSON.parse(
  await readFile(resolve(ROOT, "data/participant/manifest.json"), "utf8"),
);
const participantArchives = PUBLIC_FILES.filter((path) =>
  /^data\/participant\/pvfast-participant-[0-9]+\.[0-9]+\.[0-9]+\.zip$/.test(path));
assert.deepEqual(
  participantArchives,
  [`data/participant/${participantManifest.bundle.name}`],
  "the deployment allowlist must contain exactly the manifest-pinned participant bundle",
);

// 4b. Every package the bundles actually redistribute must ship its license.
// The required set comes from the runtime manifest, which build.mjs writes from
// rollup's own module list, so a new transitive dependency fails here rather
// than shipping uncredited. Hand-listing this once missed seven packages.
const manifest = JSON.parse(await readFile(resolve(ROOT, "assets/runtime.manifest.json"), "utf8"));
const redistributed = Object.keys(manifest.redistributed ?? {});
assert.ok(["three", "animejs", "number-flow"].every((pkg) => redistributed.includes(pkg)),
  `runtime manifest lists ${redistributed.join(", ") || "nothing"}; the detector is broken`);
for (const pkg of redistributed) {
  const notice = licensePathFor(pkg);
  assert.ok(allow.has(notice), `the bundle redistributes ${pkg} (${manifest.redistributed[pkg].license}) but ${notice} is not published`);
  assert.ok(LICENSE_FILES.has(notice), `${notice} must be a declared license file`);
  const text = await readFile(resolve(ROOT, notice), "utf8");
  assert.match(text, /Copyright/i, `${notice} carries no copyright line`);
}
assert.ok(allow.has("vendor/THIRD_PARTY_NOTICES.md"), "the notices index must be published");

// LICENSE_FILES must be declared, not derived: a vendor path added to the
// allowlist must not become publishable just by being in the allowlist.
for (const notice of LICENSE_FILES) {
  assert.ok(allow.has(notice), `${notice} is a declared license file but is not published`);
  assert.equal(forbid(notice), null, `${notice} must be publishable`);
}
for (const vendorCode of ["vendor/elk.bundled.cjs", "vendor/ELKJS-LICENSE.md", "vendor/ROLLUP-LICENSE.md"]) {
  assert.ok(!LICENSE_FILES.has(vendorCode), `${vendorCode} is build-time only and must not be a license file`);
  assert.ok(forbid(vendorCode), `${vendorCode} must stay forbidden even if someone allowlists it`);
}

// 5. A real build writes the allowlist and nothing else.
const scratch = await mkdtemp(resolve(tmpdir(), "pvfast-deploy-boundary-"));
try {
  const dist = resolve(scratch, "dist");
  const written = await buildDist(dist);
  assert.deepEqual(written, [...PUBLIC_FILES].sort(), "dist contents do not match the allowlist");
  for (const path of written) {
    assert.equal(forbid(path), null, `built dist contains forbidden file ${path}`);
  }
  assert.ok(!written.some((path) => path.startsWith("node_modules/")), "dist must never contain node_modules");
  assert.ok(written.includes("index.html"), "dist must contain an entry point");
  for (const required of ["retrospective/index.html", "retrospective/season-1/index.html", "_headers",
    "retrospective/season-1/report/index.html", "retrospective/season-1/report/mechanisms/index.html", "retrospective/season-1/report/findings/index.html", "retrospective/season-1/report/record/index.html", "retrospective/season-1/report/like-for-like.live.js", "retrospective/season-1/report/sparse-merkle.live.js", "retrospective/season-1/report/striped-commitment.live.js", "retrospective/season-1/report/anatomy/iso.css", "retrospective/season-1/report/anatomy/LICENSE.txt"]) {
    assert.ok(written.includes(required), `dist must contain ${required}`);
  }
  assert.equal(await readFile(resolve(dist, "_headers"), "utf8"), "", "internal #644 introduces no isolation headers");

  // 5b. The published page names each local script and stylesheet by its digest,
  // so a new deployment never runs a browser's cached copy of the previous one.
  for (const page of PAGES) {
    const deployed = await readFile(resolve(dist, page), "utf8");
    const references = [...deployed.matchAll(/<(?:script|link)\b[^>]*\b(?:src|href)="([^"?#:]+\.(?:js|css))(?:\?v=([0-9a-f]{12}))?"/g)];
    const minimum = page.startsWith("retrospective/") ? 1 : 3;
    assert.ok(references.length >= minimum, `${page}: only ${references.length} script and stylesheet references found`);
    for (const [, path, digest] of references) {
      const expected = createHash("sha256").update(await readFile(resolve(dist, localSitePath(path, page)))).digest("hex").slice(0, 12);
      assert.equal(digest, expected, `${page}: ${path} is not fingerprinted with its own digest`);
    }
    assert.ok(!(await readFile(resolve(ROOT, page), "utf8")).includes("?v="), `the source ${page} stays unversioned`);
  }
  // Every other file ships byte for byte, so production can be checked against the
  // reviewed source (docs/launch/check-production.py).
  for (const path of written.filter((name) => !PAGES.includes(name))) {
    assert.ok((await readFile(resolve(dist, path))).equals(await readFile(resolve(ROOT, path))), `${path} must ship as reviewed; only the pages are rewritten`);
  }
  assert.equal(fingerprintAssets('<script src="https://cdn.test/x.js"></script><a href="a.js">', () => "0".repeat(12)),
    '<script src="https://cdn.test/x.js"></script><a href="a.js">', "only local script and stylesheet references are rewritten");
  assert.equal(localSitePath("../../v2.css", "retrospective/season-1/index.html"), "v2.css");
  assert.equal(localSitePath("?view=all", "app.html"), "app.html", "queries retain the current document");
  assert.equal(localSitePath("?view=all#main", "retrospective/season-1/index.html"), "retrospective/season-1/index.html");
  assert.equal(localSitePath("/retrospective/season-1/", "app.html"), "retrospective/season-1/index.html");
  assert.throws(() => localSitePath("../../../private.css", "retrospective/season-1/index.html"), /escapes site root/);
  assert.equal(fingerprintAssets('<link href="../../v2.css"><link href="/v2.css">',
    (path) => path === "v2.css" ? "a".repeat(12) : null, "retrospective/season-1/index.html"),
    '<link href="../../v2.css?v=aaaaaaaaaaaa"><link href="/v2.css?v=aaaaaaaaaaaa">');

  // 6. A stale dist is discarded, not merged into.
  await writeFile(resolve(dist, "leftover.txt"), "stale\n", "utf8");
  await mkdir(resolve(dist, "secrets"), { recursive: true });
  await writeFile(resolve(dist, "secrets/private.json"), "{}\n", "utf8");
  const rebuilt = await buildDist(dist);
  assert.deepEqual(rebuilt, [...PUBLIC_FILES].sort(), "a rebuild must clear files left by an earlier build");
  assert.deepEqual(await walk(dist), [...PUBLIC_FILES].sort(), "stale files survived a rebuild");
} finally {
  await rm(scratch, { recursive: true, force: true });
}

// 6b. An allowlisted name that has become a symlink must not publish its
// target. Exercised against a copy of the tree so the real one is untouched.
const linkScratch = await mkdtemp(resolve(tmpdir(), "pvfast-deploy-symlink-"));
try {
  const site = resolve(linkScratch, "site");
  await mkdir(resolve(site, "scripts"), { recursive: true });
  for (const name of ["deploy-manifest.mjs", "build-dist.mjs", "site-paths.mjs"]) {
    await copyFile(resolve(ROOT, "scripts", name), resolve(site, "scripts", name));
  }
  for (const path of PUBLIC_FILES) {
    await mkdir(dirname(resolve(site, path)), { recursive: true });
    await copyFile(resolve(ROOT, path), resolve(site, path));
  }
  await writeFile(resolve(site, "package-lock.json"), '{"private":"do not publish"}\n', "utf8");
  await unlink(resolve(site, "v2.css"));
  await symlink(resolve(site, "package-lock.json"), resolve(site, "v2.css"));

  const { buildDist: sandboxed } = await import(pathToFileURL(resolve(site, "scripts/build-dist.mjs")).href);
  await assert.rejects(
    () => sandboxed(resolve(linkScratch, "dist")),
    /is a symlink; refusing to publish its target/,
    "a symlinked allowlist entry must fail the build",
  );
  const leaked = await readFile(resolve(linkScratch, "dist/v2.css"), "utf8").catch(() => null);
  assert.equal(leaked, null, "the symlink target must never be written to dist");
} finally {
  await rm(linkScratch, { recursive: true, force: true });
}

// 7. The forbidden rules actually reject the shapes they name.
for (const path of [
  "node_modules/rollup/dist/rollup.js",
  "scripts/anything.mjs",
  "src/world-runtime.js",
  "src/motion-runtime.js",
  "vendor/elk.bundled.cjs",
  ".codex/START_HERE.md",
  "artifacts/demo/index.json",
  "campaigns/stwo-simd-kernel-v3/campaign.json",
  "tests/test_site.py",
  ".DS_Store",
]) {
  assert.ok(forbid(path), `forbidden rules failed to reject ${path}`);
}
assert.ok(FORBIDDEN_PATTERNS.every((rule) => rule.pattern instanceof RegExp && typeof rule.reason === "string"));

process.stdout.write("site deploy boundary: ok\n");
