#!/usr/bin/env node

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const scratch = await mkdtemp(resolve(tmpdir(), "pvfast-site-build-boundary-"));

function run(script) {
  return spawnSync(process.execPath, [resolve(scratch, "scripts", script), "--check"], {
    cwd: scratch,
    encoding: "utf8",
  });
}

try {
  for (const directory of ["assets", "scripts", "src", "vendor"]) await mkdir(resolve(scratch, directory), { recursive: true });
  for (const path of [
    "assets/runtime.manifest.json",
    "assets/world-runtime.js",
    "assets/motion-runtime.js",
    "package.json",
    "package-lock.json",
    "scripts/build.mjs",
    "scripts/verify-generated.mjs",
    "scripts/verify-lockfile.mjs",
    "src/world-runtime.js",
    "src/motion-runtime.js",
    "vendor/elk.bundled.cjs",
  ]) await cp(resolve(ROOT, path), resolve(scratch, path));
  await symlink(resolve(ROOT, "node_modules"), resolve(scratch, "node_modules"), "dir");

  const cleanBuild = run("build.mjs");
  assert.equal(
    cleanBuild.status,
    0,
    `clean source build failed:\nstdout:\n${cleanBuild.stdout}\nstderr:\n${cleanBuild.stderr}`,
  );
  assert.equal(run("verify-lockfile.mjs").status, 0);

  const runtimePath = resolve(scratch, "assets/motion-runtime.js");
  const manifestPath = resolve(scratch, "assets/runtime.manifest.json");
  const forgedRuntime = Buffer.concat([await readFile(runtimePath), Buffer.from("\n/* forged */\n")]);
  await writeFile(runtimePath, forgedRuntime);
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.motion_runtime_sha256 = createHash("sha256").update(forgedRuntime).digest("hex");
  await writeFile(manifestPath, `${JSON.stringify(manifest)}\n`, "utf8");
  assert.equal(run("verify-generated.mjs").status, 0, "self-asserted hash check should reproduce the old gap");
  const forgedBuild = run("build.mjs");
  assert.notEqual(forgedBuild.status, 0);
  assert.match(forgedBuild.stderr, /differs from reviewed source build/);

  const packagePath = resolve(scratch, "package.json");
  const packageManifest = JSON.parse(await readFile(packagePath, "utf8"));
  packageManifest.devDependencies.rollup = "0.0.0";
  await writeFile(packagePath, `${JSON.stringify(packageManifest, null, 2)}\n`, "utf8");
  const staleLock = run("verify-lockfile.mjs");
  assert.notEqual(staleLock.status, 0);
  assert.match(staleLock.stderr, /do not match package manifest/);
} finally {
  await rm(scratch, { recursive: true, force: true });
}

process.stdout.write("site build boundary: ok\n");
