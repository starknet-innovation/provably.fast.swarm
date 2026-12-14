import assert from "node:assert/strict";
import { lstat, readFile, realpath } from "node:fs/promises";
import { sep } from "node:path";

const root = new URL("../", import.meta.url);
const expected = JSON.parse(await readFile(new URL("package-lock.json", root), "utf8"));
let installed;
try {
  installed = JSON.parse(await readFile(new URL("node_modules/.package-lock.json", root), "utf8"));
} catch {
  throw new Error("AUTH_DEPENDENCY_LOCK_MISSING");
}

assert.equal(expected.lockfileVersion, 3, "AUTH_LOCKFILE_VERSION_INVALID");
assert.equal(installed.lockfileVersion, expected.lockfileVersion, "AUTH_DEPENDENCY_LOCK_VERSION_MISMATCH");
assert.ok(expected.packages?.[""], "AUTH_LOCKFILE_ROOT_MISSING");
assert.ok(installed.packages && typeof installed.packages === "object", "AUTH_DEPENDENCY_TREE_INVALID");

const identityFields = ["version", "resolved", "integrity", "link"];
for (const [path, actual] of Object.entries(installed.packages)) {
  const pinned = expected.packages[path];
  assert.ok(pinned, `AUTH_DEPENDENCY_UNPINNED:${path}`);
  for (const field of identityFields) {
    assert.deepEqual(actual[field], pinned[field], `AUTH_DEPENDENCY_MISMATCH:${path}:${field}`);
  }
}

// Invariant: every required lock entry exists, and every installed package is
// a real directory inside this owned node_modules tree, never a link target.
for (const [path, pinned] of Object.entries(expected.packages)) {
  if (path && pinned.optional !== true) {
    assert.ok(installed.packages[path], `AUTH_DEPENDENCY_MISSING:${path}`);
  }
}

const serviceRoot = await realpath(root);
const installedRootUrl = new URL("node_modules", root);
const installedRootMetadata = await lstat(installedRootUrl);
assert.ok(installedRootMetadata.isDirectory() && !installedRootMetadata.isSymbolicLink(),
  "AUTH_DEPENDENCY_ROOT_INVALID");
const installedRoot = await realpath(installedRootUrl);
assert.equal(installedRoot, serviceRoot + sep + "node_modules",
  "AUTH_DEPENDENCY_ROOT_OUTSIDE_SERVICE");
for (const path of Object.keys(installed.packages)) {
  if (path) {
    const packageUrl = new URL(path, root);
    const metadata = await lstat(packageUrl);
    assert.ok(metadata.isDirectory() && !metadata.isSymbolicLink(),
      `AUTH_DEPENDENCY_OBJECT_INVALID:${path}`);
    const resolved = await realpath(packageUrl);
    assert.ok(resolved.startsWith(installedRoot + sep),
      `AUTH_DEPENDENCY_OUTSIDE_ROOT:${path}`);
  }
}

for (const name of [
  ...Object.keys(expected.packages[""].dependencies || {}),
  ...Object.keys(expected.packages[""].devDependencies || {}),
]) {
  assert.ok(installed.packages[`node_modules/${name}`], `AUTH_DIRECT_DEPENDENCY_MISSING:${name}`);
}

console.log("auth dependency identity: ok");
