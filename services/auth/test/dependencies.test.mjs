import assert from "node:assert/strict";
import { mkdtemp, mkdir, cp, writeFile, rm, rename, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { afterEach, test } from "node:test";

const fixtures = [];
afterEach(async () => {
  await Promise.all(fixtures.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function fixture(installedPackages) {
  const root = await mkdtemp(join(tmpdir(), "pvfast-auth-dependencies-"));
  fixtures.push(root);
  await mkdir(join(root, "scripts"));
  await mkdir(join(root, "node_modules"));
  await cp(new URL("../scripts/verify-dependencies.mjs", import.meta.url), join(root, "scripts/verify-dependencies.mjs"));
  await writeFile(join(root, "package-lock.json"), JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { pinned: "1.0.0" }, devDependencies: { tool: "2.0.0" } },
      "node_modules/pinned": { version: "1.0.0", resolved: "https://registry.test/pinned", integrity: "sha512-pinned" },
      "node_modules/tool": { version: "2.0.0", resolved: "https://registry.test/tool", integrity: "sha512-tool" },
      "node_modules/transitive": { version: "3.0.0", resolved: "https://registry.test/transitive", integrity: "sha512-transitive" },
    },
  }));
  await writeFile(join(root, "node_modules/.package-lock.json"), JSON.stringify({
    lockfileVersion: 3, packages: installedPackages,
  }));
  for (const path of Object.keys(installedPackages)) {
    await mkdir(join(root, path), { recursive: true });
  }
  return root;
}

function verify(root) {
  return spawnSync(process.execPath, [join(root, "scripts/verify-dependencies.mjs")], {
    cwd: root, encoding: "utf8",
  });
}

const pinned = {
  "node_modules/pinned": { version: "1.0.0", resolved: "https://registry.test/pinned", integrity: "sha512-pinned" },
  "node_modules/tool": { version: "2.0.0", resolved: "https://registry.test/tool", integrity: "sha512-tool" },
  "node_modules/transitive": { version: "3.0.0", resolved: "https://registry.test/transitive", integrity: "sha512-transitive" },
};

test("installed dependency identity matches the current lockfile", async () => {
  const result = verify(await fixture(pinned));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /auth dependency identity: ok/);
});

test("stale, missing and unpinned dependency trees fail closed", async () => {
  const cases = [
    { ...pinned, "node_modules/tool": { ...pinned["node_modules/tool"], version: "1.9.0" } },
    { "node_modules/pinned": pinned["node_modules/pinned"] },
    { "node_modules/pinned": pinned["node_modules/pinned"], "node_modules/tool": pinned["node_modules/tool"] },
    { ...pinned, "node_modules/extra": { version: "9.0.0" } },
  ];
  for (const packages of cases) {
    const result = verify(await fixture(packages));
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /AUTH_(?:DEPENDENCY_MISMATCH|DIRECT_DEPENDENCY_MISSING|DEPENDENCY_MISSING|DEPENDENCY_UNPINNED)/);
  }
});

test("linked or non-directory package objects fail closed", async () => {
  for (const target of ["missing", "external"]) {
    const root = await fixture(pinned);
    const packagePath = join(root, "node_modules/transitive");
    await rm(packagePath, { recursive: true });
    const destination = join(root, target);
    if (target === "external") await mkdir(destination);
    await symlink(destination, packagePath);
    const result = verify(root);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /AUTH_DEPENDENCY_OBJECT_INVALID/);
  }
});

test("linked dependency root fails closed", async () => {
  const root = await fixture(pinned);
  const nodeModules = join(root, "node_modules");
  const external = join(root, "external");
  await rename(nodeModules, external);
  await symlink(external, nodeModules);
  const result = verify(root);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /AUTH_DEPENDENCY_ROOT_INVALID/);
});
