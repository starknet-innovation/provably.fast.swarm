import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const serviceRoot = new URL("../", import.meta.url);
const migrationsRoot = new URL("../migrations/", import.meta.url);
const servicePath = fileURLToPath(serviceRoot);

function runSchemaWithTip(root, protectedMainTip, ...args) {
  const invocation = [
    "import { generateSchema } from './scripts/generate-schema.mjs';",
    `await generateSchema(${JSON.stringify({
      check: args.includes("--check"), protectedMainTip,
    })});`,
  ].join("\n");
  return spawnSync(
    process.execPath,
    ["--input-type=module", "--eval", invocation],
    { cwd: root, encoding: "utf8" },
  );
}

function runSchema(root, ...args) {
  return runSchemaWithTip(
    root,
    runGit(root, "rev-parse", "refs/remotes/origin/main"),
    ...args,
  );
}

function runGit(root, ...args) {
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim();
}

async function migrationDigests() {
  const names = (await readdir(migrationsRoot))
    .filter((name) => name.endsWith(".sql"))
    .sort();
  return Object.fromEntries(await Promise.all(names.map(async (name) => {
    const bytes = await readFile(new URL(name, migrationsRoot));
    return [name, createHash("sha256").update(bytes).digest("hex")];
  })));
}

// Run where there is a git checkout with origin/main to compare against. A copy of the tree with
// no git checkout skips it; outside CI / release gates, a shallow clone lacking
// refs/remotes/origin/main also skips with an actionable fetch command. Full clones missing
// origin/main still fail so migration immutability is never silently bypassed locally.
function schemaBaselineSkip() {
  const inside = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], { cwd: serviceRoot, encoding: "utf8" });
  if (inside.stdout?.trim() !== "true") {
    return "not a git checkout: schema generation compares migrations with origin/main";
  }
  const originMain = spawnSync(
    "git", ["rev-parse", "--verify", "--quiet", "refs/remotes/origin/main^{commit}"],
    { cwd: serviceRoot, encoding: "utf8" },
  );
  if (originMain.status !== 0 && process.env.GITHUB_ACTIONS !== "true" && process.env.REQUIRE_NODE !== "1") {
    const shallow = spawnSync("git", ["rev-parse", "--is-shallow-repository"], { cwd: serviceRoot, encoding: "utf8" });
    if (shallow.stdout?.trim() === "true") {
      return "origin/main ref absent in shallow clone; run git fetch origin main:refs/remotes/origin/main";
    }
  }
  return false;
}

test("schema generation never rewrites applied migrations", { skip: schemaBaselineSkip() }, async () => {
  const before = await migrationDigests();
  const manifestBefore = await readFile(new URL("../schema/migration-digests.json", import.meta.url));
  const result = runSchema(serviceRoot);

  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.deepEqual(await migrationDigests(), before);
  assert.deepEqual(
    await readFile(new URL("../schema/migration-digests.json", import.meta.url)),
    manifestBefore,
  );
});

async function schemaFixture(t, { freezeMigrations = true } = {}) {
  const root = await mkdtemp(join(tmpdir(), "pvfast-auth-schema-"));
  const fixture = join(root, "auth");
  t.after(() => rm(root, { recursive: true, force: true }));
  runGit(root, "init", "-q");
  runGit(root, "config", "user.name", "Schema Test");
  runGit(root, "config", "user.email", "schema-test@invalid.example");
  for (const directory of ["migrations", "schema", "scripts", "src"]) {
    await cp(join(servicePath, directory), join(fixture, directory), { recursive: true });
  }
  await cp(join(servicePath, "package.json"), join(fixture, "package.json"));
  await symlink(join(servicePath, "node_modules"), join(fixture, "node_modules"), "dir");
  if (freezeMigrations) {
    runGit(root, "add", "auth");
    runGit(root, "commit", "-qm", "trusted migration base");
  } else {
    runGit(root, "commit", "--allow-empty", "-qm", "empty trusted migration base");
  }
  runGit(root, "update-ref", "refs/remotes/origin/main", runGit(root, "rev-parse", "HEAD"));
  return fixture;
}

async function replaceMigrationDigest(fixture, index, contents) {
  const manifestPath = join(fixture, "schema", "migration-digests.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.migrations[index].sha256 = createHash("sha256").update(contents).digest("hex");
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
}

test("schema check rejects changed migration bytes even with a matching mutable digest", async (t) => {
  const fixture = await schemaFixture(t);
  const migration = join(fixture, "migrations", "0002_identity.sql");
  const rewritten = (await readFile(migration, "utf8")) + "\n-- rewritten\n";
  await writeFile(migration, rewritten);
  await replaceMigrationDigest(fixture, 1, rewritten);

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Immutable trusted-base migration changed/);
});

test("schema check rejects changed backfill DML that leaves the schema unchanged", async (t) => {
  const fixture = await schemaFixture(t);
  const migration = join(fixture, "migrations", "0002_identity.sql");
  const original = await readFile(migration, "utf8");
  const rewritten = original + "\nINSERT INTO participant_consent VALUES ('7', 0, 0, 0);\n";
  await writeFile(migration, rewritten);
  await replaceMigrationDigest(fixture, 1, rewritten);

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Immutable trusted-base migration changed/);
});

test("schema check permits only a new contiguous migration suffix", async (t) => {
  const fixture = await schemaFixture(t);
  // The synthetic suffix must sort after every real migration so this test
  // stays valid as the checked chain grows.
  const existing = (await readdir(join(fixture, "migrations")))
    .filter((name) => /^[0-9]{4}_.+\.sql$/.test(name))
    .map((name) => Number(name.slice(0, 4)));
  const next = Math.max(0, ...existing) + 1;
  const migrationName = `${String(next).padStart(4, "0")}_append_only_marker.sql`;
  const migrationContents = "-- Append-only migration marker.\n";
  await writeFile(join(fixture, "migrations", migrationName), migrationContents);
  const manifestPath = join(fixture, "schema", "migration-digests.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.migrations.push({
    file: migrationName,
    sha256: createHash("sha256").update(migrationContents).digest("hex"),
  });
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

  const result = runSchema(fixture, "--check");
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test("schema check rejects a trusted base whose migration tree lacks its manifest", async (t) => {
  const fixture = await schemaFixture(t);
  const root = join(fixture, "..");
  runGit(root, "rm", "--cached", "auth/schema/migration-digests.json");
  runGit(root, "commit", "-qm", "corrupt trusted base");
  runGit(root, "update-ref", "refs/remotes/origin/main", runGit(root, "rev-parse", "HEAD"));
  runGit(root, "commit", "--allow-empty", "-qm", "candidate branch head");

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Trusted-base migration tree and digest manifest disagree/);
});

test("schema check rejects a branch that does not include the protected main tip", async (t) => {
  const fixture = await schemaFixture(t);
  const root = join(fixture, "..");
  const branchBase = runGit(root, "rev-parse", "HEAD");
  runGit(root, "commit", "--allow-empty", "-qm", "new protected main migration epoch");
  runGit(root, "update-ref", "refs/remotes/origin/main", runGit(root, "rev-parse", "HEAD"));
  runGit(root, "switch", "-q", "-c", "stale-candidate", branchBase);
  runGit(root, "commit", "--allow-empty", "-qm", "stale candidate head");

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /requires the protected origin\/main tip; rebase/);
});

test("schema check rejects a stale local origin/main tracking ref", async (t) => {
  const fixture = await schemaFixture(t);
  const root = join(fixture, "..");
  const staleLocalTip = runGit(root, "rev-parse", "refs/remotes/origin/main");
  runGit(root, "commit", "--allow-empty", "-qm", "live protected main advances");
  const liveProtectedTip = runGit(root, "rev-parse", "HEAD");
  assert.notEqual(liveProtectedTip, staleLocalTip);

  const result = runSchemaWithTip(fixture, liveProtectedTip, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /origin\/main is stale or substituted/);
});

test("schema check rejects weakened table constraints even with a new digest", async (t) => {
  const fixture = await schemaFixture(t, { freezeMigrations: false });
  const migration = join(fixture, "migrations", "0002_identity.sql");
  const weakened = (await readFile(migration, "utf8"))
    .replace("CHECK(public_profile IN (0, 1))", "CHECK(public_profile IN (0, 2))");
  assert.notEqual(weakened, await readFile(migration, "utf8"));
  await writeFile(migration, weakened);

  await replaceMigrationDigest(fixture, 1, weakened);

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /does not reach the generated target schema/);
});

test("schema check preserves quoted SQL literal bytes", async (t) => {
  const fixture = await schemaFixture(t, { freezeMigrations: false });
  const migration = join(fixture, "migrations", "0002_identity.sql");
  const migrated = (await readFile(migration, "utf8"))
    + "\nCREATE TABLE literal_guard (value TEXT CHECK(value = 'a b'));\n";
  await writeFile(migration, migrated);
  await replaceMigrationDigest(fixture, 1, migrated);
  const target = join(fixture, "schema", "identity.sql");
  await writeFile(target, (await readFile(target, "utf8"))
    + "\nCREATE TABLE literal_guard (value TEXT CHECK(value = 'a  b'));\n");

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /does not reach the generated target schema/);
});

test("schema check binds partial-index predicate SQL", async (t) => {
  const fixture = await schemaFixture(t, { freezeMigrations: false });
  const migration = join(fixture, "migrations", "0002_identity.sql");
  const migrated = (await readFile(migration, "utf8"))
    + "\nCREATE INDEX consent_partial ON participant_consent(user_id) WHERE public_profile = 1;\n";
  await writeFile(migration, migrated);
  await replaceMigrationDigest(fixture, 1, migrated);
  const target = join(fixture, "schema", "identity.sql");
  await writeFile(target, (await readFile(target, "utf8"))
    + "\nCREATE INDEX consent_partial ON participant_consent(user_id) WHERE public_profile = 0;\n");

  const result = runSchema(fixture, "--check");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /does not reach the generated target schema/);
});
