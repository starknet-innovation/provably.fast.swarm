import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const serviceRoot = new URL("../", import.meta.url);

test("normal releases preserve evaluator activation and document ordered provisioning", async () => {
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
  assert.doesNotMatch(readme, /wrangler secret delete EVALUATOR_API_SECRET/);
  assert.match(readme, /Normal Worker deployments preserve an existing/);
  assert.match(readme, /fixed\s+candidate runner, pinned toolchain, frozen runtime source/);
  assert.match(readme, /Provision the fourth secret interactively/);
});

test("production configuration routes every exact API boundary", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "pvfast-auth-config-"));
  const fixture = join(root, "auth");
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(fixture, "scripts"), { recursive: true });
  await cp(new URL("../wrangler.jsonc", import.meta.url), join(fixture, "wrangler.jsonc"));
  await cp(new URL("../scripts/configure-production.mjs", import.meta.url),
    join(fixture, "scripts", "configure-production.mjs"));

  const result = spawnSync(process.execPath, [
    "scripts/configure-production.mjs",
    "--account-id", "0123456789abcdef0123456789abcdef",
    "--database-id", "12345678-1234-1234-1234-123456789abc",
    "--github-client-id", "github-client-id",
  ], { cwd: fixture, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr || result.stdout);

  const config = JSON.parse(await readFile(join(fixture, "wrangler.production.json"), "utf8"));
  assert.deepEqual(config.routes, [
    { pattern: "provably.fast/api/auth/*", zone_name: "provably.fast" },
    { pattern: "provably.fast/api/participation/*", zone_name: "provably.fast" },
    { pattern: "provably.fast/api/evaluator/*", zone_name: "provably.fast" },
  ]);
  assert.equal(config.vars.AUTH_ORIGIN, "https://provably.fast");
  assert.equal(config.vars.AUTH_ENV, "production");
  assert.deepEqual(config.version_metadata, { binding: "CF_VERSION_METADATA" });
  // A large instance is certified inside the request that attaches it (object-checks.ts).
  assert.deepEqual(config.limits, { cpu_ms: 120000 });

  const stale = JSON.stringify({ routes: [{ pattern: "provably.fast/api/auth/*" }] });
  await writeFile(join(fixture, "wrangler.production.json"), stale);
  const refused = spawnSync(process.execPath, [
    "scripts/configure-production.mjs",
    "--account-id", "0123456789abcdef0123456789abcdef",
    "--database-id", "12345678-1234-1234-1234-123456789abc",
    "--github-client-id", "github-client-id",
  ], { cwd: fixture, encoding: "utf8" });
  assert.notEqual(refused.status, 0);
  assert.equal(await readFile(join(fixture, "wrangler.production.json"), "utf8"), stale);

  const replaced = spawnSync(process.execPath, [
    "scripts/configure-production.mjs", "--replace",
    "--account-id", "0123456789abcdef0123456789abcdef",
    "--database-id", "12345678-1234-1234-1234-123456789abc",
    "--github-client-id", "github-client-id",
  ], { cwd: fixture, encoding: "utf8" });
  assert.equal(replaced.status, 0, replaced.stderr || replaced.stdout);
  const updated = JSON.parse(await readFile(join(fixture, "wrangler.production.json"), "utf8"));
  assert.deepEqual(updated.routes, config.routes);
});
