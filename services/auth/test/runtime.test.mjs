import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { Miniflare } from "miniflare";
import { ACTIVE_INTERNAL_CONTRACT, INTAKE_INTERNAL_CONTRACT } from "../src/internal-proof.ts";

// The source-map digest the Worker derives from a contract's base blobs.
const sourceMap = (blobs) => createHash("sha256").update(JSON.stringify(Object.entries(blobs)
  .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)))).digest("hex");

test("compiled Worker runs GitHub callback and D1 sessions inside workerd", { timeout: 120000 }, async () => {
  const origin = "http://127.0.0.1:8996";
  const providerRequests = [];
  const workerPath = fileURLToPath(new URL("../dist/worker.js", import.meta.url));
  const mf = new Miniflare({
    modules: [{ type: "ESModule", path: workerPath, contents: await readFile(workerPath, "utf8") }],
    host: "127.0.0.1", port: 0, cf: false, compatibilityDate: "2026-09-05",
    compatibilityFlags: ["nodejs_compat"], d1Databases: ["DB"],
    bindings: {
      AUTH_ENV: "development", AUTH_ORIGIN: origin,
      BETTER_AUTH_SECRET: "runtime-fixture-not-a-production-secret-0000000",
      ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
      GITHUB_CLIENT_ID: "runtime-fixture", GITHUB_CLIENT_SECRET: "runtime-fixture",
      EVALUATOR_API_SECRET: "runtime-public-evaluator-fixture-secret-00000000",
      INTERNAL_PROOF_EVALUATOR_SECRET: "runtime-internal-evaluator-fixture-secret-0000000",
    },
    serviceBindings: { ASSETS: async () => new Response("runtime asset fixture") },
    outboundService: async (request) => {
      const url = new URL(request.url);
      providerRequests.push(url.origin + url.pathname);
      if (url.origin === "https://github.com" && url.pathname === "/login/oauth/access_token") {
        return Response.json({ access_token: "runtime-synthetic-token", token_type: "bearer", scope: "read:user,user:email" });
      }
      if (url.origin === "https://api.github.com" && url.pathname === "/user") {
        return Response.json({ id: 77, login: "Runtime-User", name: "Runtime fixture", email: null });
      }
      if (url.origin === "https://api.github.com" && url.pathname === "/user/emails") {
        return Response.json([{ email: "runtime@example.test", primary: true, verified: true }]);
      }
      throw new Error("Unexpected outbound request; no live network allowed");
    },
  });
  try {
    const db = await mf.getD1Database("DB");
    for (const name of (await readdir(new URL("../migrations/", import.meta.url)))
      .filter((name) => name.endsWith(".sql")).sort()) {
      const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
      await db.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
    }
    const start = await mf.dispatchFetch(`${origin}/api/auth/sign-in/social`, {
      method: "POST", headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "github" }),
    });
    assert.equal(start.status, 200, await start.clone().text());
    const cookie = start.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");
    const state = new URL((await start.json()).url).searchParams.get("state");
    const callback = await mf.dispatchFetch(`${origin}/api/auth/callback/github?state=${state}&code=fixture`, {
      headers: { Cookie: cookie }, redirect: "manual",
    });
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.get("location"), `${origin}/api/auth/account`);
    const session = callback.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");
    const identity = await mf.dispatchFetch(`${origin}/api/auth/identity`, { headers: { Cookie: session } });
    assert.equal(identity.status, 200, await identity.clone().text());
    assert.deepEqual((await identity.json()).account, { github_user_id: "77", github_login: "runtime-user" });
    const submissions = await mf.dispatchFetch(`${origin}/api/auth/submissions?limit=20`, {
      headers: { Cookie: session },
    });
    assert.equal(submissions.status, 200, await submissions.clone().text());
    assert.deepEqual((await submissions.json()).submissions, []);
    assert.equal((await mf.dispatchFetch(`${origin}/api/auth/submissions`)).status, 401);
    const bearerOnBrowser = await mf.dispatchFetch(`${origin}/api/auth/submissions`, {
      headers: { Cookie: session, Authorization: "Bearer fixture" },
    });
    assert.equal(bearerOnBrowser.status, 401);
    assert.equal((await bearerOnBrowser.json()).error.code, "AUTH_SCHEME_UNSUPPORTED");
    const results = await mf.dispatchFetch(`${origin}/api/participation/results`);
    assert.equal(results.status, 200, await results.clone().text());
    const publicResults = await results.json();
    assert.equal(publicResults.truth_label, "EVALUATOR_OWNED_RESEARCH_RESULTS_NOT_PROMOTIONS");
    assert.deepEqual(publicResults.results, []);
    assert.match(results.headers.get("cache-control"), /no-store/);
    const internalAvailability = await mf.dispatchFetch(
      `${origin}/api/participation/internal/availability`,
    );
    assert.equal(internalAvailability.status, 200);
    // Submissions queue under the intake contract; the evaluator registers the active one.
    assert.deepEqual(await internalAvailability.json(), {
      schema_version: 1, state: "AVAILABLE", advisory: true,
      campaign_id: INTAKE_INTERNAL_CONTRACT.campaignId,
      campaign_digest: INTAKE_INTERNAL_CONTRACT.campaignDigest,
      policy_digest: INTAKE_INTERNAL_CONTRACT.policyDigest,
      source_map_digest: sourceMap(INTAKE_INTERNAL_CONTRACT.baseBlobs),
      leads_open: INTAKE_INTERNAL_CONTRACT.leadCampaign !== null,
    });
    assert.match(internalAvailability.headers.get("cache-control"), /no-store/);
    const readinessBody = JSON.stringify({ campaign_id: ACTIVE_INTERNAL_CONTRACT.campaignId,
      campaign_digest: ACTIVE_INTERNAL_CONTRACT.campaignDigest,
      policy_digest: ACTIVE_INTERNAL_CONTRACT.policyDigest,
      source_map_digest: sourceMap(ACTIVE_INTERNAL_CONTRACT.baseBlobs),
      scorer_digest: ACTIVE_INTERNAL_CONTRACT.scorerDigest });
    const unauthenticated = await mf.dispatchFetch(`${origin}/api/evaluator/internal/readiness`, {
      method: "POST", body: readinessBody, headers: { "Content-Type": "application/json" },
    });
    assert.equal(unauthenticated.status, 401);
    const publicEvaluator = await mf.dispatchFetch(`${origin}/api/evaluator/internal/readiness`, {
      method: "POST", body: readinessBody,
      headers: { "Content-Type": "application/json",
        "X-Evaluator-Token": "runtime-public-evaluator-fixture-secret-00000000" },
    });
    assert.equal(publicEvaluator.status, 401);
    const browserOrigin = await mf.dispatchFetch(`${origin}/api/evaluator/internal/readiness`, {
      method: "POST", body: readinessBody,
      headers: { Origin: origin, "Content-Type": "application/json",
        "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
    });
    assert.equal(browserOrigin.status, 403);
    const ready = await mf.dispatchFetch(`${origin}/api/evaluator/internal/readiness`, {
      method: "POST", body: readinessBody,
      headers: { "Content-Type": "application/json",
        "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
    });
    assert.equal(ready.status, 200, await ready.clone().text());
    assert.equal((await ready.json()).state, "READY");
    const available = await mf.dispatchFetch(`${origin}/api/participation/internal/availability`);
    assert.equal(available.status, 200);
    assert.equal((await available.json()).state, "AVAILABLE");
    const unavailable = await mf.dispatchFetch(
      `${origin}/api/evaluator/internal/readiness/unavailable`, {
        method: "POST", body: readinessBody,
        headers: { "Content-Type": "application/json",
          "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
      });
    assert.equal(unavailable.status, 200, await unavailable.clone().text());
    assert.equal((await unavailable.json()).state, "NOT_READY");
    const withdrawn = await mf.dispatchFetch(`${origin}/api/participation/internal/availability`);
    assert.equal((await withdrawn.json()).state, "AVAILABLE");
    const storedStatus = await mf.dispatchFetch(
      `${origin}/api/evaluator/internal/jobs/test/status`, {
        method: "POST", body: readinessBody,
        headers: { "Content-Type": "application/json",
          "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
      });
    assert.equal(storedStatus.status, 404, await storedStatus.clone().text());
    assert.equal((await storedStatus.json()).error.code, "NOT_FOUND");
    const malformed = await mf.dispatchFetch(`${origin}/api/evaluator/internal/jobs/test/heartbeat`, {
      method: "POST", body: "{", headers: { "Content-Type": "application/json",
        "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
    });
    assert.equal(malformed.status, 400);
    assert.equal((await malformed.json()).error.code, "REQUEST_INVALID");
    await db.exec("DROP TABLE internal_proof_job");
    const broken = await mf.dispatchFetch(`${origin}/api/evaluator/internal/jobs/test/heartbeat`, {
      method: "POST",
      body: JSON.stringify({ fence: 1, lease_token: "test-token", phase: "BUILD" }),
      headers: { "Content-Type": "application/json",
        "X-Evaluator-Token": "runtime-internal-evaluator-fixture-secret-0000000" },
    });
    assert.equal(broken.status, 503);
    assert.equal((await broken.json()).error.code, "INTERNAL_EVALUATOR_UNAVAILABLE");
    assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM internal_proof_event").first()).n, 0);
    assert.deepEqual(providerRequests.sort(), ["https://api.github.com/user", "https://api.github.com/user/emails", "https://github.com/login/oauth/access_token"].sort());
  } finally { await mf.dispose(); }
});
