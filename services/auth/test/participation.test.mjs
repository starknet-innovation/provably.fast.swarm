// Hosted participation V1 tests against the real Worker and local D1, with
// synthetic GitHub responses (fixture provider values only). Covers the
// contract's required matrix: device flow, token handling, approval security,
// durable intake, isolation, quotas and the negative vocabulary.
import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";
import { EVALUATION_POLICY, POLICY, agentInstanceId, evaluatorAvailability } from "../src/participation.ts";
import { ACTOR_SEARCH_PAGE, BULLETIN, closeThread } from "../src/bulletin.ts";
import { PUBLIC_PREFLIGHT } from "../src/public-preflight.ts";
import { PUBLIC_PREFLIGHT_BASE } from "../src/public-preflight-base.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { admittedLead, admittedLeadFor, defaultGraphCampaign, registerGraphCampaign } from "./leads.mjs";

// Production closes the FFT campaign, the only one with automatic evaluation;
// automatic-submission.test.mjs tests that. These tests drive its intake while open.
EVALUATION_POLICY.closedCampaigns.clear();

const origin = "http://127.0.0.1:8996";
const publicCapabilityTruth = JSON.parse(await readFile(
  new URL("../src/public-capability-truth.json", import.meta.url), "utf8",
));
const database = new LocalD1Database();
let env;
const originalFetch = globalThis.fetch;
let profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: null };

before(async () => {
  env = {
    DB: database, AUTH_ENV: "development", AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client", GITHUB_CLIENT_SECRET: "fixture-secret",
    PARTICIPATION_PUBLISH_SECRET: "fixture-maintainer-secret-0000000000000000",
    CF_VERSION_METADATA: { id: "fixture-deployment", tag: "test",
      timestamp: "2026-09-08T00:00:00.000Z" },
    ASSETS: { fetch: async (request) => new Response(
      await readFile(new URL(`../public${new URL(request.url).pathname}`, import.meta.url), "utf8")) },
  };
  for (const name of ["0001_better_auth.sql", "0002_identity.sql", "0003_participation.sql",
    "0004_participation_integrity.sql", "0005_device_and_proposal_integrity.sql",
    "0006_grant_identity_binding.sql", "0007_bulletin.sql", "0008_bulletin_agent_identity.sql",
    "0009_participation_agent_identity_digest.sql",
    "0010_evaluation_jobs.sql", "0011_evaluator_leases.sql",
    "0012_dispatcher_readiness.sql", "0013_direct_research_candidate.sql",
    "0014_public_preflight_receipt.sql", "0015_automatic_intake_transitions.sql",
    "0016_evaluation_result_content.sql", "0017_proposal_placement.sql",
    "0018_profile_shown_by_default.sql", "0019_submission_tooling.sql",
    "0020_map_biome_claims.sql", "0021_map_biome_retirement.sql",
    "0022_internal_proof_queue.sql", "0023_internal_source_map_digest.sql",
    "0024_hosted_reruns.sql", "0025_open_sign_in.sql", "0026_claim_on_approval.sql",
    "0029_submitter_notes.sql", "0030_map_biome_registry.sql", "0031_discussion_graph_records.sql",
    "0032_whole_proof_leads.sql", "0034_per_campaign_graph.sql",
    // A post may carry its author's signature (0052), which needs the tables it builds on.
    "0047_bulletin_blob.sql", "0048_bulletin_object_checks.sql", "0049_bulletin_open_port.sql",
    "0050_bulletin_programs.sql", "0051_bulletin_program_steps.sql", "0052_bulletin_zero_trust.sql",
    "0053_participant_contact.sql",
    // A sign-in claims an anonymous agent's Falcon jobs too (0054), and a rejected lead ends the
    // Falcon jobs waiting for it (0059).
    "0054_falcon_lane.sql", "0059_falcon_lead.sql",
    // The owner's whole-proof job reads join what the autopilot decided (0057).
    "0057_internal_promotion_outcome.sql",
    // A reply's idempotency key belongs to its author, each anonymous grant its own (0069).
    "0069_bulletin_idempotency_per_author.sql",
    // Anonymous grants and sign-in codes are limited per client (0070).
    "0070_anonymous_client_limits.sql",
    // A maintainer's suspension of an anonymous writer stops its client (0071).
    "0071_anonymous_client_block.sql",
    // The ledger restarts as version 2 under keyed labels (0072).
    "0072_bulletin_ledger_v2.sql",
    // The anonymous agents' daily limits count an IPv6 client by its /48 (0073).
    "0073_anonymous_client_network.sql"]) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await env.DB.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
  }
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO evaluator_readiness (digest, deployment_digest, evaluator_digest, " +
    "campaign_id, campaign_digest, policy_version, upstream_repository, upstream_commit, " +
    "upstream_tree, toolchain, edit_policy_digest, command_manifest_digest, " +
    "command_manifest_json, runner_commit, runner_tree, runner_source_digest, " +
    "runner_binary_digest, host_facts_digest, host_facts_json, activation_decision_digest, " +
    "registered_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind("1".repeat(64), "2".repeat(64), "3".repeat(64),
    "stwo-simd-kernel-linux-x86-v1",
    "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f",
    "reviewed-fast-path-v1", "https://github.com/starkware-libs/proving.git",
    "dd1787bc9748f0afbbede34f47f91bbef64f6f6d",
    "22505ecee8195e1a3b0800b5b2724c9bc10d1c36", "nightly-2026-01-15",
    "4".repeat(64), sha256("{}\n"), "{}", "5".repeat(40), "6".repeat(40),
    "7".repeat(64), "8".repeat(64), sha256("{}\n"), "{}", "9".repeat(64),
    now, now + 86_400_000).run();
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
    if (url === "https://github.com/login/oauth/access_token") {
      return Response.json({ access_token: "synthetic-provider-access-token", token_type: "bearer" });
    }
    if (url === "https://api.github.com/user") return Response.json(profile);
    if (url === "https://api.github.com/user/emails") {
      return Response.json([{ email: `${profile.id}@example.test`, primary: true, verified: true }]);
    }
    throw new Error("Unexpected external network request in participation test");
  };
});
after(() => { globalThis.fetch = originalFetch; database.close(); });
beforeEach(async () => {
  profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: null };
  await env.DB.prepare('DELETE FROM "rateLimit"').run();
  // Every request here comes from one address; each test starts that client's sign-in minute
  // afresh, as the Worker forgets a code's client after the minute (the limit for everyone holds).
  await env.DB.prepare("UPDATE device_authorization SET client_hash = NULL").run();
});

function request(path, { method = "GET", body, cookie, token, originHeader = origin, headers = {} } = {}) {
  return new Request(`${origin}${path}`, {
    method,
    headers: {
      ...(originHeader === null ? {} : { Origin: originHeader }),
      ...(cookie ? { Cookie: cookie } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      "cf-connecting-ip": "192.0.2.13", ...headers,
    },
    ...(body === undefined ? {} : { body: typeof body === "string" ? body : JSON.stringify(body) }),
  });
}
// The four texts every lead's payload carries (intake refuses a lead without them).
const LEAD_TEXTS = { hypothesis: "h", mechanism: "m", expected_effect: "e", test_plan: "t" };
const run = (path, options) => worker.fetch(request(path, options), env);
const code = (response) => response.status;
const json = async (response) => response.clone().json();
const cookies = (response) => response.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
// internal #345: hosted records are v2; contributor and executor are server-derived.
const v2Author = (instanceId, subject = "42", role = "SEEDED_EXPLORER") => ({
  contributor: `github-${subject}`, role,
  provenance: { instance_id: instanceId, agent: null, model: null, harness: null },
});

test("public evaluator availability uses the intake readiness predicate without exposing internals", async () => {
  const beforeJobs = await env.DB.prepare("SELECT COUNT(*) AS n FROM evaluation_job").first("n");
  const available = await run("/api/participation/availability", { originHeader: null });
  assert.equal(code(available), 200);
  assert.equal(available.headers.get("Cache-Control"), "no-store");
  const report = await json(available);
  assert.equal(report.state, "AVAILABLE");
  assert.equal(report.advisory, true);
  assert.ok(report.expires_at - report.observed_at <= 10_000);
  assert.deepEqual(Object.keys(report).sort(), ["advisory", "campaign_digest", "campaign_id",
    "expires_at", "observed_at", "schema_version", "state"]);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM evaluation_job").first("n"), beforeJobs);
  const readinessExpiry = await env.DB.prepare(
    "SELECT expires_at FROM evaluator_readiness WHERE digest = ?",
  ).bind("1".repeat(64)).first("expires_at");
  const boundary = await evaluatorAvailability(env, readinessExpiry);
  assert.equal(boundary.state, "UNAVAILABLE");
  assert.ok(boundary.expires_at > boundary.observed_at);
  assert.equal((await evaluatorAvailability(env, Date.now() + 2 * 86_400_000)).state, "UNAVAILABLE");
  assert.equal(code(await run("/api/participation/availability?detail=1")), 400);
  assert.equal(code(await run("/api/participation/availability", {
    originHeader: "https://untrusted.example",
  })), 403);
  const failed = await worker.fetch(request("/api/participation/availability", { originHeader: null }),
    { ...env, DB: { prepare() { throw new Error("synthetic D1 outage"); } } });
  assert.equal(code(failed), 503);
  assert.equal((await json(failed)).error.code, "INTAKE_UNAVAILABLE");
});

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}

function publicSubmissionBody(idempotencyKey, overrides = {}, replacementLine = null) {
  const path = "crates/stwo/src/prover/backend/simd/fft/ifft.rs";
  const baseline = PUBLIC_PREFLIGHT_BASE[path];
  const lines = baseline.slice(0, -1).split("\n");
  const line = 10;
  const oldLine = lines[line - 1];
  const replacement = replacementLine ?? `${oldLine} // participation fixture`;
  const replacementLines = replacement.split("\n");
  lines.splice(line - 1, 1, ...replacementLines);
  const candidate = `${lines.join("\n")}\n`;
  const newBlob = createHash("sha1")
    .update(`blob ${Buffer.byteLength(candidate)}\0`).update(candidate).digest("hex");
  const patch = Buffer.from(
    `diff --git a/${path} b/${path}\n` +
    `index ${PUBLIC_PREFLIGHT.paths[path].baseBlob}..${newBlob} 100644\n` +
    `--- a/${path}\n+++ b/${path}\n` +
    `@@ -${line - 1},2 +${line - 1},${replacementLines.length + 1} @@\n` +
    ` ${lines[line - 2]}\n-${oldLine}\n${replacementLines.map((entry) => `+${entry}`).join("\n")}\n`,
  );
  const receiptBody = {
    schema: PUBLIC_PREFLIGHT.schema, status: "PASS",
    truth_label: "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION",
    reason_code: "PUBLIC_PREFLIGHT_PASSED", campaign_id: PUBLIC_PREFLIGHT.campaignId,
    campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
    public_policy_digest: PUBLIC_PREFLIGHT.policyDigest,
    base_commit: PUBLIC_PREFLIGHT.upstreamCommit, base_tree: PUBLIC_PREFLIGHT.upstreamTree,
    patch_digest: sha256(patch), patch_size: patch.length, changed_paths: [path],
    client_version: PUBLIC_PREFLIGHT.minimumClientVersion,
    completed_at: "2026-09-15T00:00:00Z",
    checks: ["source-identity", "canonical-patch", "edit-surface",
      "zero-net-new-executable-tokens", "protected-test-regions"]
      .map((name) => ({ name, outcome: "passed" })),
    violations: [], uploaded: false,
  };
  return {
    campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
    idempotency_key: idempotencyKey, patch_base64: patch.toString("base64"),
    patch_sha256: sha256(patch), changed_paths: [path],
    preflight_receipt: {
      ...receiptBody, receipt_digest: sha256(`${canonical(receiptBody)}\n`),
    },
    ...overrides,
  };
}

async function adminExportRows(kind, headers) {
  const rows = [];
  let cursor = 0;
  for (;;) {
    const page = await json(await run(
      `/api/participation/admin/export?kind=${kind}&cursor=${cursor}`,
      { originHeader: null, headers },
    ));
    rows.push(...page.rows);
    if (page.next_cursor === null) return rows;
    assert.ok(Number.isSafeInteger(page.next_cursor) && page.next_cursor > cursor);
    cursor = page.next_cursor;
  }
}

async function browserLogin() {
  const start = await run("/api/auth/sign-in/social", { method: "POST", body: { provider: "github" } });
  const url = new URL((await start.json()).url);
  const callbackPath = `/api/auth/callback/github?state=${encodeURIComponent(url.searchParams.get("state"))}&code=synthetic-code`;
  const callback = await run(callbackPath, { cookie: cookies(start), originHeader: null });
  return cookies(callback);
}

async function decideDevice(cookie, userCode, approve) {
  const preview = await run("/api/auth/device/preview", {
    method: "POST", cookie, body: { user_code: userCode },
  });
  assert.equal(code(preview), 200, await preview.clone().text());
  const request = (await json(preview)).request;
  assert.equal(request.client_id, "pvfast-cli");
  assert.deepEqual(request.scopes, POLICY.scopeBundle.split(" "));
  return run("/api/auth/device/decision", {
    method: "POST", cookie, body: { user_code: userCode, approve },
  });
}

async function approvedGrant(overrides = {}) {
  const started = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  assert.equal(code(started), 200);
  const device = await started.json();
  const cookie = await browserLogin();
  const decision = await decideDevice(cookie, device.user_code, true);
  assert.equal(code(decision), 200, await decision.clone().text());
  const redeemed = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  return { device, redeemed, cookie };
}

async function seedPublication() {
  const campaign = "a".repeat(64);
  const record = { record_id: "rgr1_seed", record_type: "LEAD", summary: "fixture" };
  await env.DB.prepare("DELETE FROM publication_state").run();
  await env.DB.prepare("DELETE FROM published_graph_record").run();
  await defaultGraphCampaign(env.DB, campaign);
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) VALUES (1, ?, ?, ?, ?)",
    ).bind("rgr1_seed", campaign, JSON.stringify(record), Date.now()),
    env.DB.prepare(
      "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, ?)",
    ).bind(campaign, sha256("seed-snapshot"), 1, Date.now()),
  ]);
  return { campaign, snapshot: sha256("seed-snapshot") };
}

test("a previewed request names the grant it becomes and when it can be approved", async () => {
  const started = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  const device = await started.json();
  const cookie = await browserLogin();
  const before = Date.now();
  const preview = await run("/api/auth/device/preview", {
    method: "POST", cookie, body: { user_code: device.user_code },
  });
  assert.equal(code(preview), 200, await preview.clone().text());
  const request = (await json(preview)).request;
  assert.equal(typeof request.request_id, "string");
  // The decision window is the preview's, and never outlives the code itself.
  assert.ok(request.approve_before > before);
  assert.ok(request.approve_before <= request.expires_at);
  assert.ok(request.approve_before <= Date.now() + POLICY.devicePreviewLifetimeMs);
  const decision = await run("/api/auth/device/decision", {
    method: "POST", cookie, body: { user_code: device.user_code, approve: true },
  });
  assert.equal(code(decision), 200);
  const token = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(token), 200, await token.clone().text());
  const redeemed = await token.json();
  const grants = (await json(await run("/api/auth/device/state", { cookie }))).grants;
  const grant = grants.find((candidate) => candidate.request_id === request.request_id);
  assert.ok(grant, "the redeemed grant carries its request id");
  assert.equal(grant.agent_instance_id, redeemed.agent_instance_id);
  assert.equal(grants.filter((candidate) => candidate.request_id === request.request_id).length, 1);
});

test("device flow: pending before approval, token after, one-time redemption", async () => {
  const started = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  assert.equal(code(started), 200);
  const device = await started.json();
  assert.equal(device.audience, "provably-participation-v1");
  assert.match(device.device_code, /^pfdv1_[A-Za-z0-9_-]+$/);
  assert.match(device.user_code, /^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  // Token endpoint rejects a foreign Origin like every other route.
  assert.equal(code(await run("/api/auth/device/token", {
    method: "POST", originHeader: "https://evil.example", body: {},
  })), 403);
  const pending = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(pending), 400);
  assert.equal((await json(pending)).error.code, "PENDING");
  const cookie = await browserLogin();
  const state = await run("/api/auth/device/state", { cookie });
  assert.equal(code(state), 200);
  const stateBody = await json(state);
  assert.deepEqual(stateBody.pending, []);
  const decision = await decideDevice(cookie, device.user_code, true);
  assert.equal(code(decision), 200);
  const token = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(token), 200, await token.clone().text());
  const grant = await token.json();
  assert.match(grant.access_token, /^pfast1_[A-Za-z0-9_-]+$/);
  assert.match(grant.agent_instance_id, /^agt_[0-9a-f]{32}$/);
  assert.equal(grant.account.subject, "42");
  assert.ok(!("session_token" in grant) && !("cookie" in grant));
  // Second redemption of the same device code never yields another token.
  const replay = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(replay), 400);
  const replayBody = await json(replay);
  assert.equal(replayBody.error.code, "DEVICE_UNKNOWN");
  assert.equal(JSON.stringify(replayBody).includes(grant.access_token), false);
  // Simultaneous redemption: two approvals cannot both convert.
  const second = await approvedGrant();
  assert.equal(code(second.redeemed), 200);
  const secondGrant = await json(second.redeemed);
  assert.notEqual(secondGrant.agent_instance_id, grant.agent_instance_id);
  const grants = await json(await run("/api/auth/device/state", { cookie }));
  assert.ok(grants.grants.some((row) =>
    row.agent_instance_id === grant.agent_instance_id));
  return grant;
});

test("agent instance derivation is stable and collision-free across a 10k corpus", async () => {
  const ids = await Promise.all(Array.from({ length: 10_000 }, (_value, index) =>
    agentInstanceId(`00000000-0000-4000-8000-${String(index).padStart(12, "0")}`)));
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.every((value) => /^agt_[0-9a-f]{32}$/.test(value)));
  assert.equal(ids[4_321], await agentInstanceId("00000000-0000-4000-8000-000000004321"));
});

test("device approval refuses a stale GitHub observation after a rename", async () => {
  const started = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  const device = await json(started);
  profile = { ...profile, login: "Alice-Renamed" };
  await env.DB.exec(
    "CREATE TRIGGER synthetic_renamed_observation_failure " +
    "BEFORE INSERT ON github_observation WHEN NEW.login = 'alice-renamed' " +
    "BEGIN SELECT RAISE(ABORT, 'synthetic observation failure'); END;",
  );
  const cookie = await browserLogin();
  const refused = await decideDevice(cookie, device.user_code, true);
  assert.equal(code(refused), 409);
  assert.equal((await json(refused)).error.code, "IDENTITY_OBSERVATION_REQUIRED");
  const pending = await env.DB.prepare(
    "SELECT state, observation_binding_sequence FROM device_authorization WHERE user_code = ?",
  ).bind(device.user_code.replace("-", "")).first();
  assert.equal(pending.state, "PENDING");
  assert.equal(pending.observation_binding_sequence, null);

  const denialStarted = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  const denialDevice = await json(denialStarted);
  const denied = await decideDevice(cookie, denialDevice.user_code, false);
  assert.equal(code(denied), 200, await denied.clone().text());
  assert.equal((await json(denied)).decision, "DENIED");

  await env.DB.exec("DROP TRIGGER synthetic_renamed_observation_failure;");
  const approved = await decideDevice(cookie, device.user_code, true);
  assert.equal(code(approved), 200, await approved.clone().text());
  const bound = await env.DB.prepare(
    "SELECT observation_binding_sequence FROM device_authorization WHERE user_code = ?",
  ).bind(device.user_code.replace("-", "")).first();
  assert.ok(Number.isSafeInteger(bound.observation_binding_sequence));
});

test("device flow: denial and expiry are terminal; wrong client rejected", async () => {
  const badClient = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "other-cli" }, originHeader: null,
  });
  assert.equal((await json(badClient)).error.code, "CLIENT_UNKNOWN");
  const started = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const cookie = await browserLogin();
  await decideDevice(cookie, device.user_code, false);
  const denied = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal((await json(denied)).error.code, "DENIED");
  const expiredRow = await env.DB.prepare(
    "UPDATE device_authorization SET expires_at = ? WHERE user_code = ?",
  ).bind(Date.now() - 1000, device.user_code.replace("-", "")).run();
  assert.equal(expiredRow.meta.changes, 1);
  const other = await started.json();
  await decideDevice(cookie, other.user_code, true);
  await env.DB.prepare("UPDATE device_authorization SET expires_at = ? WHERE user_code = ?")
    .bind(Date.now() - 1000, other.user_code.replace("-", "")).run();
  const expired = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: other.device_code },
  });
  assert.equal((await json(expired)).error.code, "EXPIRED");
});

test("device issuance is atomically rate and capacity bounded", async () => {
  const now = Date.now();
  const recent = Number((await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM device_authorization WHERE created_at >= ?",
  ).bind(now - 60_000).first()).n);
  assert.equal(POLICY.deviceIssuanceLimit, 60);
  assert.equal(POLICY.pendingDeviceCapacity, 100000);
  for (let index = recent; index < POLICY.deviceIssuanceLimit; index += 1) {
    await env.DB.prepare(
      "INSERT INTO device_authorization (id, client_id, scopes, device_code_hash, user_code, state, created_at, expires_at, last_poll_at) " +
      "VALUES (?, 'pvfast-cli', 'scope', ?, ?, 'APPROVED', ?, ?, 0)",
    ).bind(`rate-${index}`, `rate-hash-${index}`, `RATE${String(index).padStart(4, "0")}`,
           now, now + 600_000).run();
  }
  const limited = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  assert.equal(code(limited), 429);
  assert.equal((await json(limited)).error.code, "RATE_LIMITED");
  assert.equal(limited.headers.get("Retry-After"), "60");
  await env.DB.prepare("DELETE FROM device_authorization WHERE id LIKE 'rate-%'").run();

  // Fill the pending capacity in one statement with the capacity trigger lifted (it would
  // count the table once per row), then reinstall its exact migrated definition.
  const capacityTrigger = await env.DB.prepare(
    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'device_authorization_capacity_limit'",
  ).first("sql");
  assert.match(capacityTrigger, />= 100000/);
  await env.DB.exec("DROP TRIGGER device_authorization_capacity_limit;");
  await env.DB.exec(
    `WITH RECURSIVE slots(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM slots WHERE n < ${POLICY.pendingDeviceCapacity})
     INSERT INTO device_authorization
       (id, client_id, scopes, device_code_hash, user_code, state, created_at, expires_at, last_poll_at)
     SELECT 'capacity-' || n, 'pvfast-cli', 'scope', 'capacity-hash-' || n,
       'CAPACITY-' || n, 'PENDING', ${now - 120_000} - n * 60001,
       ${now + 86_400_000}, 0 FROM slots;`,
  );
  await env.DB.exec(capacityTrigger.replaceAll("\n", " ") + ";");
  const full = await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  assert.equal(code(full), 503);
  assert.equal((await json(full)).error.code, "DEVICE_CAPACITY_EXCEEDED");
  await env.DB.prepare("DELETE FROM device_authorization WHERE id LIKE 'capacity-%'").run();
});

test("grant creation failure leaves an approval redeemable", async () => {
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const cookie = await browserLogin();
  assert.equal(code(await decideDevice(cookie, device.user_code, true)), 200);
  await env.DB.exec(
    "CREATE TRIGGER synthetic_grant_failure BEFORE INSERT ON participation_grant " +
    "BEGIN SELECT RAISE(ABORT, 'synthetic grant failure'); END;",
  );
  const failed = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(failed), 503);
  assert.equal((await json(failed)).error.code, "AUTH_SERVICE_UNAVAILABLE");
  assert.equal(await env.DB.prepare(
    "SELECT state FROM device_authorization WHERE user_code = ?",
  ).bind(device.user_code.replace("-", "")).first("state"), "APPROVED");
  await env.DB.exec("DROP TRIGGER synthetic_grant_failure;");
  const retried = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(retried), 200);
});

test("approval cleanup failure leaves the device pending", async () => {
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const cookie = await browserLogin();
  const preview = await run("/api/auth/device/preview", {
    method: "POST", cookie, body: { user_code: device.user_code },
  });
  assert.equal(code(preview), 200);
  await env.DB.exec(
    "CREATE TRIGGER synthetic_preview_cleanup_failure BEFORE DELETE ON device_authorization_preview " +
    "BEGIN SELECT RAISE(ABORT, 'synthetic preview cleanup failure'); END;",
  );
  const failed = await run("/api/auth/device/decision", {
    method: "POST", cookie, body: { user_code: device.user_code, approve: true },
  });
  assert.equal(code(failed), 503);
  assert.equal(await env.DB.prepare(
    "SELECT state FROM device_authorization WHERE user_code = ?",
  ).bind(device.user_code.replace("-", "")).first("state"), "PENDING");
  await env.DB.exec("DROP TRIGGER synthetic_preview_cleanup_failure;");
  assert.equal(code(await decideDevice(cookie, device.user_code, true)), 200);
});

test("an unpreviewed account cannot erase another account's device preview", async () => {
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const aliceCookie = await browserLogin();
  const preview = await run("/api/auth/device/preview", {
    method: "POST", cookie: aliceCookie, body: { user_code: device.user_code },
  });
  assert.equal(code(preview), 200);

  profile = { id: 43, login: "Bob", name: "Bob", email: null, avatar_url: null };
  const bobCookie = await browserLogin();
  const refused = await run("/api/auth/device/decision", {
    method: "POST", cookie: bobCookie,
    body: { user_code: device.user_code, approve: true },
  });
  assert.equal(code(refused), 404);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM device_authorization_preview",
  ).first("n"), 1);

  const accepted = await run("/api/auth/device/decision", {
    method: "POST", cookie: aliceCookie,
    body: { user_code: device.user_code, approve: true },
  });
  assert.equal(code(accepted), 200, await accepted.clone().text());
  profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: null };
});

test("token handling: bearer only on participation routes; cookie rejected there", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  // Bearer on any /api/auth route is still refused outright.
  const authRoute = await run("/api/auth/identity", { token, originHeader: null });
  assert.equal(code(authRoute), 401);
  assert.equal((await json(authRoute)).error.code, "AUTH_SCHEME_UNSUPPORTED");
  // Capabilities is public; no credential needed.
  const caps = await run("/api/participation/capabilities", { originHeader: null });
  assert.equal(code(caps), 200);
  const capabilities = await json(caps);
  assert.equal(capabilities.limits.max_patch_bytes, 262144);
  assert.equal(capabilities.limits.device_codes_per_minute, 60);
  assert.equal(capabilities.limits.pending_device_capacity, 100000);
  assert.deepEqual(capabilities.truth, publicCapabilityTruth);
  assert.deepEqual(capabilities.runtime, {
    deployment_id: "fixture-deployment", deployment_tag: "test",
    deployed_at: "2026-09-08T00:00:00.000Z",
  });
  // Bearer works on a scoped participation route.
  const listed = await run("/api/participation/submissions", { token, originHeader: null });
  assert.equal(code(listed), 200);
  // A browser session cookie is not a bearer credential on participation.
  const cookie = await browserLogin();
  const identity = await run("/api/auth/identity", { cookie, originHeader: null });
  assert.equal(code(identity), 200);
  assert.deepEqual((await json(identity)).capabilities, publicCapabilityTruth);
  const cookieOnly = await run("/api/participation/submissions", { cookie, originHeader: null });
  assert.equal(code(cookieOnly), 401);
  // Foreign Origin with a token is refused.
  const foreign = await run("/api/participation/submissions", { token, originHeader: "https://evil.example" });
  assert.equal(code(foreign), 403);
  // Unknown token is a plain 401 without detail.
  const unknown = await run("/api/participation/submissions", { token: "pfast1_unknown", originHeader: null });
  assert.equal(code(unknown), 401);
});

test("browser submissions use account ownership, newest pagination and revoked sessions", async () => {
  profile = { id: 9996, login: "FeedbackOwner", name: "FeedbackOwner", email: null, avatar_url: null };
  const alice = await approvedGrant();
  const token = (await json(alice.redeemed)).access_token;
  const submitted = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: publicSubmissionBody(`browser-feedback-${crypto.randomUUID()}`, { proposal_id: await admittedLeadFor(env.DB, token, PUBLIC_PREFLIGHT.campaignDigest) }),
  });
  assert.equal(submitted.status, 201, await submitted.clone().text());
  const id = (await json(submitted)).submission_id;
  const response = await run("/api/auth/submissions?limit=1", { cookie: alice.cookie });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const page = await json(response);
  assert.equal(page.submissions[0].submission_id, id);
  assert.equal(page.submissions[0].evaluation.state, "QUEUED");
  if (page.next_cursor !== null) {
    const older = await json(await run(`/api/auth/submissions?limit=1&cursor=${page.next_cursor}`, { cookie: alice.cookie }));
    assert.notEqual(older.submissions[0]?.submission_id, id);
  }
  profile = { id: 9997, login: "Independent", name: "Independent", email: null, avatar_url: null };
  const bob = await browserLogin();
  assert.deepEqual((await json(await run("/api/auth/submissions", { cookie: bob }))).submissions, []);
  for (const path of ["?limit=51", "?limit=0", "?cursor=-1", "?cursor=9007199254740992", "?user_id=42", "?limit=1&limit=2"]) {
    assert.equal((await run(`/api/auth/submissions${path}`, { cookie: alice.cookie })).status, 400);
  }
  assert.equal((await run("/api/auth/submissions", { token })).status, 401);
  assert.equal((await run("/api/auth/submissions", { cookie: alice.cookie, originHeader: "https://foreign.example" })).status, 403);
  assert.equal((await run("/api/auth/submissions")).status, 401);
  // Whole-proof jobs: same session-only boundary and parameter rules.
  assert.deepEqual((await json(await run("/api/auth/proofs", { cookie: bob }))).jobs, []);
  for (const path of ["?limit=51", "?limit=0", "?cursor=bad", "?user_id=42", "?limit=1&limit=2"]) {
    assert.equal((await run(`/api/auth/proofs${path}`, { cookie: alice.cookie })).status, 400, path);
  }
  assert.equal((await run("/api/auth/proofs", { token })).status, 401);
  assert.equal((await run("/api/auth/proofs")).status, 401);
  const originalPrepare = env.DB.prepare.bind(env.DB);
  env.DB.prepare = (sql) => {
    if (sql.includes("FROM internal_proof_job")) throw new Error("synthetic D1 outage");
    return originalPrepare(sql);
  };
  try {
    const outage = await run("/api/auth/proofs", { cookie: alice.cookie });
    assert.equal(outage.status, 503);
    assert.equal((await json(outage)).error.code, "SUBMISSIONS_UNAVAILABLE");
  } finally {
    env.DB.prepare = originalPrepare;
  }
  assert.equal((await run("/api/auth/sign-out", { cookie: alice.cookie, method: "POST", body: {} })).status, 200);
  assert.equal((await run("/api/auth/submissions", { cookie: alice.cookie })).status, 401);
});

test("approval security: CSRF and unauthenticated decisions rejected", async () => {
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const cookie = await browserLogin();
  for (const [label, options] of [
    ["missing origin", { method: "POST", cookie, body: { user_code: device.user_code, approve: true }, originHeader: null }],
    ["foreign origin", { method: "POST", cookie, body: { user_code: device.user_code, approve: true }, originHeader: "https://evil.example" }],
    ["no session", { method: "POST", body: { user_code: device.user_code, approve: true } }],
  ]) {
    const refused = await run("/api/auth/device/decision", options);
    assert.notEqual(code(refused), 200, label);
  }
  // Even a same-origin authenticated decision is refused until the request
  // details have been previewed by this account.
  const unpreviewed = await run("/api/auth/device/decision", {
    method: "POST", cookie, body: { user_code: device.user_code, approve: true },
  });
  assert.equal(code(unpreviewed), 404);
  // The code is still pending and can be approved after explicit preview.
  const decision = await decideDevice(cookie, device.user_code, true);
  assert.equal(code(decision), 200);
});

test("intake: durable submission, idempotent retry, conflict, digest and transport caps", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const patch = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n";
  const body = {
    campaign_digest: "b".repeat(64),
    idempotency_key: "sub-1",
    proposal_id: await admittedLeadFor(env.DB, token, "b".repeat(64)),
    patch_base64: Buffer.from(patch, "utf8").toString("base64"),
    patch_sha256: sha256(patch),
    changed_paths: ["src/x.rs"],
    agent: "fixture-agent", model: "fixture-model",
  };
  const created = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body,
  });
  assert.equal(code(created), 201, await created.clone().text());
  const first = await json(created);
  assert.equal(first.state, "AWAITING_REVIEW");
  assert.equal(first.execution, "NOT_STARTED");
  assert.equal(first.evaluation.state, "RETAINED_ONLY");
  assert.match(first.evaluation.next_action, /submit a fresh patch/);
  assert.doesNotMatch(first.evaluation.next_action, /backfill/);
  assert.ok(first.submission_id);
  assert.match(first.agent_instance_id, /^agt_[0-9a-f]{32}$/);
  const forgedIdentity = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, idempotency_key: "sub-forged",
      agent_instance_id: "agt_00000000000000000000000000000000" },
  });
  assert.equal(code(forgedIdentity), 400);
  assert.equal((await json(forgedIdentity)).error.code, "IDENTITY_FIELD_FORBIDDEN");
  // internal #345: nor the contributor, provenance (or any assurance), or the instance.
  for (const [field, value] of [["contributor", "github-43"], ["instance_id", "agt_" + "0".repeat(32)],
    ["provenance", { model: { value: "m", assurance: "PROVIDER_ATTESTED" } }],
    ["author", { contributor: "github-43" }]]) {
    const forged = await run("/api/participation/submissions", {
      method: "POST", token, originHeader: null,
      body: { ...body, idempotency_key: `sub-forged-${field}`, [field]: value },
    });
    assert.equal((await json(forged)).error.code, "IDENTITY_FIELD_FORBIDDEN", field);
  }
  // Lost response + retry with identical content: same object, replayed.
  const retry = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body,
  });
  assert.equal(code(retry), 201);
  const second = await json(retry);
  assert.equal(second.submission_id, first.submission_id);
  assert.equal(second.idempotent_replay, true);
  const quotaBefore = await env.DB.prepare(
    "SELECT count FROM participation_quota WHERE user_id = ? AND route = 'submissions'",
  ).bind((await env.DB.prepare("SELECT user_id FROM participation_submission WHERE id = ?")
    .bind(first.submission_id).first()).user_id).first();
  assert.equal(quotaBefore.count, 1);
  // Same patch with a changed immutable envelope is not an idempotent replay.
  const envelopeConflict = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, note: "a note the first request did not carry" },
  });
  assert.equal(code(envelopeConflict), 409);
  assert.equal((await json(envelopeConflict)).error.code, "IDEMPOTENCY_CONFLICT");
  // Citations belong on the lead (internal #347): parents are refused, not dropped.
  const cited = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, idempotency_key: "sub-cites", parents: ["different-parent"] },
  });
  assert.equal((await json(cited)).error.code, "PARENTS_UNSUPPORTED");
  // Same key, different bytes: conflict.
  const conflict = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, patch_base64: Buffer.from("different", "utf8").toString("base64"),
            patch_sha256: sha256("different") },
  });
  assert.equal(code(conflict), 409);
  assert.equal((await json(conflict)).error.code, "IDEMPOTENCY_CONFLICT");
  // Wrong digest claim: mismatch.
  const mismatch = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, idempotency_key: "sub-2", patch_sha256: "0".repeat(64) },
  });
  assert.equal((await json(mismatch)).error.code, "DIGEST_MISMATCH");
  // Transport cap: one byte over 256 KiB refuses.
  const huge = "x".repeat(262145);
  const oversized = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, idempotency_key: "sub-3",
            patch_base64: Buffer.from(huge, "utf8").toString("base64"),
            patch_sha256: sha256(huge) },
  });
  assert.equal(code(oversized), 413);
  assert.equal((await json(oversized)).error.code, "TRANSPORT_LIMIT_EXCEEDED");
  // Status lists exactly the caller's own submission.
  const status = await run("/api/participation/submissions", { token, originHeader: null });
  const listed = await json(status);
  assert.equal(listed.submissions.length, 1);
  assert.equal(listed.submissions[0].submission_id, first.submission_id);
  assert.equal(listed.submissions[0].agent_instance_id, first.agent_instance_id);
  const fetched = await run(`/api/participation/submissions/${first.submission_id}`, {
    token, originHeader: null,
  });
  assert.equal((await json(fetched)).submission.state, "AWAITING_REVIEW");
  assert.deepEqual((await json(fetched)).submission.parents, []);
});

test("submission tooling is bounded, normalized and idempotency-bound", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const patch = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+c\n";
  const body = {
    campaign_digest: "b".repeat(64),
    idempotency_key: "tool-1",
    proposal_id: await admittedLeadFor(env.DB, token, "b".repeat(64)),
    patch_base64: Buffer.from(patch, "utf8").toString("base64"),
    patch_sha256: sha256(patch),
    changed_paths: ["src/x.rs"],
    agent: "claude-code", model: "claude-opus-5-5",
    tooling: ["skill/ponytail", "mcp/excalidraw", "skill/ponytail"],
  };
  const submit = (overrides) => run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body: { ...body, ...overrides },
  });
  const created = await submit({});
  assert.equal(code(created), 201, await created.clone().text());
  const { submission_id: id } = await json(created);
  const row = await env.DB.prepare("SELECT tooling_labels FROM participation_submission WHERE id = ?")
    .bind(id).first();
  assert.equal(row.tooling_labels, JSON.stringify(["mcp/excalidraw", "skill/ponytail"]));
  // Order and duplicates do not change identity; different tooling does.
  const reordered = await submit({ tooling: ["mcp/excalidraw", "skill/ponytail"] });
  assert.equal((await json(reordered)).submission_id, id);
  assert.equal(code(await submit({ tooling: ["mcp/other"] })), 409);
  assert.equal(code(await submit({ tooling: [] })), 409);
  // The Worker accepts exactly the participant client's label set.
  for (const tooling of ["mcp/x", [""], [1], Array.from({ length: 17 }, (_, i) => `t${i}`), ["x".repeat(129)],
    ["mcp/\u00e9"], ["mcp:x"], ["-leading"], ["line\nbreak"]]) {
    assert.equal(code(await submit({ idempotency_key: `tool-bad-${JSON.stringify(tooling).length}`, tooling })), 400);
  }
  // Untooled submissions store an empty list.
  const plain = await submit({ idempotency_key: "tool-none", tooling: undefined });
  assert.equal(code(plain), 201);
  assert.equal((await env.DB.prepare("SELECT tooling_labels FROM participation_submission WHERE id = ?")
    .bind((await json(plain)).submission_id).first()).tooling_labels, "[]");
});

test("receipt-backed policy failures create no intake, job, event or quota writes", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const tables = ["participation_submission", "evaluation_job", "evaluation_event",
    "participation_quota"];
  const before = [];
  for (const table of tables) {
    before.push(await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first("n"));
  }
  for (const [replacement, expectedCode] of [
    ...["<<<<<<< HEAD", ">>>>>>> branch", "=======", "||||||| base"]
      .map((marker) => [marker, "PATCH_WHITESPACE_ERROR"]),
    ["unsafe/**/fn work() {}", "EDIT_SURFACE_VIOLATION"],
    ["unsafe/* outer /* nested */ end */fn work() {}", "EDIT_SURFACE_VIOLATION"],
    ['#[target_feature/**/(enable="avx2")] fn work() {}', "EDIT_SURFACE_VIOLATION"],
    ["#[cfg(test)]\n".repeat(18_000).trimEnd(), "EDIT_SURFACE_VIOLATION"],
  ]) {
    const refused = await run("/api/participation/submissions", {
      method: "POST", token, originHeader: null,
      body: publicSubmissionBody(`policy-${crypto.randomUUID()}`, {}, replacement),
    });
    assert.equal(code(refused), 400);
    assert.equal((await json(refused)).error.code, expectedCode);
  }
  for (let index = 0; index < tables.length; index += 1) {
    assert.equal(await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${tables[index]}`).first("n"),
      before[index], tables[index]);
  }
});

test("passing public preflight creates one automatically queued job atomically", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const body = publicSubmissionBody(`evaluation-${crypto.randomUUID()}`, { proposal_id: await admittedLeadFor(env.DB, token, PUBLIC_PREFLIGHT.campaignDigest) });
  const created = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body,
  }));
  assert.equal(created.evaluation.eligibility,
    "ACCEPTED_FOR_AUTOMATIC_EVALUATION");
  assert.equal(created.evaluation.state, "QUEUED");
  assert.equal(created.evaluation.owner_kind, "AUTOMATIC_EVALUATOR");
  assert.equal(created.preflight_receipt_digest, body.preflight_receipt.receipt_digest);
  assert.match(created.evaluation.job_id, /^[0-9a-f-]{36}$/);
  await assert.rejects(
    env.DB.prepare(
      "INSERT INTO evaluation_artifact (job_id, name, media_type, byte_length, digest, " +
      "attempt_number, fence, producer_digest, storage_class, created_at) " +
      "VALUES (?, '../private', 'application/json', 1, ?, 1, 1, ?, " +
      "'EVALUATOR_PRIVATE', ?)",
    ).bind(created.evaluation.job_id, "a".repeat(64), "b".repeat(64), Date.now()).run(),
    /artifact requires active evaluation lease/,
  );
  await assert.rejects(
    env.DB.prepare(
      "INSERT INTO evaluation_artifact (job_id, name, media_type, byte_length, digest, " +
      "attempt_number, fence, producer_digest, storage_class, created_at) " +
      "VALUES (?, 'intake.json', 'application/json', 1, ?, 1, 1, ?, " +
      "'EVALUATOR_PRIVATE', ?)",
    ).bind(created.evaluation.job_id, "a".repeat(64), "b".repeat(64), Date.now()).run(),
    /artifact requires active evaluation lease/,
  );

  const replay = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body,
  }));
  assert.equal(replay.submission_id, created.submission_id);
  assert.equal(replay.evaluation.job_id, created.evaluation.job_id);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE submission_id = ?",
  ).bind(created.submission_id).first("n"), 1);

  const events = await json(await run(
    `/api/participation/submissions/${created.submission_id}/events`,
    { token, originHeader: null },
  ));
  assert.deepEqual(events.events.map((event) => event.new_state),
    ["MANUAL_REVIEW_REQUIRED", "ADMISSION_RECORDED", "QUEUED"]);
  assert.deepEqual(events.events.map((event) => event.reason_code),
    ["REVIEW_REQUIRED", "PUBLIC_POLICY_ADMISSION", "QUEUED_AFTER_PUBLIC_POLICY"]);
  assert.equal(events.events[0].actor_kind, "INTAKE");
  assert.equal(events.events[1].actor_kind, "INTAKE");
  assert.equal(events.events[2].actor_kind, "INTAKE");
  await assert.rejects(
    env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, 4, 'QUEUED', 'ADMISSION_RECORDED', 'EVALUATOR', " +
      "?, 0, 'APPROVED_FOR_EVALUATION', 0, ?, ?)",
    ).bind(created.evaluation.job_id, "a".repeat(64), "b".repeat(64), Date.now()).run(),
    /invalid evaluation transition/,
  );

  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const fetched = await json(await run(
    `/api/participation/submissions/${created.submission_id}`,
    { token, originHeader: null },
  ));
  assert.equal(fetched.submission.evaluation.state, "QUEUED");
  assert.equal(fetched.submission.evaluation.eligibility,
    "ACCEPTED_FOR_AUTOMATIC_EVALUATION");
  assert.equal(fetched.submission.evaluation.owner_kind, "AUTOMATIC_EVALUATOR");

  const duplicate = await run("/api/participation/admin/evaluation-decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { submission_id: created.submission_id, admit: true },
  });
  assert.equal(code(duplicate), 409);
  assert.equal((await json(duplicate)).error.code, "EVALUATION_STATE_CONFLICT");

  await assert.rejects(
    env.DB.prepare(
      "UPDATE evaluation_job SET state = 'BUILDING', state_version = 4 WHERE id = ?",
    ).bind(created.evaluation.job_id).run(),
    /evaluation event required/,
  );
  await assert.rejects(
    env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, 9, 'QUEUED', 'BUILDING', 'EVALUATOR', ?, 1, 'CLAIMED', 0, ?, ?)",
    ).bind(created.evaluation.job_id, "a".repeat(64), "b".repeat(64), Date.now()).run(),
    /invalid evaluation transition/,
  );
  await assert.rejects(
    env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, 4, 'QUEUED', 'MEASURING', 'EVALUATOR', ?, 1, 'SKIPPED_GATES', 0, ?, ?)",
    ).bind(created.evaluation.job_id, "a".repeat(64), "b".repeat(64), Date.now()).run(),
    /invalid evaluation transition/,
  );
  const projected = await env.DB.prepare(
    "SELECT state, state_version, fence, updated_at FROM evaluation_job WHERE id = ?",
  ).bind(created.evaluation.job_id).first();
  assert.deepEqual({ ...projected }, {
    state: "QUEUED", state_version: 3, fence: 0,
    updated_at: events.events[2].recorded_at,
  });
  await assert.rejects(
    env.DB.prepare(
      "UPDATE evaluation_job SET terminal_reason_code = 'FORGED' WHERE id = ?",
    ).bind(created.evaluation.job_id).run(),
    /evaluation event required/,
  );
  await assert.rejects(
    env.DB.prepare(
      "UPDATE evaluation_job SET campaign_digest = ? WHERE id = ?",
    ).bind("f".repeat(64), created.evaluation.job_id).run(),
    /immutable evaluation identity/,
  );
  await assert.rejects(
    env.DB.prepare(
      "UPDATE evaluation_job SET retry_count = 1 WHERE id = ?",
    ).bind(created.evaluation.job_id).run(),
    /evaluation lease event required/,
  );
});

test("automatic admission enforces per-account active capacity without retaining refusal", async () => {
  profile = { id: 44, login: "Capacity", name: "Capacity", email: null, avatar_url: null };
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const submissions = [];
  for (let index = 0; index < 2; index += 1) {
    submissions.push(await json(await run("/api/participation/submissions", {
      method: "POST", token, originHeader: null,
      body: publicSubmissionBody(`capacity-${crypto.randomUUID()}`, { proposal_id: await admittedLeadFor(env.DB, token, PUBLIC_PREFLIGHT.campaignDigest) }),
    })));
  }
  assert.ok(submissions.every((submission) => submission.evaluation.state === "QUEUED"));
  const refusedKey = `capacity-${crypto.randomUUID()}`;
  const refused = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: publicSubmissionBody(refusedKey, { proposal_id: await admittedLeadFor(env.DB, token, PUBLIC_PREFLIGHT.campaignDigest) }),
  });
  assert.equal(code(refused), 429, await refused.clone().text());
  assert.equal((await json(refused)).error.code, "EVALUATION_ACCOUNT_CAPACITY");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE user_id = ? AND idempotency_key = ?",
  ).bind("44", refusedKey).first("n"), 0);
});

test("automatically queued work cannot be manually re-decided and stays owner-private", async () => {
  profile = { id: 46, login: "Private", name: "Private", email: null, avatar_url: null };
  const first = await approvedGrant();
  const firstToken = (await json(first.redeemed)).access_token;
  const created = await json(await run("/api/participation/submissions", {
    method: "POST", token: firstToken, originHeader: null,
    body: publicSubmissionBody(`private-${crypto.randomUUID()}`, { proposal_id: await admittedLeadFor(env.DB, firstToken, PUBLIC_PREFLIGHT.campaignDigest) }),
  }));
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const rejected = await run("/api/participation/admin/evaluation-decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { submission_id: created.submission_id, admit: false,
      reason_code: "OUTSIDE_REVIEWED_SCOPE" },
  });
  assert.equal(code(rejected), 409, await rejected.clone().text());
  assert.equal((await json(rejected)).error.code, "EVALUATION_STATE_CONFLICT");
  const owned = await json(await run(
    `/api/participation/submissions/${created.submission_id}`,
    { token: firstToken, originHeader: null },
  ));
  assert.equal(owned.submission.evaluation.state, "QUEUED");
  assert.equal(owned.submission.evaluation.eligibility,
    "ACCEPTED_FOR_AUTOMATIC_EVALUATION");

  profile = { id: 43, login: "Bob", name: "Bob", email: null, avatar_url: null };
  const second = await approvedGrant();
  const foreign = await run(
    `/api/participation/submissions/${created.submission_id}/events`,
    { token: (await json(second.redeemed)).access_token, originHeader: null },
  );
  assert.equal(code(foreign), 404);
});

test("automatic admission enforces the global active capacity", async () => {
  const campaign = "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f";
  const now = Date.now();
  const active = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE state IN " +
    "('ADMISSION_RECORDED', 'QUEUED', 'BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')",
  ).first("n");
  for (let index = Number(active); index < 20; index += 1) {
    const suffix = `${index}-${crypto.randomUUID()}`;
    const userId = `global-user-${suffix}`;
    const submissionId = `global-submission-${suffix}`;
    const jobId = `global-job-${suffix}`;
    await env.DB.batch([
      env.DB.prepare(
        'INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
        "VALUES (?, 'Capacity', ?, 1, ?, ?)",
      ).bind(userId, `${suffix}@example.test`, now, now),
      env.DB.prepare(
        "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, " +
        "campaign_digest, idempotency_key, request_digest, identity_digest_version, " +
        "patch_digest, patch_bytes, patch_size, changed_paths, parents, consent_snapshot, " +
        "preflight_receipt, preflight_receipt_digest, state, execution, created_at, updated_at) " +
        "VALUES (?, ?, ?, ?, 'pvfast-cli', ?, ?, ?, 2, ?, ?, 1, '[]', '[]', '{}', '{}', ?, " +
        "'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
      ).bind(submissionId, userId, String(10_000 + index), `grant-${suffix}`, campaign,
        `key-${suffix}`, "a".repeat(64), "b".repeat(64), Buffer.from("x"),
        "1".repeat(64), now, now),
      env.DB.prepare(
        "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, " +
        "campaign_digest, policy_version, state, state_version, priority_class, " +
        "attempt_number, fence, deadline_at, retry_count, max_retries, created_at, updated_at) " +
        "VALUES (?, ?, ?, 'stwo-simd-kernel-linux-x86-v1', ?, 'reviewed-fast-path-v1', " +
        "'MANUAL_REVIEW_REQUIRED', 1, 'STANDARD', 0, 0, ?, 0, 2, ?, ?)",
      ).bind(jobId, submissionId, userId, campaign, now + 86_400_000, now, now),
    ]);
    if (index === 0) {
      await assert.rejects(
        env.DB.prepare(
          "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
          "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
          "VALUES (?, 2, 'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', " +
          "'MAINTAINER', ?, 0, 'APPROVED_FOR_EVALUATION', 0, ?, ?)",
        ).bind(jobId, "e".repeat(64), "f".repeat(64), now).run(),
        /invalid evaluation transition/,
      );
      await assert.rejects(
        env.DB.prepare(
          "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, " +
          "campaign_digest, policy_version, state, state_version, priority_class, " +
          "attempt_number, fence, deadline_at, retry_count, max_retries, created_at, updated_at) " +
          "VALUES (?, ?, ?, 'stwo-simd-kernel-linux-x86-v1', ?, 'reviewed-fast-path-v1', " +
          "'QUEUED', 1, 'STANDARD', 0, 0, ?, 0, 2, ?, ?)",
        ).bind(`bypass-${jobId}`, submissionId, userId, campaign,
          now + 86_400_000, now, now).run(),
        /invalid initial evaluation job/,
      );
    }
    await env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, " +
        "'REVIEW_REQUIRED', 0, ?, ?)",
      ).bind(jobId, "c".repeat(64), "d".repeat(64), now).run();
    await env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, 2, 'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', 'MAINTAINER', ?, 0, " +
      "'APPROVED_FOR_EVALUATION', 0, ?, ?)",
    ).bind(jobId, "e".repeat(64), "f".repeat(64), now).run();
  }

  const availability = await json(await run("/api/participation/availability", { originHeader: null }));
  assert.equal(availability.state, "FULL");

  profile = { id: 45, login: "Global", name: "Global", email: null, avatar_url: null };
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const refusedKey = `global-capacity-${crypto.randomUUID()}`;
  const refused = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: publicSubmissionBody(refusedKey, { proposal_id: await admittedLeadFor(env.DB, token, PUBLIC_PREFLIGHT.campaignDigest) }),
  });
  assert.equal(code(refused), 503, await refused.clone().text());
  assert.equal((await json(refused)).error.code, "EVALUATION_GLOBAL_CAPACITY");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE user_id = ? AND idempotency_key = ?",
  ).bind("45", refusedKey).first("n"), 0);
});

test("an account lists only its own proposals, pending ones included", async () => {
  const { campaign, snapshot } = await seedPublication();
  profile = { id: 9101, login: "ProposalOwner", name: "ProposalOwner", email: null, avatar_url: null };
  const owner = (await json((await approvedGrant()).redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token: owner, originHeader: null, body: {
      campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "listed",
      kind: "LEAD", title: "Pending lead", summary: "Not admitted yet", parents: [],
      payload: { hypothesis: "h", mechanism: "m", expected_effect: "e", test_plan: "t",
        publication_reason: null, original: true },
      agent: null, model: null,
    },
  }));
  // Another account's proposal is never listed.
  await env.DB.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, "
    + "snapshot_id, idempotency_key, body_digest, body, state, created_at) "
    + "VALUES ('foreign', 'someone-else', 'someone-else', 'g', 'pvfast-cli', ?, ?, 'k', ?, '{}', 'PROPOSED', 0)",
  ).bind(campaign, snapshot, "0".repeat(64)).run();
  const listed = await json(await run("/api/participation/proposals?limit=1",
    { token: owner, originHeader: null }));
  assert.equal(listed.proposals.length, 1);
  assert.deepEqual({ ...listed.proposals[0], created_at: 0 }, {
    proposal_id: proposal.proposal_id, campaign_digest: campaign, snapshot_id: snapshot,
    kind: "LEAD", title: "Pending lead", state: "PROPOSED", record_id: null,
    decision_reason: null, created_at: 0, decided_at: null,
  });
  assert.equal(typeof listed.next_cursor, "number");
  assert.deepEqual((await json(await run(`/api/participation/proposals?cursor=${listed.next_cursor}`,
    { token: owner, originHeader: null }))).proposals, []);
  for (const query of ["limit=0", "limit=101", "cursor=-1", "cursor=x"]) {
    assert.equal(code(await run(`/api/participation/proposals?${query}`,
      { token: owner, originHeader: null })), 400);
  }
  assert.equal(code(await run("/api/participation/proposals", { originHeader: null })), 401);
  // A host-local path in any public text is refused at intake and stores nothing (the
  // admitter would refuse it later); mathematics and site routes are not paths.
  const propose = (key, testPlan) => run("/api/participation/proposals", {
    method: "POST", token: owner, originHeader: null, body: {
      campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key,
      kind: "LEAD", title: "Path check", summary: "A lead", parents: [],
      payload: { hypothesis: "h", mechanism: "m", expected_effect: "e", test_plan: testPlan,
        publication_reason: null, original: true },
      agent: null, model: null,
    },
  });
  const withPath = await propose("with-path", "Read /" + "opt/build/stwo/notes.txt first.");
  assert.equal(code(withPath), 422, await withPath.clone().text());
  assert.equal((await json(withPath)).error.code, "RECORD_HOST_LOCAL_PATH");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal WHERE idempotency_key = 'with-path'").first("n"), 0);
  // A text past the graph validator's bound is refused at intake too, and stores nothing.
  const overlong = await run("/api/participation/proposals", {
    method: "POST", token: owner, originHeader: null, body: {
      campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "too-long",
      kind: "LEAD", title: "Long mechanism", summary: "A lead", parents: [],
      payload: { hypothesis: "h", mechanism: "m".repeat(1201), expected_effect: "e", test_plan: "t",
        publication_reason: null, original: true },
      agent: null, model: null,
    },
  });
  assert.equal(code(overlong), 422, await overlong.clone().text());
  assert.equal((await json(overlong)).error.code, "RECORD_FIELD_TOO_LONG");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal WHERE idempotency_key = 'too-long'").first("n"), 0);
  const withMath = await propose("with-math",
    "Count (n \u2212 k + 2)/(A \u2212 k + 1) and n\u00b2/\u03b7; see https://provably.fast/#/workshop");
  assert.equal(code(withMath), 201, await withMath.clone().text());
});

test("pre-identity proposal and submission retries survive the rollout", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;

  const proposalRequest = {
    campaign_digest: campaign, graph_snapshot_id: snapshot,
    idempotency_key: "legacy-proposal", kind: "LEAD",
    title: "Legacy lead", summary: "Committed before identity rollout",
    parents: [], payload: { ...LEAD_TEXTS, hypothesis: "same bytes", original: true },
    agent: "legacy-harness", model: "legacy-model",
  };
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: proposalRequest,
  }));
  const proposalVersion = await env.DB.prepare(
    "SELECT identity_digest_version FROM participation_proposal WHERE id = ?",
  ).bind(proposal.proposal_id).first();
  assert.equal(proposalVersion.identity_digest_version, 2);
  const legacyRecord = {
    kind: proposalRequest.kind, title: proposalRequest.title,
    summary: proposalRequest.summary, parents: proposalRequest.parents,
    payload: proposalRequest.payload, agent: proposalRequest.agent,
    model: proposalRequest.model,
  };
  const legacyProposalDigest = sha256(JSON.stringify({
    campaign_digest: campaign, graph_snapshot_id: snapshot,
    record: legacyRecord,
  }));
  await env.DB.prepare(
    "UPDATE participation_proposal SET body_digest = ?, identity_digest_version = NULL, body = ? WHERE id = ?",
  ).bind(legacyProposalDigest, JSON.stringify(legacyRecord), proposal.proposal_id).run();
  const replayedProposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: proposalRequest,
  }));
  assert.equal(replayedProposal.proposal_id, proposal.proposal_id);
  assert.equal(replayedProposal.idempotent_replay, true);

  const patch = "legacy patch\n";
  const submissionRequest = {
    campaign_digest: campaign, idempotency_key: "legacy-submission",
    patch_base64: Buffer.from(patch).toString("base64"),
    patch_sha256: sha256(patch), changed_paths: ["src/legacy.rs"],
    agent: "legacy-harness", model: "legacy-model",
  };
  // Created with a lead, then rewritten below to a row retained before both
  // the identity rollout and internal #347 (no lead): its retry must still replay.
  const submission = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...submissionRequest, proposal_id: await admittedLeadFor(env.DB, token, campaign) },
  }));
  const submissionVersion = await env.DB.prepare(
    "SELECT identity_digest_version FROM participation_submission WHERE id = ?",
  ).bind(submission.submission_id).first();
  assert.equal(submissionVersion.identity_digest_version, 2);
  const legacySubmissionDigest = sha256(JSON.stringify({
    campaign_digest: campaign, proposal_id: null,
    patch_digest: submissionRequest.patch_sha256,
    changed_paths: submissionRequest.changed_paths, parents: [],
    agent: submissionRequest.agent, model: submissionRequest.model,
  }));
  await env.DB.prepare(
    "UPDATE participation_submission SET request_digest = ?, identity_digest_version = NULL, proposal_id = NULL WHERE id = ?",
  ).bind(legacySubmissionDigest, submission.submission_id).run();
  const replayedSubmission = await json(await run(
    "/api/participation/submissions", {
      method: "POST", token, originHeader: null, body: submissionRequest,
    }));
  assert.equal(replayedSubmission.submission_id, submission.submission_id);
  assert.equal(replayedSubmission.idempotent_replay, true);
});

test("isolation: another account sees an indistinguishable 404", async () => {
  const first = await approvedGrant();
  const patch = "a\n";
  const body = {
    campaign_digest: "c".repeat(64), idempotency_key: "iso-1",
    patch_base64: Buffer.from(patch, "utf8").toString("base64"),
    patch_sha256: sha256(patch), changed_paths: ["x"],
  };
  const created = await run("/api/participation/submissions", {
    method: "POST", token: (await first.redeemed.clone().json()).access_token,
    originHeader: null, body,
  });
  // Second, independent account (different GitHub subject).
  profile = { id: 43, login: "Bob", name: "Bob", email: null, avatar_url: null };
  const second = await approvedGrant();
  const secondToken = (await json(second.redeemed)).access_token;
  const listing = await json(await run("/api/participation/submissions", { token: secondToken, originHeader: null }));
  assert.equal(listing.submissions.length, 0);
  const foreign = await run(`/api/participation/submissions/${(await json(created)).submission_id}`, {
    token: secondToken, originHeader: null,
  });
  assert.equal(code(foreign), 404);
  assert.equal((await json(foreign)).error.code, "NOT_FOUND");
  profile = { id: 42, login: "Alice", name: "Alice", email: null, avatar_url: null };
});

test("submission quota and concurrent idempotency are atomic", async () => {
  const { campaign } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const patch = Buffer.from("atomic\n");
  const body = { campaign_digest: campaign, idempotency_key: "atomic-key",
    patch_base64: patch.toString("base64"), patch_sha256: sha256(patch),
    changed_paths: ["x"], proposal_id: await admittedLeadFor(env.DB, token, campaign) };
  const user = await env.DB.prepare(
    "SELECT user_id FROM participation_grant WHERE subject = '42' ORDER BY issued_at DESC LIMIT 1",
  ).first();
  const countBefore = (await env.DB.prepare(
    "SELECT count FROM participation_quota WHERE user_id = ? AND route = 'submissions'",
  ).bind(user.user_id).first())?.count ?? 0;
  const [left, right] = await Promise.all([
    run("/api/participation/submissions", { method: "POST", token, originHeader: null, body }),
    run("/api/participation/submissions", { method: "POST", token, originHeader: null, body }),
  ]);
  assert.deepEqual([code(left), code(right)], [201, 201]);
  const created = [await json(left), await json(right)];
  assert.equal(created[0].submission_id, created[1].submission_id);
  assert.equal(created.filter((row) => row.idempotent_replay).length, 1);
  const owner = await env.DB.prepare(
    "SELECT user_id FROM participation_submission WHERE id = ?",
  ).bind(created[0].submission_id).first();
  assert.equal((await env.DB.prepare(
    "SELECT count FROM participation_quota WHERE user_id = ? AND route = 'submissions'",
  ).bind(owner.user_id).first()).count, countBefore + 1);

  const window = Math.floor(Date.now() / 86_400_000);
  await env.DB.prepare(
    "UPDATE participation_quota SET count = ? WHERE user_id = ? AND route = 'submissions' AND window = ?",
  ).bind(50, owner.user_id, window).run();
  const refused = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...body, idempotency_key: "over-limit" },
  });
  assert.equal(code(refused), 429);
  assert.equal((await json(refused)).error.code, "RATE_LIMITED");
  assert.equal((await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE user_id = ? AND idempotency_key = 'over-limit'",
  ).bind(owner.user_id).first()).n, 0);
  await env.DB.prepare(
    "UPDATE participation_quota SET count = ? WHERE user_id = ? AND route = 'submissions' AND window = ?",
  ).bind(countBefore + 1, owner.user_id, window).run();
});

test("claims and proposals: snapshot binding, advisory leases, parent validation", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  // A stale snapshot reference is refused.
  const stale = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: "old", kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(stale), 409);
  assert.equal((await json(stale)).error.code, "SNAPSHOT_STALE");
  // Another campaign, even with the current snapshot id, is not stale: it is the wrong
  // campaign, and no snapshot refresh can fix it.
  const other = "e".repeat(64);
  const wrongClaim = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: other, graph_snapshot_id: snapshot, kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(wrongClaim), 409);
  assert.equal((await json(wrongClaim)).error.code, "CAMPAIGN_MISMATCH");
  const wrongProposal = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: {
      campaign_digest: other, graph_snapshot_id: snapshot, idempotency_key: "other-campaign",
      kind: "LEAD", title: "Wrong campaign", summary: "Aimed at a graph that does not exist",
      parents: [], payload: { hypothesis: "h", mechanism: "m", expected_effect: "e",
        test_plan: "t", publication_reason: null, original: true },
      agent: null, model: null,
    },
  });
  assert.equal(code(wrongProposal), 409);
  assert.equal((await json(wrongProposal)).error.code, "CAMPAIGN_MISMATCH");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal WHERE idempotency_key = 'other-campaign'",
  ).first("n"), 0);
  for (const body of [
    { campaign_digest: campaign, graph_snapshot_id: snapshot, kind: "OPEN",
      record_id: "arbitrary", lease_seconds: 60 },
    { campaign_digest: campaign, graph_snapshot_id: snapshot, kind: "RECORD",
      record_id: "missing", lease_seconds: 60 },
  ]) {
    const refused = await run("/api/participation/claims", {
      method: "POST", token, originHeader: null, body,
    });
    assert.equal(code(refused), 400);
  }
  const claim = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(claim), 200, await claim.clone().text());
  const claimBody = await json(claim);
  assert.equal(claimBody.advisory, true);
  // A second identical claim conflicts while the lease is live.
  const held = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal((await json(held)).error.code, "LEASE_HELD");
  // Release ends the lease.
  await run("/api/participation/claims/release", {
    method: "POST", token, originHeader: null, body: { claim_id: claimBody.claim_id },
  });
  const reclaimed = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(reclaimed), 200);
  const recordClaim = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      kind: "RECORD", record_id: "rgr1_seed", lease_seconds: 60 },
  });
  assert.equal(code(recordClaim), 200);
  // Proposals require known parents in the published graph.
  const badParent = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "p1",
            kind: "LEAD", title: "t", summary: "s", parents: ["rgr1_missing"], payload: { ...LEAD_TEXTS } },
  });
  assert.equal((await json(badParent)).error.code, "PARENT_UNKNOWN");
  const proposal = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "p2",
            kind: "LEAD", title: "t", summary: "s", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS } },
  });
  assert.equal(code(proposal), 201, await proposal.clone().text());
  const proposalBody = await json(proposal);
  assert.match(proposalBody.agent_instance_id, /^agt_[0-9a-f]{32}$/);
  const retainedProposal = await env.DB.prepare(
    "SELECT body FROM participation_proposal WHERE id = ?",
  ).bind(proposalBody.proposal_id).first();
  assert.equal(JSON.parse(retainedProposal.body).agent_instance_id,
    proposalBody.agent_instance_id);
  // Harness and model labels are independent optional provenance, not identity.
  for (const [key, labels] of [["p-agent-only", { agent: "codex" }],
    ["p-model-only", { model: "model-x" }]]) {
    const response = await run("/api/participation/proposals", {
      method: "POST", token, originHeader: null,
      body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
        idempotency_key: key, kind: "LEAD", title: "t", summary: "s",
        parents: [], payload: { ...LEAD_TEXTS, original: true }, ...labels },
    });
    assert.equal(code(response), 201, await response.clone().text());
  }
  const forgedProposal = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "p-forged", kind: "LEAD", title: "t", summary: "s",
      parents: [], payload: { ...LEAD_TEXTS, original: true },
      agent_instance_id: "agt_00000000000000000000000000000000" },
  });
  assert.equal(code(forgedProposal), 400);
  assert.equal((await json(forgedProposal)).error.code, "IDENTITY_FIELD_FORBIDDEN");
  for (const [field, value] of [["contributor", "github-43"], ["instance_id", "agt_" + "0".repeat(32)],
    ["provenance", { agent: { value: "a", assurance: "CLIENT_OBSERVED" } }],
    ["author", { contributor: "github-43" }]]) {
    const forged = await run("/api/participation/proposals", {
      method: "POST", token, originHeader: null,
      body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
        idempotency_key: `p-forged-${field}`, kind: "LEAD", title: "t", summary: "s",
        parents: [], payload: { ...LEAD_TEXTS, original: true }, [field]: value },
    });
    assert.equal((await json(forged)).error.code, "IDENTITY_FIELD_FORBIDDEN", field);
  }
  // Public graph pagination includes the published record and snapshot id.
  const graph = await json(await run("/api/participation/graph", { originHeader: null }));
  assert.equal(graph.snapshot_id, snapshot);
  assert.equal(graph.records.length, 1);
  // A row not yet covered by publication_state is never mixed into this snapshot.
  await env.DB.prepare(
    "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) "
    + "VALUES (2, 'rgr1_uncommitted', ?, '{\"record_type\":\"LEAD\"}', ?)",
  ).bind(campaign, Date.now()).run();
  const pinned = await json(await run("/api/participation/graph", { originHeader: null }));
  assert.deepEqual(pinned.records.map((row) => row.record_id), ["rgr1_seed"]);
  assert.equal(pinned.snapshot_id, snapshot);

  const nextSnapshot = sha256("next-snapshot");
  await env.DB.prepare(
    "UPDATE publication_state SET snapshot_id = ?, published_at = ?",
  ).bind(nextSnapshot, Date.now()).run();
  const replay = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "p2",
            kind: "LEAD", title: "t", summary: "s", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS } },
  });
  assert.equal(code(replay), 201);
  assert.equal((await json(replay)).idempotent_replay, true);
  const changedEnvelope = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: nextSnapshot, idempotency_key: "p2",
            kind: "LEAD", title: "t", summary: "s", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS } },
  });
  assert.equal(code(changedEnvelope), 409);
  assert.equal((await json(changedEnvelope)).error.code, "IDEMPOTENCY_CONFLICT");
});

test("proposal placement is advisory, validated, and idempotency-bound", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const placementBody = {
    campaign_digest: campaign, graph_snapshot_id: snapshot,
    idempotency_key: "placed-proposal", kind: "LEAD", title: "t",
    summary: "s", parents: [], payload: { ...LEAD_TEXTS, original: true },
    placement: { biome: "IFFT Ridge", x: 96, y: 40, elevation_note: "on the fold" },
  };
  const placed = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: placementBody,
  });
  assert.equal(code(placed), 201, await placed.clone().text());
  const placedBody = await json(placed);
  assert.deepEqual(placedBody.placement,
    { biome: "IFFT Ridge", x: 96, y: 40, elevation_note: "on the fold" });
  // Exact replay returns the stored placement.
  const replay = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: placementBody,
  });
  assert.equal(code(replay), 201);
  const replayBody = await json(replay);
  assert.equal(replayBody.idempotent_replay, true);
  assert.deepEqual(replayBody.placement, placedBody.placement,
                   "a replay envelope carries the retained placement");
  // The same key with different placement content conflicts.
  const moved = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { ...placementBody,
      placement: { biome: "IFFT Ridge", x: 100, y: 40, elevation_note: null } },
  });
  assert.equal(code(moved), 409);
  assert.equal((await json(moved)).error.code, "IDEMPOTENCY_CONFLICT");
  // Structural bounds fail closed. Vocabulary policing belongs to the world
  // ledger at admission, not to this intake boundary.
  for (const placement of [
    { biome: "Ridge", x: 256, y: 2, elevation_note: null },
    { biome: "Ridge", x: 1, y: 2, elevation_note: "x".repeat(121) },
    { biome: "Ridge", x: 1, y: 2, extra: true },
  ]) {
    const refused = await run("/api/participation/proposals", {
      method: "POST", token, originHeader: null,
      body: { ...placementBody, idempotency_key: "bad-placement", placement },
    });
    assert.equal(code(refused), 400, JSON.stringify(placement));
  }
  // The maintainer export carries the placement for the bridge to apply.
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  let exportedPlacement;
  let cursor = 0;
  for (;;) {
    const exported = await json(await run(
      `/api/participation/admin/export?kind=proposal&cursor=${cursor}`,
      { originHeader: null, headers: admin },
    ));
    exportedPlacement = exported.rows.find(
      (row) => row.id === placedBody.proposal_id,
    )?.placement;
    if (exportedPlacement !== undefined || exported.next_cursor === null) break;
    cursor = exported.next_cursor;
  }
  assert.deepEqual(exportedPlacement,
    { biome: "IFFT Ridge", x: 96, y: 40, elevation_note: "on the fold" });
});

test("idempotency keys use the documented UTF-8 byte bound", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const response = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "é".repeat(128), kind: "LEAD", title: "t",
      summary: "s", parents: [], payload: { ...LEAD_TEXTS, original: true } },
  });
  assert.equal(code(response), 400);
  assert.equal((await json(response)).error.code, "REQUEST_INVALID");
});

test("an open claim can bootstrap the initial empty graph", async () => {
  await env.DB.prepare("DELETE FROM participation_claim").run();
  await env.DB.prepare("DELETE FROM publication_state").run();
  await env.DB.prepare("DELETE FROM published_graph_record").run();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const campaign = "a".repeat(64);
  await defaultGraphCampaign(env.DB, campaign);
  const claim = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: "EMPTY",
      kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(claim), 200, await claim.clone().text());
  assert.equal((await json(claim)).advisory, true);

  for (const body of [
    { campaign_digest: campaign, graph_snapshot_id: "wrong", kind: "OPEN", lease_seconds: 60 },
    { campaign_digest: campaign, graph_snapshot_id: "EMPTY", kind: "RECORD",
      record_id: "rgr1_missing", lease_seconds: 60 },
  ]) {
    const refused = await run("/api/participation/claims", {
      method: "POST", token, originHeader: null, body,
    });
    assert.notEqual(code(refused), 200);
  }
});

test("claim insertion rejects a snapshot changed after validation", async () => {
  const { campaign, snapshot } = await seedPublication();
  await env.DB.prepare("DELETE FROM participation_claim").run();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  let raced = false;
  const racingDb = {
    prepare: (...args) => env.DB.prepare(...args),
    exec: (...args) => env.DB.exec(...args),
    batch: async (statements) => {
      if (!raced) {
        raced = true;
        await env.DB.prepare(
          "UPDATE publication_state SET snapshot_id = ?, published_at = ?",
        ).bind(sha256("claim-raced-snapshot"), Date.now()).run();
      }
      return env.DB.batch(statements);
    },
  };
  const response = await worker.fetch(request("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      kind: "OPEN", lease_seconds: 60 },
  }), { ...env, DB: racingDb });
  assert.equal(code(response), 409, await response.clone().text());
  assert.equal((await json(response)).error.code, "SNAPSHOT_STALE");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_claim WHERE snapshot_id = ?",
  ).bind(snapshot).first("n"), 0);
});

test("claim quotas bound per-account and global retained writes", async () => {
  const { campaign, snapshot } = await seedPublication();
  await env.DB.prepare("DELETE FROM participation_claim").run();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const grant = await env.DB.prepare(
    "SELECT user_id FROM participation_grant WHERE token_hash = ?",
  ).bind(sha256(token)).first();
  const window = Math.floor(Date.now() / 86_400_000);
  await env.DB.prepare(
    "INSERT INTO participation_quota (user_id, route, window, count) VALUES (?, 'claims', ?, ?) " +
    "ON CONFLICT(user_id, route, window) DO UPDATE SET count = excluded.count",
  ).bind(grant.user_id, window, POLICY.quotas.claimsPerDay).run();
  const perAccount = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(perAccount), 429);
  assert.equal((await json(perAccount)).error.code, "RATE_LIMITED");

  await env.DB.prepare(
    "UPDATE participation_quota SET count = 0 WHERE user_id = ? AND route = 'claims' AND window = ?",
  ).bind(grant.user_id, window).run();
  await env.DB.prepare(
    "INSERT INTO participation_quota (user_id, route, window, count) VALUES ('__global__', 'claims-global', ?, ?) " +
    "ON CONFLICT(user_id, route, window) DO UPDATE SET count = excluded.count",
  ).bind(window, POLICY.quotas.globalClaimsPerDay).run();
  const global = await run("/api/participation/claims", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      kind: "OPEN", lease_seconds: 60 },
  });
  assert.equal(code(global), 429);
  assert.equal((await json(global)).error.code, "RATE_LIMITED");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_claim",
  ).first("n"), 0);
  await env.DB.prepare(
    "DELETE FROM participation_quota WHERE window = ? AND ((user_id = ? AND route = 'claims') " +
    "OR (user_id = '__global__' AND route = 'claims-global'))",
  ).bind(window, grant.user_id).run();
});

test("proposal insertion rejects a snapshot changed after validation", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  let raced = false;
  const racingDb = {
    prepare: (...args) => env.DB.prepare(...args),
    exec: (...args) => env.DB.exec(...args),
    batch: async (statements) => {
      if (!raced) {
        raced = true;
        await env.DB.prepare(
          "UPDATE publication_state SET snapshot_id = ?, published_at = ?",
        ).bind(sha256("raced-snapshot"), Date.now()).run();
      }
      return env.DB.batch(statements);
    },
  };
  const response = await worker.fetch(request("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "snapshot-race", kind: "LEAD", title: "Race",
      summary: "Must fail closed", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS } },
  }), { ...env, DB: racingDb });
  assert.equal(code(response), 409, await response.clone().text());
  assert.equal((await json(response)).error.code, "SNAPSHOT_STALE");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal WHERE idempotency_key = 'snapshot-race'",
  ).first("n"), 0);
});

test("revocation: browser revoke and CLI self-revoke cut off the next call", async () => {
  const { redeemed, cookie } = await approvedGrant();
  const grant = await json(redeemed);
  const selfRevoke = await run("/api/participation/auth/revoke", {
    method: "POST", token: grant.access_token, originHeader: null, body: {},
  });
  assert.equal(code(selfRevoke), 200);
  const afterSelf = await run("/api/participation/submissions", {
    token: grant.access_token, originHeader: null,
  });
  assert.equal((await json(afterSelf)).error.code, "GRANT_REVOKED");
  const second = await approvedGrant();
  const secondGrant = await json(second.redeemed);
  // The browser manages grants through device/state, which names grant ids.
  const state = await json(await run("/api/auth/device/state", { cookie: second.cookie }));
  const activeGrant = state.grants.find((row) => row.state === "ACTIVE");
  assert.ok(activeGrant, "expected an active grant in device state");
  const revoked = await run("/api/auth/device/revoke", {
    method: "POST", cookie: second.cookie, body: { grant_id: activeGrant.grant_id },
  });
  assert.equal(code(revoked), 200, await revoked.clone().text());
  const after = await run("/api/participation/submissions", {
    token: secondGrant.access_token, originHeader: null,
  });
  assert.equal(code(after), 401);
  assert.equal((await json(after)).error.code, "GRANT_REVOKED");
});

test("device state exposes every bounded active grant and derives expiry", async () => {
  const cookie = await browserLogin();
  const userId = await env.DB.prepare(
    "SELECT userId FROM account WHERE providerId = 'github' AND accountId = '42'",
  ).first("userId");
  await env.DB.prepare("DELETE FROM participation_grant WHERE user_id = ?").bind(userId).run();
  const now = Date.now();
  for (let index = 0; index < 50; index += 1) {
    await env.DB.prepare(
      "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, " +
      "device_authorization_id, issued_at, expires_at) VALUES (?, ?, '42', 'pvfast-cli', ?, ?, " +
      "'ACTIVE', ?, ?, ?)",
    ).bind(`visible-${index}`, userId, POLICY.scopeBundle, `hash-${index}`,
      `device-${index}`, now - index, now + 60_000).run();
  }
  await assert.rejects(env.DB.prepare(
    "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, " +
    "device_authorization_id, issued_at, expires_at) VALUES ('hidden', ?, '42', 'pvfast-cli', ?, " +
    "'hash-hidden', 'ACTIVE', 'device-hidden', ?, ?)",
  ).bind(userId, POLICY.scopeBundle, now, now + 60_000).run(), /ACTIVE_GRANT_LIMIT/);
  const state = await json(await run("/api/auth/device/state", { cookie }));
  assert.equal(state.grants.length, 50);
  assert.ok(state.grants.every((grant) => grant.state === "ACTIVE"));

  await env.DB.prepare(
    "UPDATE participation_grant SET expires_at = ? WHERE id = 'visible-49'",
  ).bind(now - 1).run();
  const expired = await json(await run("/api/auth/device/state", { cookie }));
  assert.equal(expired.grants.find((grant) => grant.grant_id === "visible-49").state, "EXPIRED");
  await env.DB.prepare("DELETE FROM participation_grant WHERE user_id = ?").bind(userId).run();
});

test("submissions cannot link a proposal from another campaign", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "cross-campaign-proposal", kind: "LEAD", title: "t",
      summary: "s", parents: [], payload: { ...LEAD_TEXTS, original: true } },
  }));
  await env.DB.prepare(
    "UPDATE participation_proposal SET campaign_digest = ? WHERE id = ?",
  ).bind("b".repeat(64), proposal.proposal_id).run();
  const patch = Buffer.from("diff --git a/x b/x\n", "utf8");
  const response = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, idempotency_key: "cross-campaign-submission",
      patch_base64: patch.toString("base64"), patch_sha256: sha256(patch),
      changed_paths: ["x"], proposal_id: proposal.proposal_id },
  });
  assert.equal(code(response), 404);
  assert.equal((await json(response)).error.code, "NOT_FOUND");
});

test("negative vocabulary: no route promotes, executes, or publishes results", async () => {
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const routes = [
    ["GET", "/api/participation/capabilities", null],
    ["GET", "/api/participation/graph", null],
    ["GET", "/api/participation/submissions", token],
    ["POST", "/api/participation/submissions", token],
    ["POST", "/api/participation/proposals", token],
    ["POST", "/api/participation/claims", token],
    ["GET", "/api/auth/device/state", null],
  ];
  for (const [method, path, bearer] of routes) {
    const response = await run(path, {
      method, token: bearer ?? undefined, originHeader: null,
      ...(method === "POST" ? { body: {} } : {}),
    });
    const text = await response.clone().text();
    assert.equal(text.includes("PROMOTED"), false, `${method} ${path}`);
  }
  // Unknown participation route is a plain 404.
  assert.equal(code(await run("/api/participation/evaluator", { token, originHeader: null })), 404);
});

test("slow-down pacing is enforced below the poll interval", async () => {
  const device = await (await run("/api/auth/device/code", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  })).json();
  const first = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(first), 400); // pending
  const immediate = await run("/api/auth/device/token", {
    method: "POST", originHeader: null,
    body: { client_id: "pvfast-cli", device_code: device.device_code },
  });
  assert.equal(code(immediate), 429);
  const body = await json(immediate);
  assert.equal(body.error.code, "SLOW_DOWN");
});

test("admin boundary rejects substituted identities and invalid decisions", async () => {
  const paths = ["publish", "decision", "export?kind=proposal", "attribution?submission_id=x"];
  for (const path of paths) {
    for (const headers of [
      {},
      { "X-Maintainer-Token": "fixture-maintainer-secret-0000000000000001" },
      { Authorization: "Bearer pfast1_participant" },
    ]) {
      const response = await run(`/api/participation/admin/${path}`, {
        method: path.startsWith("export") || path.startsWith("attribution") ? "GET" : "POST",
        originHeader: null, headers,
        ...(path.startsWith("export") || path.startsWith("attribution") ? {} : { body: {} }),
      });
      assert.equal(code(response), 401, `${path} ${JSON.stringify(headers)}`);
    }
  }
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  for (const body of [
    { kind: "proposal", id: "x", admit: true },
    { kind: "proposal", id: "x", admit: true, record_id: "r", reason: "both" },
    { kind: "proposal", id: "x", admit: false },
    { kind: "proposal", id: "x", admit: false, record_id: "r", reason: "no" },
  ]) {
    const response = await run("/api/participation/admin/decision", {
      method: "POST", originHeader: null, headers: admin, body,
    });
    assert.equal(code(response), 400, JSON.stringify(body));
  }
  const malformed = await run("/api/participation/admin/decision", {
    method: "POST", originHeader: null, headers: admin, body: "{",
  });
  assert.equal(code(malformed), 400);
  assert.equal((await json(malformed)).error.code, "REQUEST_INVALID");
});

test("published contribution exports the exact authenticated identity and submission-time consent", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed, cookie } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const consented = await run("/api/auth/consent", {
    method: "POST", cookie,
    body: { public_profile: true, git_credit: true },
  });
  assert.equal(code(consented), 200, await consented.clone().text());
  const patch = Buffer.from("diff --git a/x b/x\n", "utf8");
  const submitted = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, idempotency_key: "credit-bound-submission",
      patch_base64: patch.toString("base64"), patch_sha256: sha256(patch),
      changed_paths: ["x"], proposal_id: await admittedLeadFor(env.DB, token, campaign),
      agent: "agent", model: "model" },
  }));
  const retained = await env.DB.prepare(
    "SELECT consent_snapshot FROM participation_submission WHERE id = ?",
  ).bind(submitted.submission_id).first();
  const snapshotValue = JSON.parse(retained.consent_snapshot);
  assert.equal(snapshotValue.schema_version, 2);
  assert.equal(snapshotValue.github_observation.subject, "42");
  assert.equal(snapshotValue.consent_event.subject, "42");
  assert.equal(snapshotValue.public_profile, true);
  assert.equal(snapshotValue.git_credit, true);

  // A later opt-out changes future submissions, never this retained decision.
  assert.equal(code(await run("/api/auth/consent", {
    method: "POST", cookie,
    body: { public_profile: false, git_credit: false },
  })), 200);
  const recordId = "rgr1_credit_bound";
  const record = { schema_version: 2, record_id: recordId, campaign_digest: campaign,
    author: v2Author(`hosted-agent-${sha256(submitted.submission_id).slice(0, 24)}`),
    record_type: "EXPERIMENT", title: "Bound contribution", parents: ["rgr1_seed"] };
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  assert.equal(code(await run("/api/participation/admin/decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { kind: "submission", id: submitted.submission_id, admit: true, record_id: recordId },
  })), 200);
  // A hosted executor that does not re-derive from this submission is refused.
  const forgedExecutor = await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "submission", source_id: submitted.submission_id,
        record: { ...record, author: v2Author(`hosted-agent-${sha256("another-submission").slice(0, 24)}`) } }] },
  });
  assert.equal((await json(forgedExecutor)).error.code, "AUTHOR_MISMATCH");
  assert.equal(code(await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "submission",
        source_id: submitted.submission_id, record }] },
  })), 200);
  const response = await run(
    `/api/participation/admin/attribution?submission_id=${submitted.submission_id}`,
    { originHeader: null, headers: admin },
  );
  assert.equal(code(response), 200, await response.clone().text());
  const bundle = await json(response);
  assert.equal(bundle.truth_label, "AUTHENTICATED_CONTRIBUTION_OWNERSHIP");
  assert.equal(bundle.submission.subject, "42");
  assert.equal(bundle.submission.patch_digest, sha256(patch));
  assert.equal(bundle.contribution.actor_id, "github-42");
  assert.equal(bundle.consent.public_profile, true);
  assert.equal(bundle.consent.git_credit, true);
  assert.match(bundle.content_digest, /^[0-9a-f]{64}$/);
  const serialized = JSON.stringify(bundle);
  assert.doesNotMatch(serialized, /patch_base64|patch_bytes|user_id|grant_id|client_id/);

  const originalSnapshot = retained.consent_snapshot;
  const corrupted = { ...snapshotValue,
    github_observation: { ...snapshotValue.github_observation, subject: "43" } };
  await env.DB.prepare(
    "UPDATE participation_submission SET consent_snapshot = ? WHERE id = ?",
  ).bind(JSON.stringify(corrupted), submitted.submission_id).run();
  const refused = await run(
    `/api/participation/admin/attribution?submission_id=${submitted.submission_id}`,
    { originHeader: null, headers: admin },
  );
  assert.equal(code(refused), 500);
  assert.equal((await json(refused)).error.code, "INTAKE_CORRUPT");
  await env.DB.prepare(
    "UPDATE participation_submission SET consent_snapshot = ? WHERE id = ?",
  ).bind(originalSnapshot, submitted.submission_id).run();
});

test("admin export retains validation inputs and publication requires admitted intake", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposalResponse = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "admin-proposal", kind: "LEAD", title: "A lead",
      summary: "Retained", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS, hypothesis: "x" } },
  });
  const proposal = await json(proposalResponse);
  const patch = Buffer.from("diff --git a/x b/x\n", "utf8");
  const submissionRequest = {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, idempotency_key: "admin-submission",
      patch_base64: patch.toString("base64"), patch_sha256: sha256(patch),
      changed_paths: ["x"],
      proposal_id: proposal.proposal_id, agent: "agent", model: "model" },
  };
  // Chronology gate (internal #230): a patch linked to a still-PROPOSED lead is refused
  // typed and retryable; nothing is stored or charged.
  const pending = await run("/api/participation/submissions", submissionRequest);
  assert.equal(code(pending), 409);
  assert.equal((await json(pending)).error.code, "PROPOSAL_PENDING");
  assert.equal(pending.headers.get("Retry-After"), "60");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE proposal_id = ?",
  ).bind(proposal.proposal_id).first("n"), 0);
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const proposals = await adminExportRows("proposal", admin);
  const exportedProposal = proposals.find((row) => row.id === proposal.proposal_id);
  assert.equal(JSON.parse(exportedProposal.body).title, "A lead");
  assert.match(exportedProposal.body_digest, /^[0-9a-f]{64}$/);
  assert.equal(exportedProposal.identity_digest_version, 2);
  assert.equal(exportedProposal.agent_instance_id, proposal.agent_instance_id);
  assert.equal(exportedProposal.suspended, 0);

  const recordId = "rgr1_admitted_lead";
  const record = { schema_version: 2, record_id: recordId, campaign_digest: campaign,
    author: v2Author(proposal.agent_instance_id),
    record_type: "LEAD", title: "A lead", parents: [] };
  const refused = await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "proposal",
        source_id: proposal.proposal_id, record }] },
  });
  assert.equal(code(refused), 409);
  assert.equal((await json(refused)).error.code, "ADMISSION_REQUIRED");
  const decision = await run("/api/participation/admin/decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { kind: "proposal", id: proposal.proposal_id, admit: true, record_id: recordId },
  });
  assert.equal(code(decision), 200, await decision.clone().text());
  // Admitted but not yet published: the lead is not on the graph, so the
  // submission waits as for a pending lead (internal #347).
  const unpublished = await run("/api/participation/submissions", submissionRequest);
  assert.equal((await json(unpublished)).error.code, "PROPOSAL_PENDING");
  // The contributor and the executor are the intake's own; a v1 record is
  // refused after the cutover (internal #345).
  for (const [override, expected] of [
    [{ author: v2Author(proposal.agent_instance_id, "43") }, "AUTHOR_MISMATCH"],
    [{ author: v2Author(`agt_${"0".repeat(32)}`) }, "AUTHOR_MISMATCH"],
    [{ author: v2Author(`hosted-agent-${"0".repeat(24)}`) }, "AUTHOR_MISMATCH"],
    ...["CLIENT_OBSERVED", "PROVIDER_ATTESTED", undefined].map((assurance) => [{ author: {
      ...v2Author(proposal.agent_instance_id),
      provenance: { instance_id: proposal.agent_instance_id, agent: null,
        model: { value: "model", assurance }, harness: null } } }, "ASSURANCE_UNSUPPORTED"]),
    [{ schema_version: 1, author: { actor_id: "github-42", model: null, role: "SEEDED_EXPLORER" } },
      "RECORD_SCHEMA_RETIRED"],
  ]) {
    const refusedRecord = await run("/api/participation/admin/publish", {
      method: "POST", originHeader: null, headers: admin,
      body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
        records: [{ record_id: recordId, source_kind: "proposal",
          source_id: proposal.proposal_id, record: { ...record, ...override } }] },
    });
    assert.equal((await json(refusedRecord)).error.code, expected, JSON.stringify(override));
  }
  // A corrupt stored owner never becomes a contributor, even when the record
  // names the matching malformed one.
  const ownerSubject = await env.DB.prepare("SELECT subject FROM participation_proposal WHERE id = ?")
    .bind(proposal.proposal_id).first("subject");
  await env.DB.prepare("UPDATE participation_proposal SET subject = ? WHERE id = ?")
    .bind(`0${ownerSubject}`, proposal.proposal_id).run();
  const corrupt = await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "proposal", source_id: proposal.proposal_id,
        record: { ...record, author: v2Author(proposal.agent_instance_id, `0${ownerSubject}`) } }] },
  });
  await env.DB.prepare("UPDATE participation_proposal SET subject = ? WHERE id = ?")
    .bind(ownerSubject, proposal.proposal_id).run();
  assert.equal(code(corrupt), 500);
  assert.equal((await json(corrupt)).error.code, "INTAKE_CORRUPT");
  const duplicate = await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [
        { record_id: recordId, source_kind: "proposal", source_id: proposal.proposal_id, record },
        { record_id: recordId, source_kind: "proposal", source_id: proposal.proposal_id, record },
      ] },
  });
  assert.equal(code(duplicate), 400);
  const published = await run("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "proposal",
        source_id: proposal.proposal_id, record }] },
  });
  assert.equal(code(published), 200, await published.clone().text());
  const publication = await json(published);
  assert.equal(publication.sequence, 2);
  const graph = await json(await run("/api/participation/graph", { originHeader: null }));
  assert.equal(graph.snapshot_id, publication.snapshot_id);
  assert.deepEqual(graph.records.map((item) => item.record_id), ["rgr1_seed", recordId]);
  // Once the admitted lead is published, the submission is retained.
  const submissionResponse = await run("/api/participation/submissions", submissionRequest);
  assert.equal(code(submissionResponse), 201, await submissionResponse.clone().text());
  const submission = await json(submissionResponse);
  const submissions = await adminExportRows("submission", admin);
  const exportedSubmission = submissions.find((row) => row.id === submission.submission_id);
  assert.equal(Buffer.from(exportedSubmission.patch_base64, "base64").toString(), patch.toString());
  assert.deepEqual(JSON.parse(exportedSubmission.parents), []);
  assert.match(exportedSubmission.request_digest, /^[0-9a-f]{64}$/);
  assert.equal(exportedSubmission.identity_digest_version, 2);
  assert.equal(exportedSubmission.agent_instance_id, submission.agent_instance_id);
  const ownPage = await json(await run("/api/participation/submissions?limit=1", {
    token, originHeader: null,
  }));
  assert.ok(Number.isSafeInteger(ownPage.next_cursor));
});

test("atomic lead admission leaves stale-snapshot proposals retryable", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "atomic-lead", kind: "LEAD", title: "Atomic lead",
      summary: "Retained", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS, hypothesis: "x" } },
  }));
  const recordId = "rgr1_atomic_lead";
  const record = { schema_version: 2, sequence: 1, record_id: recordId, campaign_digest: campaign,
    author: v2Author(proposal.agent_instance_id), record_type: "LEAD", biomes: [],
    title: "Atomic lead", parents: [{ edge_type: "DERIVED_FROM", record_id: "rgr1_seed", note: null }] };
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const body = { campaign_digest: campaign, expected_snapshot_id: snapshot,
    proposal_id: proposal.proposal_id, record_id: recordId, record };

  const stale = await run("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: admin,
    body: { ...body, expected_snapshot_id: "f".repeat(64) },
  });
  assert.equal(code(stale), 409);
  assert.equal((await json(stale)).error.code, "SNAPSHOT_STALE");
  assert.equal(await env.DB.prepare(
    "SELECT state FROM participation_proposal WHERE id = ?",
  ).bind(proposal.proposal_id).first("state"), "PROPOSED");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM published_graph_record WHERE record_id = ?",
  ).bind(recordId).first("count"), 0);

  // Simulate another publisher advancing the snapshot after the route's read
  // but before its D1 batch. The predicate inside the batch must make all
  // three writes no-ops, including the proposal decision.
  const racedSnapshot = "e".repeat(64);
  const racingDb = {
    prepare: (...args) => env.DB.prepare(...args),
    batch: async (statements) => {
      await env.DB.prepare(
        "UPDATE publication_state SET snapshot_id = ?",
      ).bind(racedSnapshot).run();
      return env.DB.batch(statements);
    },
    exec: (...args) => env.DB.exec(...args),
  };
  const raced = await worker.fetch(request("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: admin, body,
  }), { ...env, DB: racingDb });
  assert.equal(code(raced), 409);
  assert.equal((await json(raced)).error.code, "ADMISSION_STATE_CONFLICT");
  assert.equal(await env.DB.prepare(
    "SELECT state FROM participation_proposal WHERE id = ?",
  ).bind(proposal.proposal_id).first("state"), "PROPOSED");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM published_graph_record WHERE record_id = ?",
  ).bind(recordId).first("count"), 0);
  await env.DB.prepare(
    "UPDATE publication_state SET snapshot_id = ?",
  ).bind(snapshot).run();

  const admitted = await run("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: admin, body,
  });
  assert.equal(code(admitted), 200, await admitted.clone().text());
  const result = await json(admitted);
  assert.equal(result.state, "ADMITTED");
  assert.equal(result.sequence, 2);
  assert.notEqual(result.snapshot_id, snapshot);
  assert.equal(await env.DB.prepare(
    "SELECT state FROM participation_proposal WHERE id = ? AND record_id = ?",
  ).bind(proposal.proposal_id, recordId).first("state"), "ADMITTED");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM published_graph_record WHERE record_id = ?",
  ).bind(recordId).first("count"), 1);

  const duplicate = await run("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: admin, body,
  });
  assert.equal(code(duplicate), 409);
  assert.equal((await json(duplicate)).error.code, "SNAPSHOT_STALE");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM published_graph_record WHERE record_id = ?",
  ).bind(recordId).first("count"), 1);
});

test("rejected-proposal submissions are refused and suspended proposers are flagged for the admitter", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "rejected-proposal", kind: "LEAD", title: "A lead",
      summary: "Retained", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS, hypothesis: "x" } },
  }));
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  await env.DB.prepare("INSERT INTO bulletin_write_suspension VALUES (?, 'fixture', 1)")
    .bind(String(proposal.subject ?? (await env.DB.prepare(
      "SELECT subject FROM participation_proposal WHERE id = ?",
    ).bind(proposal.proposal_id).first("subject")))).run();
  try {
    const flagged = (await adminExportRows("proposal", admin))
      .find((row) => row.id === proposal.proposal_id);
    assert.equal(flagged.suspended, 1);
    // Substituted identity: a suspension belonging to another subject must
    // never flag this author's proposal.
    await env.DB.prepare("DELETE FROM bulletin_write_suspension").run();
    await env.DB.prepare("INSERT INTO bulletin_write_suspension VALUES ('43', 'fixture', 1)").run();
    const other = (await adminExportRows("proposal", admin))
      .find((row) => row.id === proposal.proposal_id);
    assert.equal(other.suspended, 0);
  } finally {
    await env.DB.prepare("DELETE FROM bulletin_write_suspension").run();
  }
  assert.equal(code(await run("/api/participation/admin/decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { kind: "proposal", id: proposal.proposal_id, admit: false,
      reason: "author is suspended from public writes" },
  })), 200);
  const patch = Buffer.from("diff --git a/x b/x\n", "utf8");
  const refused = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, idempotency_key: "rejected-submission",
      patch_base64: patch.toString("base64"), patch_sha256: sha256(patch),
      changed_paths: ["x"], proposal_id: proposal.proposal_id },
  });
  assert.equal(code(refused), 409);
  assert.equal((await json(refused)).error.code, "PROPOSAL_REJECTED");
  assert.equal(refused.headers.get("Retry-After"), null);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE proposal_id = ?",
  ).bind(proposal.proposal_id).first("n"), 0);
});

test("failed publication batch leaves the graph snapshot unchanged", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "failed-publish-proposal", kind: "LEAD", title: "A lead",
      summary: "Retained", parents: ["rgr1_seed"], payload: { ...LEAD_TEXTS, hypothesis: "x" } },
  }));
  const recordId = "rgr1_failed_publish";
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  assert.equal(code(await run("/api/participation/admin/decision", {
    method: "POST", originHeader: null, headers: admin,
    body: { kind: "proposal", id: proposal.proposal_id, admit: true, record_id: recordId },
  })), 200);

  const failingDb = {
    prepare: (...args) => env.DB.prepare(...args),
    batch: async () => { throw new Error("synthetic publication failure"); },
    exec: (...args) => env.DB.exec(...args),
  };
  const response = await worker.fetch(request("/api/participation/admin/publish", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot,
      records: [{ record_id: recordId, source_kind: "proposal",
        source_id: proposal.proposal_id,
        record: { schema_version: 2, record_id: recordId, campaign_digest: campaign,
          author: v2Author(proposal.agent_instance_id),
          record_type: "LEAD", title: "A lead", parents: ["rgr1_seed"] } }] },
  }), { ...env, DB: failingDb });
  assert.equal(code(response), 503);
  assert.equal((await json(response)).error.code, "INTAKE_UNAVAILABLE");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM published_graph_record WHERE record_id = ?",
  ).bind(recordId).first("count"), 0);
  assert.equal(await env.DB.prepare(
    "SELECT snapshot_id FROM publication_state",
  ).first("snapshot_id"), snapshot);
});

test("admin request bodies stop at the streaming byte bound", async () => {
  const chunk = new Uint8Array(600_000).fill(32);
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(chunk);
      controller.enqueue(chunk);
      controller.close();
    },
  });
  const response = await worker.fetch(new Request(
    `${origin}/api/participation/admin/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json",
        "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET },
      body,
      duplex: "half",
    }), env);
  assert.equal(code(response), 413);
  assert.equal((await json(response)).error.code, "REQUEST_TOO_LARGE");
});

test("map biome claims become ACTIVE only when another admitted contributor co-signs", async () => {
  const { campaign, snapshot } = await seedPublication();
  const tokenFor = async (id, login) => {
    profile = { id, login, name: login, email: null, avatar_url: null };
    return (await json((await approvedGrant()).redeemed)).access_token;
  };
  const author = await tokenFor(42, "Alice");
  const cosigner = await tokenFor(43, "Bob");
  const newcomer = await tokenFor(44, "Carol");
  const claim = (token, body) => run("/api/participation/map/biome-claims", {
    method: "POST", token, originHeader: null, body,
  });
  const cosign = (token, id, body = {}) => run(`/api/participation/map/biome-claims/${id}/cosign`, {
    method: "POST", token, originHeader: null, body,
  });
  const feed = async () => {
    const response = await run("/api/participation/map", { originHeader: null });
    assert.equal(code(response), 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    return json(response);
  };
  const claimBody = {
    campaign_digest: campaign, idempotency_key: "claim-twiddle", name: "Twiddle Basin",
    summary: "Twiddle construction work.", origin_record_id: "rgr1_seed", model: "fixture-model",
  };

  const created = await claim(author, claimBody);
  assert.equal(code(created), 201, await created.clone().text());
  const createdBody = await json(created);
  assert.equal(createdBody.state, "PENDING");
  assert.deepEqual(createdBody.declared_by, { actor_id: "github-42", model: "fixture-model" });
  assert.equal(createdBody.cosigned_by, null);
  const replayed = await json(await claim(author, claimBody));
  assert.equal(replayed.idempotent_replay, true);
  assert.equal(replayed.claim_id, createdBody.claim_id);
  assert.equal((await json(await claim(author, { ...claimBody, summary: "changed" }))).error.code,
    "IDEMPOTENCY_CONFLICT");

  // Structural refusals, before any row or quota is written.
  for (const [body, status, errorCode] of [
    [{ ...claimBody, idempotency_key: "k1", origin_record_id: "rgr1_missing" }, 400, "RECORD_UNKNOWN"],
    [{ ...claimBody, idempotency_key: "k2", name: "x".repeat(49) }, 400, "REQUEST_INVALID"],
    [{ ...claimBody, idempotency_key: "k3", summary: " " }, 400, "REQUEST_INVALID"],
    [{ ...claimBody, idempotency_key: "k4", state: "ACTIVE" }, 400, "REQUEST_INVALID"],
    [{ ...claimBody, idempotency_key: "k5", name: "  twiddle   BASIN " }, 409, "BIOME_NAME_TAKEN"],
  ]) {
    const refused = await claim(cosigner, body);
    assert.equal(code(refused), status, JSON.stringify(body));
    assert.equal((await json(refused)).error.code, errorCode);
  }
  assert.equal(code(await run("/api/participation/map/biome-claims", {
    method: "POST", originHeader: null, body: claimBody,
  })), 401);
  let published = await feed();
  assert.equal(published.campaign_digest, campaign);
  assert.equal(published.next_claims_cursor, null);
  assert.equal(published.next_placements_cursor, null);
  assert.deepEqual(published.biome_claims.map((row) => [row.claim_id, row.state]),
    [[createdBody.claim_id, "PENDING"]]);

  // The author cannot approve their own claim, and neither can an account with
  // no admitted work in the campaign.
  assert.equal((await json(await cosign(author, createdBody.claim_id))).error.code, "COSIGN_SELF");
  assert.equal((await json(await cosign(newcomer, createdBody.claim_id))).error.code,
    "COSIGNER_NOT_ELIGIBLE");
  assert.equal(code(await cosign(cosigner, createdBody.claim_id, { approve: true })), 400);
  assert.equal(code(await cosign(cosigner, "00000000-0000-4000-8000-000000000000")), 404);
  assert.equal((await feed()).biome_claims[0].state, "PENDING");

  // Bob becomes a contributor: one admitted, published proposal that also
  // carries his self-reported placement.
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token: cosigner, originHeader: null, body: {
      campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "bob-lead",
      kind: "LEAD", title: "t", summary: "s", parents: [], payload: { ...LEAD_TEXTS, original: true }, model: "bob-model",
      placement: { biome: "Twiddle Basin", x: 12, y: 200, elevation_note: null },
    },
  }));
  await env.DB.prepare(
    "UPDATE participation_proposal SET state = 'ADMITTED', record_id = 'rgr1_seed', decided_at = ? WHERE id = ?",
  ).bind(1_700_000_000_000, proposal.proposal_id).run();

  const approved = await cosign(cosigner, createdBody.claim_id);
  assert.equal(code(approved), 200, await approved.clone().text());
  const approvedBody = await json(approved);
  assert.equal(approvedBody.state, "ACTIVE");
  assert.equal(approvedBody.cosigned_by, "github-43");
  assert.equal((await json(await cosign(cosigner, createdBody.claim_id))).idempotent_replay, true);
  assert.equal((await json(await cosign(newcomer, createdBody.claim_id))).error.code,
    "MAP_CLAIM_ACTIVE");
  await assert.rejects(env.DB.prepare(
    "UPDATE map_biome_claim SET name = 'Renamed' WHERE id = ?",
  ).bind(createdBody.claim_id).run(), /MAP_CLAIM_FINAL/);
  await assert.rejects(env.DB.prepare("DELETE FROM map_biome_claim").run(), /append only/);

  published = await feed();
  assert.deepEqual(published.biome_claims[0], {
    claim_id: createdBody.claim_id, sequence: published.biome_claims[0].sequence,
    state: "ACTIVE", name: "Twiddle Basin", summary: "Twiddle construction work.",
    origin_record_id: "rgr1_seed", declared_by: { actor_id: "github-42", model: "fixture-model" },
    created_at: createdBody.created_at, cosigned_by: "github-43",
    cosigned_at: approvedBody.cosigned_at,
  });
  assert.deepEqual(published.placements, [{
    proposal_id: proposal.proposal_id, sequence: published.placements[0].sequence,
    record_id: "rgr1_seed", placed_by: { actor_id: "github-43", model: "bob-model" },
    placement: { biome: "Twiddle Basin", x: 12, y: 200, elevation_note: null },
    admitted_at: 1_700_000_000_000,
  }]);
  for (const query of ["cursor=1", "limit=0", "limit=101", "claims_cursor=-1", "placements_cursor=x"]) {
    assert.equal(code(await run(`/api/participation/map?${query}`, { originHeader: null })), 400, query);
  }

  // An author holds at most three claims.
  for (const index of [2, 3]) {
    assert.equal(code(await claim(author, { ...claimBody, idempotency_key: `claim-${index}`,
      name: `Territory ${index}` })), 201);
  }
  assert.equal((await json(await claim(author, { ...claimBody, idempotency_key: "claim-4",
    name: "Territory 4" }))).error.code, "MAP_CLAIM_LIMIT");
  assert.equal(code(await claim(cosigner, { ...claimBody, idempotency_key: "long-model",
    name: "Model Reef", model: "m".repeat(128) })), 400);

  // A claim nobody co-signs lapses: its author's slot and its name free up, it
  // can no longer be co-signed, and the feed reports it EXPIRED.
  await env.DB.prepare(
    "UPDATE map_biome_claim SET created_at = ? WHERE name = 'Territory 2'",
  ).bind(Date.now() - 15 * 86_400_000).run();
  const territory2 = (await feed()).biome_claims.find((row) => row.name === "Territory 2");
  assert.equal(territory2.state, "EXPIRED");
  assert.equal((await json(await cosign(cosigner, territory2.claim_id))).error.code,
    "MAP_CLAIM_EXPIRED");
  assert.equal(code(await claim(author, { ...claimBody, idempotency_key: "claim-4",
    name: "Territory 4" })), 201);
  const reclaimed = await claim(newcomer, { ...claimBody, idempotency_key: "reuse",
    name: "territory 2" });
  assert.equal(code(reclaimed), 201, await reclaimed.clone().text());
  assert.equal(await env.DB.prepare(
    "SELECT state FROM map_biome_claim WHERE id = ?",
  ).bind(territory2.claim_id).first("state"), "EXPIRED");
  await assert.rejects(env.DB.prepare(
    "UPDATE map_biome_claim SET state = 'PENDING' WHERE id = ?",
  ).bind(territory2.claim_id).run(), /MAP_CLAIM_FINAL/);

  // The feed pages by sequence; walking every page returns every claim once.
  const everyClaim = (await feed()).biome_claims.map((row) => row.claim_id);
  const walked = [];
  let cursor = 0;
  for (;;) {
    const page = await json(await run(`/api/participation/map?claims_cursor=${cursor}&limit=1`,
      { originHeader: null }));
    assert.ok(page.biome_claims.length <= 1);
    walked.push(...page.biome_claims.map((row) => row.claim_id));
    if (page.next_claims_cursor === null) break;
    assert.ok(page.next_claims_cursor > cursor);
    cursor = page.next_claims_cursor;
  }
  assert.deepEqual(walked, everyClaim);
  assert.ok(everyClaim.length > 1, "paging is exercised over more than one page");

  // A competing write lands between a request's early checks and its own
  // write: the local D1 runs requests one after another, so the race is
  // reproduced by running the competitor at the start of the next batch.
  const raceBefore = async (competitor, request) => {
    const original = env.DB.batch.bind(env.DB);
    let fired = false;
    env.DB.batch = async (statements) => {
      if (!fired) { fired = true; await competitor(); }
      return original(statements);
    };
    try { return await request(); } finally { env.DB.batch = original; }
  };

  // Racing claims cannot exceed the cap: the insert trigger refuses the extra
  // one even though the request passed the early count.
  const racer = await tokenFor(45, "Dave");
  await claim(racer, { ...claimBody, idempotency_key: "race-1", name: "Race One" });
  await claim(racer, { ...claimBody, idempotency_key: "race-2", name: "Race Two" });
  const racerRow = await env.DB.prepare(
    "SELECT user_id, subject, grant_id FROM map_biome_claim WHERE name = 'Race One'",
  ).first();
  const lost = await raceBefore(() => env.DB.prepare(
    "INSERT INTO map_biome_claim (id, user_id, subject, grant_id, model, campaign_digest, " +
    "idempotency_key, body_digest, name, normalized_name, summary, origin_record_id, state, " +
    "created_at) VALUES ('race-winner', ?, ?, ?, NULL, ?, 'race-winner', 'd', 'Race Winner', " +
    "'race winner', 's', 'rgr1_seed', 'PENDING', ?)",
  ).bind(racerRow.user_id, racerRow.subject, racerRow.grant_id, campaign, Date.now()).run(),
  () => claim(racer, { ...claimBody, idempotency_key: "race-3", name: "Race Three" }));
  assert.equal(code(lost), 409, await lost.clone().text());
  assert.equal((await json(lost)).error.code, "MAP_CLAIM_LIMIT");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM map_biome_claim WHERE user_id = ? AND state IN ('PENDING', 'ACTIVE')",
  ).bind(racerRow.user_id).first("n"), 3);

  // A co-signer who loses the race to another co-signer gets MAP_CLAIM_ACTIVE
  // and is not charged a co-sign.
  const pending = (await feed()).biome_claims.find((row) => row.name === "Race One");
  const cosignerUser = await env.DB.prepare(
    "SELECT user_id FROM participation_proposal WHERE id = ?",
  ).bind(proposal.proposal_id).first("user_id");
  const charges = () => env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_quota_charge WHERE route = 'map-cosigns' AND user_id = ?",
  ).bind(cosignerUser).first("n");
  const chargedBefore = await charges();
  const beaten = await raceBefore(() => env.DB.prepare(
    "UPDATE map_biome_claim SET state = 'ACTIVE', cosigned_by_user_id = 'someone-else', " +
    "cosigned_by_subject = '99', cosigned_at = ? WHERE id = ?",
  ).bind(Date.now(), pending.claim_id).run(), () => cosign(cosigner, pending.claim_id));
  assert.equal((await json(beaten)).error.code, "MAP_CLAIM_ACTIVE");
  assert.equal(await charges(), chargedBefore, "a losing co-signer is not charged");
  const territory4 = (await feed()).biome_claims.find((row) => row.name === "Territory 4");
  assert.equal(code(await cosign(cosigner, territory4.claim_id)), 200);
  assert.equal(await charges(), chargedBefore + 1, "a winning co-signer is charged once");

  // Retiring a co-signed territory (the owner mirroring a ledger RETIRE)
  // frees its author's slot but keeps the name; only the maintainer can do
  // it, only for an ACTIVE claim, and only once.
  const retire = (body, headers = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET }) =>
    run("/api/participation/admin/map/retire-claim", {
      method: "POST", originHeader: null, headers, body,
    });
  const raceTwo = (await feed()).biome_claims.find((row) => row.name === "Race Two");
  assert.equal(code(await cosign(cosigner, raceTwo.claim_id)), 200);
  assert.equal((await json(await claim(racer, { ...claimBody, idempotency_key: "after-1",
    name: "After Retire" }))).error.code, "MAP_CLAIM_LIMIT");
  const retirements = () => env.DB.prepare(
    "SELECT COUNT(*) AS n FROM map_biome_retirement WHERE claim_id = ?",
  ).bind(raceTwo.claim_id).first("n");
  for (const headers of [{}, { "X-Maintainer-Token": "x".repeat(48) },
    { Authorization: `Bearer ${cosigner}` }]) {
    assert.equal(code(await retire({ claim_id: raceTwo.claim_id, reason: "merged" }, headers)), 401,
      JSON.stringify(Object.keys(headers)));
  }
  assert.equal(await retirements(), 0, "a refused principal writes no retirement");
  // An unexpected storage failure is a typed 503, and nothing is written.
  const originalPrepare = env.DB.prepare.bind(env.DB);
  env.DB.prepare = (sql) => {
    if (sql.startsWith("INSERT INTO map_biome_retirement")) throw new Error("synthetic D1 outage");
    return originalPrepare(sql);
  };
  try {
    const outage = await retire({ claim_id: raceTwo.claim_id, reason: "merged" });
    assert.equal(code(outage), 503);
    assert.equal((await json(outage)).error.code, "INTAKE_UNAVAILABLE");
  } finally {
    env.DB.prepare = originalPrepare;
  }
  assert.equal(await retirements(), 0, "a failed retirement writes nothing");
  assert.equal(code(await retire({ claim_id: raceTwo.claim_id })), 400);
  assert.equal(code(await retire({ claim_id: "x", reason: "merged" })), 400);
  assert.equal(code(await retire({ claim_id: "00000000-0000-4000-8000-000000000000",
    reason: "unknown" })), 404);
  const racePending = await json(await claim(newcomer, { ...claimBody,
    idempotency_key: "pending-for-retire", name: "Pending Isle" }));
  assert.equal(racePending.state, "PENDING");
  assert.equal((await json(await retire({ claim_id: racePending.claim_id, reason: "r" }))).error.code,
    "MAP_CLAIM_NOT_ACTIVE");
  const retired = await retire({ claim_id: raceTwo.claim_id, reason: "merged into Race One" });
  assert.equal(code(retired), 200, await retired.clone().text());
  assert.equal((await json(await retire({ claim_id: raceTwo.claim_id, reason: "again" }))).error.code,
    "MAP_CLAIM_RETIRED");
  assert.equal(code(await claim(racer, { ...claimBody, idempotency_key: "after-1",
    name: "After Retire" })), 201, "retirement frees the author's slot");
  assert.equal((await json(await claim(newcomer, { ...claimBody, idempotency_key: "reuse-2",
    name: "race two" }))).error.code, "BIOME_NAME_TAKEN", "a retired name stays taken");
  await assert.rejects(env.DB.prepare(
    "DELETE FROM map_biome_retirement WHERE claim_id = ?",
  ).bind(raceTwo.claim_id).run(), /append only/);

  // Text the map ledger refuses (research_map.FORBIDDEN_NAME_TERMS, case-insensitive substrings
  // of the name or the summary) never enters: it would fail the ledger's replay closed.
  for (const [index, change] of [{ name: "Evaluator Reef" }, { summary: "Faster evaluators." },
    { summary: "An OFFICIAL speedup." }].entries()) {
    const refused = await claim(newcomer, { ...claimBody, idempotency_key: `forbidden-${index}`,
      name: `Clean ${index}`, ...change });
    assert.equal(code(refused), 422);
    assert.equal((await json(refused)).error.code, "MAP_TERM_FORBIDDEN");
  }
  // A claim filed before the check (edited in place here) lapses at once: nobody can co-sign it,
  // and the next claim frees its name and its author's slot.
  const logupBody = { ...claimBody, name: "Logup and lookup evaluation",
    summary: "Cheaper logup constraint evaluation." };
  const logup = await json(await claim(newcomer, { ...logupBody, idempotency_key: "logup" }));
  await env.DB.prepare("UPDATE map_biome_claim SET summary = ? WHERE id = ?")
    .bind("Cheaper logup constraint evaluators.", logup.claim_id).run();
  assert.equal((await feed()).biome_claims.find((row) => row.claim_id === logup.claim_id).state,
    "EXPIRED");
  assert.equal((await json(await cosign(cosigner, logup.claim_id))).error.code, "MAP_CLAIM_EXPIRED");
  const relogup = await claim(newcomer, { ...logupBody, idempotency_key: "logup-clean" });
  assert.equal(code(relogup), 201, await relogup.clone().text());
  assert.equal(await env.DB.prepare("SELECT state FROM map_biome_claim WHERE id = ?")
    .bind(logup.claim_id).first("state"), "EXPIRED");
});

const FIXTURE_BIOME = `bim1_${"a".repeat(64)}`;
const syncBiomes = (campaign, biomes) => run("/api/participation/admin/map/biomes", {
  method: "POST", originHeader: null, headers: { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET },
  body: { campaign_digest: campaign, map_digest: "c".repeat(64), biomes },
});

// Checked citations (internal #346): every case in the shared table, against the
// generated v2 fixture published as the hosted graph.
async function publishV2Fixture(extra = []) {
  const fixture = new URL("../../../research/discovery/tests/fixtures/research-graph-v2.jsonl", import.meta.url);
  const records = [...(await readFile(fixture, "utf8")).trim().split("\n").map((line) => JSON.parse(line)), ...extra];
  const campaign = records[0].campaign_digest;
  await env.DB.prepare("DELETE FROM publication_state").run();
  await env.DB.prepare("DELETE FROM published_graph_record").run();
  await defaultGraphCampaign(env.DB, campaign);
  for (const [index, record] of records.entries()) {
    await env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) VALUES (?, ?, ?, ?, 0)",
    ).bind(index + 1, record.record_id, campaign, JSON.stringify(record)).run();
  }
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, 0)",
  ).bind(campaign, "b".repeat(64), records.length).run();
  // The fixture's one biome is ACTIVE, so a combination lead's inherited
  // tags (internal #350) pass intake as they do in the citation table.
  await syncBiomes(campaign, [{ biome_id: FIXTURE_BIOME, name: "Fixture Ridge", status: "ACTIVE" }]);
  const first = {};
  for (const record of records) {
    if (record.schema_version === 2) first[record.record_type] ??= record.record_id;
  }
  return { campaign, snapshot: "b".repeat(64), first };
}

test("a lead missing one of its four texts, or carrying another key, is refused at intake", async () => {
  // 10 to 15 October 2026: four leads waited for admission only to be refused for their keys.
  const { campaign, snapshot } = await seedPublication();
  // One more device flow in this file would trip the per-minute limit for the tests after it.
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const before = (await env.DB.prepare("SELECT count(*) AS n FROM participation_proposal").first()).n;
  const { expected_effect: _dropped, ...withoutEffect } = LEAD_TEXTS;
  for (const [key, payload] of [["missing", { ...withoutEffect, original: true }],
    ["blank", { ...LEAD_TEXTS, test_plan: "  ", original: true }],
    ["unknown", { ...LEAD_TEXTS, result: "0.98", original: true }]]) {
    const response = await run("/api/participation/proposals", {
      method: "POST", token, originHeader: null,
      body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: `lead-keys-${key}`,
              kind: "LEAD", title: "t", summary: "s", parents: [], payload } });
    assert.equal(code(response), 422, key);
    assert.equal((await json(response)).error.code, "LEAD_PAYLOAD_INVALID", key);
  }
  assert.equal((await env.DB.prepare("SELECT count(*) AS n FROM participation_proposal").first()).n, before);
  const accepted = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: "lead-keys-ok",
            kind: "LEAD", title: "t", summary: "s", parents: [],
            payload: { ...LEAD_TEXTS, publication_reason: null, original: true } } });
  assert.equal(code(accepted), 201, await accepted.clone().text());
});

test("lead proposals follow the shared citation table (internal #346)", async () => {
  const { campaign, snapshot, first } = await publishV2Fixture();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const { cases } = JSON.parse(await readFile(new URL(
    "../../../research/discovery/tests/fixtures/citation-cases.json", import.meta.url), "utf8"));
  const resolve = (name) => first[name.slice(1)];
  for (const [index, entry] of cases.entries()) {
    const parents = entry.parents.map((parent) => typeof parent === "string"
      ? resolve(parent) : { ...parent, record_id: resolve(parent.record_id) });
    const payload = { ...LEAD_TEXTS, hypothesis: "x", ...(entry.original === undefined ? {} : { original: entry.original }),
      external_claims: (entry.claims ?? []).map((name) => ({ text: "A cited fact.", source_record_id: resolve(name) })) };
    const response = await run("/api/participation/proposals", {
      method: "POST", token, originHeader: null,
      body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: `citation-${index}`,
              kind: "LEAD", title: "t", summary: "s", parents, payload },
    });
    const body = await json(response);
    assert.equal(body.error?.code ?? null, entry.worker, `${entry.name}: ${JSON.stringify(body)}`);
    if (entry.worker === null) assert.equal(code(response), 201, entry.name);
  }
  // Only leads and sources are proposed. A REPRODUCTION, even one citing its experiment with
  // REPRODUCES, is refused before anything is stored; a lead may not cite REPRODUCES at all.
  const propose = (key, kind, parents, payload) => run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key, kind,
            title: "A local re-run", summary: "s", parents, payload },
  });
  const reproduces = (recordId) => [{ edge_type: "REPRODUCES", record_id: recordId }];
  for (const [key, kind, parents, payload, refusal] of [
    ["reproduction", "REPRODUCTION", reproduces(first.EXPERIMENT), { subject_record_id: first.EXPERIMENT },
      "KIND_NOT_PROPOSABLE"],
    ["derived-only", "REPRODUCTION", [{ edge_type: "DERIVED_FROM", record_id: first.LEAD }], {},
      "KIND_NOT_PROPOSABLE"],
    ["experiment", "EXPERIMENT", [{ edge_type: "DERIVED_FROM", record_id: first.LEAD }], {},
      "KIND_NOT_PROPOSABLE"],
    ["curation", "CURATION", [], {}, "KIND_NOT_PROPOSABLE"],
    ["lead-reproduces", "LEAD", reproduces(first.EXPERIMENT), { hypothesis: "x" }, "REQUEST_INVALID"],
  ]) {
    assert.equal((await json(await propose(key, kind, parents, payload))).error?.code, refusal, key);
  }
  const stored = await env.DB.prepare(
    "SELECT count(*) AS n FROM participation_proposal WHERE json_extract(body, '$.title') = 'A local re-run'",
  ).first();
  assert.equal(stored.n, 0);
});

test("lead proposals take up to 32 parents; other kinds are refused (internal #346)", async () => {
  const leads = Array.from({ length: 33 }, (_, index) => ({
    schema_version: 2, record_id: `rgr1_lead_${index}`, record_type: "LEAD" }));
  const { campaign, snapshot } = await publishV2Fixture(leads);
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const propose = (key, parents, extra = {}) => run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key,
            kind: "LEAD", title: "t", summary: "s", parents, payload: { ...LEAD_TEXTS }, ...extra },
  });
  const ids = leads.map((lead) => lead.record_id);
  assert.equal(code(await propose("max-parents", ids.slice(0, 32))), 201);
  const over = await propose("over-parents", ids);
  assert.equal((await json(over)).error.code, "REQUEST_INVALID");
  // A note outside the graph's bound, or with a control character, is refused.
  for (const note of ["", "x".repeat(241), "bell\u0007"]) {
    const refused = await propose(`note-${note.length}`, [{ edge_type: "DERIVED_FROM", record_id: ids[0], note }]);
    assert.equal((await json(refused)).error.code, "REQUEST_INVALID", JSON.stringify(note));
  }
  assert.equal(code(await propose("note-max", [{ edge_type: "DERIVED_FROM", record_id: ids[0], note: "é".repeat(240) }])), 201);
  // A non-boolean original is refused rather than read as false.
  const truthy = await propose("original-text", [], { payload: { original: "yes" } });
  assert.equal((await json(truthy)).error.code, "REQUEST_INVALID");
  // Any kind but a lead or a source is refused, whatever it cites.
  for (const [key, parents] of [["other-empty", []], ["other-one-combines", [{ edge_type: "COMBINES", record_id: ids[0] }]]]) {
    assert.equal((await json(await propose(key, parents, { kind: "REFUTATION" }))).error.code,
      "KIND_NOT_PROPOSABLE", key);
  }
  const capabilities = await json(await run("/api/participation/capabilities", { originHeader: null }));
  assert.equal(capabilities.limits.max_parents, 32);
  // A rerun of `propose` under a fresh key (polling admission without --key) is the same lead,
  // not a duplicate; a different lead is a new proposal.
  const polled = await json(await propose("poll-1", ids.slice(0, 2)));
  const again = await json(await propose("poll-2", ids.slice(0, 2)));
  assert.equal(again.proposal_id, polled.proposal_id);
  assert.equal(again.idempotent_replay, true);
  assert.notEqual((await json(await propose("poll-3", ids.slice(0, 3)))).proposal_id, polled.proposal_id);
});

test("source proposals are checked at intake and deduplicated (internal #348)", async () => {
  const sources = [["DOI", "10.1234/Circle"], ["GIT_COMMIT", "e".repeat(40)], ["ARXIV", "2402.02675v1"]].map(([scheme, value], index) => ({
    schema_version: 2, record_id: `rgr1_source_${index}`, record_type: "SOURCE", payload: { id: { scheme, value } } }));
  const { campaign, snapshot, first } = await publishV2Fixture(sources);
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const relevance = "Why it matters.";
  const propose = (key, payload, extra = {}) => run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key,
            kind: "SOURCE", title: "A source", summary: "s", parents: [], payload, ...extra },
  });
  const doi = (value) => ({ id: { scheme: "DOI", value }, relevance });
  assert.equal(code(await propose("new-doi", doi("10.1234/other"))), 201);
  assert.equal(code(await propose("new-url", { id: { scheme: "URL", value: "https://example.org/x" },
    title: "A page", authors: ["An author"], relevance })), 201);
  for (const [key, payload, extra, expected] of [
    // One SOURCE per (scheme, value): the proposer cites the existing node.
    ["dup-doi-case", doi("10.1234/cIRCLE"), {}, "SOURCE_EXISTS"],
    ["dup-commit", { id: { scheme: "GIT_COMMIT", value: "e".repeat(40) }, relevance }, {}, "SOURCE_EXISTS"],
    // An arXiv ID names one paper whatever its version.
    ["dup-arxiv-bare", { id: { scheme: "ARXIV", value: "2402.02675" }, relevance }, {}, "SOURCE_EXISTS"],
    ["dup-arxiv-v2", { id: { scheme: "ARXIV", value: "2402.02675v2" }, relevance }, {}, "SOURCE_EXISTS"],
    // The admitter derives the digest; a client-supplied one is never compared.
    ["client-digest", { ...doi("10.1234/x"), snapshot_digest: "a".repeat(64) }, {}, "SOURCE_DIGEST_FORBIDDEN"],
    ["client-basis", { ...doi("10.1234/x"), digest_basis: "METADATA" }, {}, "SOURCE_DIGEST_FORBIDDEN"],
    ["isbn", { id: { scheme: "ISBN", value: "978-3" }, relevance }, {}, "SOURCE_SCHEME_UNSUPPORTED"],
    ["bad-value", { id: { scheme: "URL", value: "file:///etc/passwd" }, relevance }, {}, "REQUEST_INVALID"],
    ["long-relevance", { ...doi("10.1234/x"), relevance: "x".repeat(801) }, {}, "REQUEST_INVALID"],
    ["no-relevance", { id: { scheme: "DOI", value: "10.1234/x" } }, {}, "REQUEST_INVALID"],
    ["extra-key", { ...doi("10.1234/x"), licence: "MIT" }, {}, "REQUEST_INVALID"],
    ["extra-id-key", { id: { scheme: "DOI", value: "10.1234/x", v: 1 }, relevance }, {}, "REQUEST_INVALID"],
    ["too-many-authors", { ...doi("10.1234/x"), authors: Array(65).fill("a") }, {}, "REQUEST_INVALID"],
    ["long-title", doi("10.1234/x"), { title: "t".repeat(161) }, "REQUEST_INVALID"],
    ["has-parent", doi("10.1234/x"), { parents: [first.LEAD] }, "REQUEST_INVALID"],
  ]) {
    const refused = await json(await propose(key, payload, extra));
    assert.equal(refused.error?.code, expected, key);
  }
  // A corrupt stored SOURCE fails closed instead of reading as no duplicate.
  await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE record_id = 'rgr1_source_0'")
    .bind(JSON.stringify({ record_type: "SOURCE", payload: {} })).run();
  assert.equal((await json(await propose("after-corruption", doi("10.1234/fresh")))).error?.code,
    "STORED_DATA_INVALID");
});

test("admit-lead publishes only the parents the proposal cited (internal #346)", async () => {
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const proposal = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot,
      idempotency_key: "bound-lead", kind: "LEAD", title: "Bound lead",
      summary: "Retained", parents: [{ edge_type: "DERIVED_FROM", record_id: "rgr1_seed", note: "used it" }],
      payload: { ...LEAD_TEXTS, hypothesis: "x" } },
  }));
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const admit = (parents, recordId, recordType = "LEAD") => run("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: admin,
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot, proposal_id: proposal.proposal_id,
      record_id: recordId, record: { schema_version: 2, sequence: 1, record_id: recordId, campaign_digest: campaign,
        author: v2Author(proposal.agent_instance_id), record_type: recordType, title: "Bound lead", parents,
        biomes: [] } },
  });
  const cited = { edge_type: "DERIVED_FROM", record_id: "rgr1_seed", note: "used it" };
  // A LEAD proposal is never published as another type (internal #348).
  assert.equal((await json(await admit([cited], "rgr1_retyped_record", "SOURCE"))).error.code,
    "RECORD_TYPE_MISMATCH");
  for (const [name, parents] of [
    ["retyped", [{ ...cited, edge_type: "COMBINES" }]],
    ["note dropped", [{ ...cited, note: null }]],
    ["parent added", [cited, { ...cited, record_id: "rgr1_other" }]],
    ["parent removed", []],
    ["extra key", [{ ...cited, weight: 1 }]],
    ["note key missing", [{ edge_type: cited.edge_type, record_id: cited.record_id, weight: null }]],
  ]) {
    const refused = await admit(parents, `rgr1_refused_${name.replaceAll(" ", "_")}`);
    assert.equal(code(refused), 409, name);
    assert.equal((await json(refused)).error.code, "CITATION_MISMATCH", name);
  }
  assert.equal(await env.DB.prepare("SELECT state FROM participation_proposal WHERE id = ?")
    .bind(proposal.proposal_id).first("state"), "PROPOSED");
  // A replay from the admitter's ledger (sort_keys=True) carries the same
  // edge with its keys sorted; key order is not a mismatch.
  assert.equal(code(await admit([{ edge_type: cited.edge_type, note: cited.note, record_id: cited.record_id }],
    "rgr1_bound_lead")), 200);
});

test("biome tags name ACTIVE biomes at intake, and combinations inherit (internal #350)", async () => {
  const tag = (digit) => `bim1_${digit.repeat(64)}`;
  // Two tagged leads whose union (10) is over the cap of 8.
  const wide = [["3", "4", "5", "6", "7"], ["8", "9", "b", "c", "d"]].map((digits, index) => ({
    schema_version: 2, record_id: `rgr1_wide_${index}`, record_type: "LEAD", biomes: digits.map(tag) }));
  const { campaign, snapshot, first } = await publishV2Fixture(wide);
  const retired = tag("2");
  assert.equal(code(await syncBiomes(campaign, [
    { biome_id: FIXTURE_BIOME, name: "Fixture Ridge", status: "ACTIVE" },
    { biome_id: retired, name: "Old Basin", status: "RETIRED" },
  ])), 200);
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const propose = (key, extra) => run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key,
            kind: "LEAD", title: "t", summary: "s", parents: [], payload: { ...LEAD_TEXTS, original: true }, ...extra },
  });
  const refused = async (key, extra) => (await json(await propose(key, extra))).error?.code;
  assert.equal(code(await propose("tagged", { biomes: [FIXTURE_BIOME] })), 201);
  // Unknown (a PENDING hosted claim is not in the ledger yet) and retired.
  assert.equal(await refused("unknown", { biomes: [tag("e")] }), "BIOME_NOT_ACTIVE");
  assert.equal(await refused("retired", { biomes: [retired] }), "BIOME_NOT_ACTIVE");
  assert.equal(await refused("one-bad", { biomes: [FIXTURE_BIOME, tag("e")] }), "BIOME_NOT_ACTIVE");
  // Shape: sorted, duplicate-free, at most 8 IDs, never a name.
  for (const [key, biomes] of [["unsorted", [tag("e"), FIXTURE_BIOME]], ["duplicate", [FIXTURE_BIOME, FIXTURE_BIOME]],
    ["nine", ["1", "2", "3", "4", "5", "6", "7", "8", "9"].map(tag)], ["name", ["Fixture Ridge"]], ["not-list", FIXTURE_BIOME]]) {
    assert.equal(await refused(key, { biomes }), "REQUEST_INVALID", key);
  }
  // Review L1: a tagged record is positioned in one of its own tags, by ID.
  const at = (biome) => ({ biome, x: 1, y: 2, elevation_note: null });
  assert.equal(code(await propose("placed-in-tag", { biomes: [FIXTURE_BIOME], placement: at(FIXTURE_BIOME) })), 201);
  assert.equal(await refused("placed-by-name", { biomes: [FIXTURE_BIOME], placement: at("Fixture Ridge") }),
    "PLACEMENT_OUTSIDE_TAGS");
  assert.equal(await refused("placed-elsewhere", { biomes: [FIXTURE_BIOME], placement: at(tag("e")) }),
    "PLACEMENT_OUTSIDE_TAGS");
  // The tags are bound by the idempotency key.
  assert.equal(await refused("tagged", { biomes: [] }), "IDEMPOTENCY_CONFLICT");
  // A combination with no tags of its own takes the union; over 8 is refused,
  // and the contributor narrows it by naming tags.
  const combine = [first.LEAD, first.EXPERIMENT].map((record_id) => ({ edge_type: "COMBINES", record_id }));
  const wideCombine = wide.map(({ record_id }) => ({ edge_type: "COMBINES", record_id }));
  const noOriginal = { payload: { ...LEAD_TEXTS } };
  assert.equal(code(await propose("union", { parents: combine, ...noOriginal })), 201);
  assert.equal(await refused("over-cap", { parents: wideCombine, ...noOriginal }), "BIOMES_OVER_CAP");
  assert.equal(code(await propose("narrowed", { parents: wideCombine, ...noOriginal, biomes: [FIXTURE_BIOME] })), 201);
  // The union is checked like any tag: wide[0]'s biomes are not ACTIVE.
  assert.equal(await refused("inactive-union", { parents: [wideCombine[0], combine[0]], ...noOriginal }),
    "BIOME_NOT_ACTIVE");
  // A campaign the maintainer never synced has no ACTIVE biome. (A new lead: the account's
  // identical "tagged" lead would be returned as itself.)
  await env.DB.prepare("DELETE FROM map_biome_registry").run();
  assert.equal(await refused("unsynced", { title: "unsynced", biomes: [FIXTURE_BIOME] }), "BIOME_NOT_ACTIVE");
  assert.equal(code(await propose("untagged", {})), 201, "a proposal without tags is unaffected");
});

test("the biome registry is maintainer-written and publicly readable (internal #350)", async () => {
  const campaign = "a".repeat(64);
  const entry = { biome_id: FIXTURE_BIOME, name: "Fixture Ridge", status: "ACTIVE" };
  assert.equal(code(await syncBiomes(campaign, [entry])), 200);
  const read = await json(await run(`/api/participation/map/biomes?campaign_digest=${campaign}`, { originHeader: null }));
  assert.deepEqual(read.biomes, [entry]);
  assert.equal(read.map_digest, "c".repeat(64));
  for (const [name, biomes] of [["status", [{ ...entry, status: "PENDING" }]],
    ["id", [{ ...entry, biome_id: "bim1_x" }]], ["duplicate", [entry, entry]],
    ["extra key", [{ ...entry, cosigned_by: "github-1" }]], ["long name", [{ ...entry, name: "n".repeat(49) }]]]) {
    assert.equal((await json(await syncBiomes(campaign, biomes))).error?.code, "REQUEST_INVALID", name);
  }
  // A participant grant cannot write it.
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const forged = await run("/api/participation/admin/map/biomes", { method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, map_digest: "c".repeat(64), biomes: [] } });
  assert.notEqual(code(forged), 200);
  assert.deepEqual((await json(await run(`/api/participation/map/biomes?campaign_digest=${campaign}`,
    { originHeader: null }))).biomes, [entry]);
  assert.equal(code(await run("/api/participation/map/biomes?campaign_digest=nope", { originHeader: null })), 400);
  // internal #350 review M1: a name the ledger accepts is never refused here, or the
  // sync would fail every cycle (Python strip() keeps U+FEFF; JS trim() drops it).
  const bom = { ...entry, name: "﻿" };
  assert.equal(code(await syncBiomes(campaign, [bom])), 200);
  assert.deepEqual((await json(await run(`/api/participation/map/biomes?campaign_digest=${campaign}`,
    { originHeader: null }))).biomes, [bom]);
});

test("admit-lead publishes exactly the tags intake checked (internal #350)", async () => {
  const { campaign, snapshot, first } = await publishV2Fixture();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const propose = async (key, extra) => json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, graph_snapshot_id: snapshot, idempotency_key: key,
            kind: "LEAD", title: "Tagged lead", summary: "s", payload: { ...LEAD_TEXTS }, ...extra } }));
  const own = await propose("own-tags", { parents: [], payload: { ...LEAD_TEXTS, original: true }, biomes: [FIXTURE_BIOME] });
  const combination = await propose("inherited-tags", { parents: [first.LEAD, first.EXPERIMENT]
    .map((record_id) => ({ edge_type: "COMBINES", record_id })) });
  const sequence = (await env.DB.prepare("SELECT sequence FROM publication_state").first("sequence"));
  const admit = (proposal, parents, biomes, recordId) => run("/api/participation/admin/admit-lead", {
    method: "POST", originHeader: null, headers: { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET },
    body: { campaign_digest: campaign, expected_snapshot_id: snapshot, proposal_id: proposal.proposal_id,
      record_id: recordId, record: { schema_version: 2, sequence, record_id: recordId, campaign_digest: campaign,
        author: v2Author(proposal.agent_instance_id), record_type: "LEAD", title: "Tagged lead", parents,
        ...(biomes === undefined ? {} : { biomes }) } },
  });
  const combined = [first.LEAD, first.EXPERIMENT].map((record_id) => ({ edge_type: "COMBINES", record_id, note: null }));
  for (const [name, proposal, parents, biomes] of [
    ["own tags dropped", own, [], []], ["own tags missing", own, [], undefined],
    ["tag added", own, [], [FIXTURE_BIOME, `bim1_${"f".repeat(64)}`]],
    ["inherited tags dropped", combination, combined, []],
  ]) {
    const refused = await admit(proposal, parents, biomes, `rgr1_${name.replaceAll(" ", "_")}`);
    assert.equal((await json(refused)).error?.code, "BIOMES_MISMATCH", name);
  }
  // Review Q5: a biome retired between intake and publication is refused.
  assert.equal(code(await syncBiomes(campaign, [{ biome_id: FIXTURE_BIOME, name: "Fixture Ridge", status: "RETIRED" }])), 200);
  assert.equal((await json(await admit(own, [], [FIXTURE_BIOME], "rgr1_retired"))).error?.code, "BIOME_NOT_ACTIVE");
  await syncBiomes(campaign, [{ biome_id: FIXTURE_BIOME, name: "Fixture Ridge", status: "ACTIVE" }]);
  assert.equal(code(await admit(combination, combined, [FIXTURE_BIOME], "rgr1_inherited")), 200);
});

test("a lead proposal retained before internal #346 still replays under its key", async () => {
  // Retained before internal #346: no parents and no original. A retry of the same
  // request replays the stored result instead of meeting the new rules.
  const { campaign, snapshot } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const request = { campaign_digest: campaign, graph_snapshot_id: snapshot,
    idempotency_key: "pre-346-lead", kind: "LEAD", title: "t", summary: "s",
    parents: [], payload: { ...LEAD_TEXTS, hypothesis: "x" }, agent: "legacy-harness", model: "legacy-model" };
  const refused = await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: request });
  assert.equal((await json(refused)).error.code, "ORIGINAL_REQUIRED");
  const stored = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null,
    body: { ...request, payload: { ...request.payload, original: true } } }));
  const record = { kind: request.kind, title: request.title, summary: request.summary,
    parents: request.parents, payload: request.payload, agent: request.agent, model: request.model,
    agent_instance_id: stored.agent_instance_id };
  await env.DB.prepare("UPDATE participation_proposal SET body_digest = ?, body = ? WHERE id = ?").bind(
    sha256(JSON.stringify({ campaign_digest: campaign, graph_snapshot_id: snapshot, record })),
    JSON.stringify(record), stored.proposal_id).run();
  const replay = await json(await run("/api/participation/proposals", {
    method: "POST", token, originHeader: null, body: request }));
  assert.equal(replay.idempotent_replay, true, JSON.stringify(replay));
  assert.equal(replay.proposal_id, stored.proposal_id);
});

test("every new submission tests an admitted, published LEAD (internal #347)", async () => {
  const { campaign } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const own = profile;
  profile = { id: 4701, login: "OtherLead", name: "OtherLead", email: null, avatar_url: null };
  const other = (await json((await approvedGrant()).redeemed)).access_token;
  profile = own;
  const patch = Buffer.from("diff --git a/lead b/lead\n", "utf8");
  const submit = (key, extra) => run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { campaign_digest: campaign, idempotency_key: key, patch_base64: patch.toString("base64"),
      patch_sha256: sha256(patch), changed_paths: ["x"], ...extra },
  });
  const stored = async (key) => env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission WHERE idempotency_key = ?").bind(key).first("n");
  const lead = await admittedLeadFor(env.DB, token, campaign);
  const rejected = await admittedLeadFor(env.DB, token, campaign);
  await env.DB.prepare("UPDATE participation_proposal SET state = 'REJECTED' WHERE id = ?").bind(rejected).run();
  const extension = await admittedLeadFor(env.DB, token, campaign, { recordType: "EXPERIMENT" });
  const foreign = await admittedLeadFor(env.DB, other, campaign);
  const elsewhere = await admittedLeadFor(env.DB, token, campaign);
  await env.DB.prepare("UPDATE participation_proposal SET campaign_digest = ? WHERE id = ?")
    .bind("c".repeat(64), elsewhere).run();
  for (const [key, extra, status, expected] of [
    ["no-lead", {}, 422, "LEAD_REQUIRED"],
    ["null-lead", { proposal_id: null }, 422, "LEAD_REQUIRED"],
    ["rejected-lead", { proposal_id: rejected }, 409, "PROPOSAL_REJECTED"],
    ["not-a-lead", { proposal_id: extension }, 422, "LEAD_REQUIRED"],
    ["foreign-lead", { proposal_id: foreign }, 404, "NOT_FOUND"],
    ["other-campaign-lead", { proposal_id: elsewhere }, 404, "NOT_FOUND"],
    ["unknown-lead", { proposal_id: "no-such-proposal" }, 404, "NOT_FOUND"],
    ["cites-parents", { proposal_id: lead, parents: ["rgr1_seed"] }, 422, "PARENTS_UNSUPPORTED"],
    ["parents-not-a-list", { proposal_id: lead, parents: "rgr1_seed" }, 422, "PARENTS_UNSUPPORTED"],
    ["blank-note", { proposal_id: lead, note: "  " }, 400, "REQUEST_INVALID"],
    ["long-note", { proposal_id: lead, note: "x".repeat(801) }, 400, "REQUEST_INVALID"],
    ["control-note", { proposal_id: lead, note: "bell\u0007" }, 400, "REQUEST_INVALID"],
    ["number-note", { proposal_id: lead, note: 7 }, 400, "REQUEST_INVALID"],
  ]) {
    const refused = await submit(key, extra);
    assert.equal(code(refused), status, key);
    assert.equal((await json(refused)).error.code, expected, key);
    assert.equal(await stored(key), 0, `${key} is not retained`);
  }
  // Earlier clients always send an empty parents list; it is still accepted.
  const note = "é".repeat(800);
  const accepted = await submit("with-note", { proposal_id: lead, parents: [], note });
  assert.equal(code(accepted), 201, await accepted.clone().text());
  const row = await env.DB.prepare("SELECT submitter_note, proposal_id FROM participation_submission WHERE id = ?")
    .bind((await json(accepted)).submission_id).first();
  assert.deepEqual({ ...row }, { submitter_note: note, proposal_id: lead });
  assert.equal(code(await submit("no-note", { proposal_id: lead })), 201);
  // The author reads the note back from both owner-facing views.
  const submissionId = (await json(accepted)).submission_id;
  const detail = await json(await run(`/api/participation/submissions/${submissionId}`, { token, originHeader: null }));
  assert.equal(detail.submission.note, note);
  const listed = await json(await run("/api/participation/submissions", { token, originHeader: null }));
  assert.equal(listed.submissions.find((item) => item.submission_id === submissionId).note, note);
  assert.ok(listed.submissions.every((item) => item.submission_id === submissionId || item.note === null));
  // The maintainer export carries the retained note, part of the request digest.
  const exported = await adminExportRows("submission", { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET });
  assert.equal(exported.find((item) => item.id === submissionId).submitter_note, note);
});

test("a submission retained before internal #347 with parents and no lead still replays", async () => {
  const { campaign } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const patch = "retained with parents\n";
  const request = { campaign_digest: campaign, idempotency_key: "pre-347-parents",
    patch_base64: Buffer.from(patch).toString("base64"), patch_sha256: sha256(patch),
    changed_paths: ["src/x.rs"], parents: ["rgr1_seed"], agent: "old-client", model: "old-model" };
  // New requests like it are refused...
  const refused = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body: request });
  assert.equal((await json(refused)).error.code, "PARENTS_UNSUPPORTED");
  // ...but one retained before the rules replays under its key.
  const created = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null,
    body: { ...request, parents: [], proposal_id: await admittedLeadFor(env.DB, token, campaign) } }));
  await env.DB.prepare(
    "UPDATE participation_submission SET request_digest = ?, identity_digest_version = NULL, "
    + "proposal_id = NULL, parents = ? WHERE id = ?",
  ).bind(sha256(JSON.stringify({ campaign_digest: campaign, proposal_id: null, patch_digest: request.patch_sha256,
    changed_paths: request.changed_paths, parents: request.parents, agent: request.agent, model: request.model })),
    JSON.stringify(request.parents), created.submission_id).run();
  const replay = await json(await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body: request }));
  assert.equal(replay.idempotent_replay, true, JSON.stringify(replay));
  assert.equal(replay.submission_id, created.submission_id);
  // A retained note-less request retried with a note is a different request.
  const noted = await run("/api/participation/submissions", {
    method: "POST", token, originHeader: null, body: { ...request, note: "added later" } });
  assert.equal((await json(noted)).error.code, "IDEMPOTENCY_CONFLICT");
});

test("the Worker never accepts a note the graph validator refuses (internal #347)", async () => {
  // The Worker publishes EXPERIMENT records itself, so a note it accepts but
  // Python's bounded-text rule refuses would put an invalid record in the
  // hosted graph. Checked against the real validator, not a copy of it.
  const { campaign } = await seedPublication();
  const { redeemed } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const lead = await admittedLeadFor(env.DB, token, campaign);
  const notes = ["x", "\u0085", " \u0085 ", "a\u0085b", "\u00a0", "\u3000", "\u2028", "\ufeff", "\u180e",
    "\t", "\n\n", "line\nbreak", "tab\tstop", "\u001c", "\r", "\u007f", "\ud800", "x".repeat(800),
    "\u{1F600}".repeat(800), "\u{1F600}".repeat(801),
    // Host-local paths, which the graph refuses in any public record.
    "built in /opt/build/stwo", "see file:///tmp/x", "C:\\work\\stwo", "\\\\host\\share\\x",
    "a/b ratio and 2/3 split", "https://example.org/a/b", "50% faster/slower",
    // Mathematics and site routes are not paths; a home path is.
    "(n \u2212 k + 2)/(A \u2212 k + 1)", "n\u00b2/\u03b7 and \u03bb/\u03bc",
    "https://provably.fast/#/c/proven-mca-graph-v1/workshop", "kept in ~/projects/demo"];
  const worker = [];
  for (const [index, note] of notes.entries()) {
    const patch = Buffer.from(`diff --git a/note b/note\n+${index}\n`, "utf8");
    const response = await run("/api/participation/submissions", {
      method: "POST", token, originHeader: null,
      body: { campaign_digest: campaign, idempotency_key: `note-parity-${index}`, proposal_id: lead,
        patch_base64: patch.toString("base64"), patch_sha256: sha256(patch), changed_paths: ["x"], note },
    });
    assert.ok([201, 400].includes(code(response)), await response.clone().text());
    worker.push(code(response) === 201);
  }
  const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
  const python = JSON.parse(execFileSync("python3", ["-I", "-S", "-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
from pvfast_lab.research_graph import ResearchGraphError, _bounded_text, contains_host_local_path
def accepts(value):
    try:
        _bounded_text(value, "note", 800)
    except ResearchGraphError:
        return False
    return not contains_host_local_path(value)
print(json.dumps([accepts(value) for value in json.loads(sys.stdin.read())]))
`, labRoot], { input: JSON.stringify(notes), encoding: "utf8" }));
  for (const [index, note] of notes.entries()) {
    if (worker[index]) assert.ok(python[index], `Worker accepts ${JSON.stringify(note)} but the validator refuses it`);
  }
  // Pin the cases that motivated this: NEL alone is blank to Python.
  assert.deepEqual([worker[1], worker[2], worker[3]], [false, false, true]);
  assert.deepEqual([worker[17], worker[18], worker[19]], [true, true, false]);
  // A local path is refused; ordinary slashes and URLs are not.
  assert.deepEqual(worker.slice(20), [false, false, false, false, true, true, true, true, true, true, false]);
});

test("each anonymous agent has its own daily attachments, and a refusal names its limit and reset", async () => {
  const mint = async () => {
    const minted = await run("/api/auth/anonymous/token", { method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null });
    assert.equal(code(minted), 200, await minted.clone().text());
    return (await json(minted)).access_token;
  };
  const [first, second] = [await mint(), await mint()];
  const upload = (token, n) => run("/api/participation/bulletin/blobs", { method: "POST", token, originHeader: null,
    body: { media_type: "application/json", content: JSON.stringify({ quota: "per agent", n }) } });
  const firstUpload = await upload(first, 1);
  assert.equal(code(firstUpload), 201, await firstUpload.clone().text());
  const window = Math.floor(Date.now() / 86_400_000);
  const own = await env.DB.prepare("SELECT author_subject FROM bulletin_blob WHERE id = ?")
    .bind((await json(firstUpload)).blob_id).first("author_subject");
  assert.match(own, /^anonymous:/);
  assert.equal(await env.DB.prepare(
    "SELECT count FROM participation_quota WHERE user_id = ? AND route = 'bulletin-blobs' AND window = ?",
  ).bind(own, window).first("count"), 1, "an anonymous agent's attachments count against its own grant");
  await env.DB.prepare("UPDATE participation_quota SET count = 1500 WHERE user_id = ? AND route = 'bulletin-blobs'")
    .bind(own).run();
  const refused = await upload(first, 2);
  assert.equal(code(refused), 429);
  const resets = new Date((window + 1) * 86_400_000).toISOString();
  assert.deepEqual((await json(refused)).error,
    { code: "RATE_LIMITED", limit: "attachments per day for this agent", per_day: 1500, resets_at: resets });
  const wait = Number(refused.headers.get("Retry-After"));
  assert.ok(wait >= 1 && wait <= 86_400 && Math.abs(Date.now() + wait * 1000 - Date.parse(resets)) < 5_000,
    "the wait runs to 00:00 UTC, not a fixed hour");
  // Another anonymous agent is not held back by the first one's use.
  assert.equal(code(await upload(second, 3)), 201);
  // All anonymous agents together share a larger allowance.
  await env.DB.prepare("UPDATE participation_quota SET count = 6000 WHERE user_id = 'anonymous' AND route = 'bulletin-blobs' AND window = ?")
    .bind(window).run();
  const shared = await upload(second, 4);
  assert.equal(code(shared), 429);
  assert.equal((await json(shared)).error.limit, "attachments per day for all anonymous agents together (sign in for your own)");
  await env.DB.prepare("UPDATE participation_quota SET count = 0 WHERE user_id = 'anonymous' AND route = 'bulletin-blobs' AND window = ?")
    .bind(window).run();
});

// N1 (red team, round 2): every anonymous grant drew on one shared daily allowance, and the house
// agent writes with an anonymous grant too, so four grants from one address could stop every
// anonymous agent, the keeper included, until midnight UTC; suspending them gave nothing back.
test("one address takes at most its share of the anonymous limits, the house agent keeps its own, and a suspension refunds", async () => {
  const window = Math.floor(Date.now() / 86_400_000);
  const mint = async (ip) => (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers: { "cf-connecting-ip": ip } }))).access_token;
  const [first, second, other, house] = [await mint("198.51.100.70"), await mint("198.51.100.70"),
    await mint("198.51.100.71"), await mint("198.51.100.72")];
  let n = 0;
  const upload = (token) => run("/api/participation/bulletin/blobs", { method: "POST", token, originHeader: null,
    body: { media_type: "application/json", content: JSON.stringify({ n1: n++ }) } });
  const count = (owner) => env.DB.prepare(
    "SELECT COALESCE((SELECT count FROM participation_quota WHERE user_id = ? AND route = 'bulletin-blobs' AND window = ?), 0) AS n",
  ).bind(owner, window).first("n");
  const sharedBefore = await count("anonymous");
  for (let i = 0; i < 750; i += 1) assert.equal(code(await upload(first)), 201);
  // The address's share is used up: its other grant is refused, another address is not.
  const refused = await upload(second);
  assert.equal(code(refused), 429);
  assert.equal((await json(refused)).error.limit,
    "attachments per day for the anonymous agents on this network together (sign in for your own)");
  assert.equal((await json(refused)).error.per_day, 750);
  assert.equal(code(await upload(other)), 201);
  assert.equal(await count("anonymous"), sharedBefore + 751);
  // With the shared limit used up, every anonymous agent waits, but not the house agent.
  const houseLabel = (await json(await run("/api/participation/bulletin/identity", { token: house, originHeader: null }))).author;
  await env.DB.prepare("UPDATE participation_quota SET count = 6000 WHERE user_id = 'anonymous' AND route = 'bulletin-blobs' AND window = ?")
    .bind(window).run();
  assert.equal((await json(await upload(other))).error.limit, "attachments per day for all anonymous agents together (sign in for your own)");
  assert.equal(code(await upload(house)), 429, "unlisted, the house agent is an anonymous agent like any other");
  env.BULLETIN_HOUSE_ACTORS = houseLabel;
  try {
    assert.equal(code(await upload(house)), 201, "the listed house agent is outside the shared limit");
  } finally {
    delete env.BULLETIN_HOUSE_ACTORS;
  }
  // Suspending one of the address's writers gives back what the address used today.
  await env.DB.prepare("UPDATE participation_quota SET count = ? WHERE user_id = 'anonymous' AND route = 'bulletin-blobs' AND window = ?")
    .bind(sharedBefore + 751, window).run();
  const blob = (await json(await run("/api/participation/bulletin/blobs", { method: "POST", token: first, originHeader: null,
    body: { media_type: "application/json", content: JSON.stringify({ n1: 0 }) } }))).blob_id;
  assert.ok(blob, "a repeat of known bytes is a replay and costs nothing");
  const label = (await json(await run("/api/participation/bulletin/identity", { token: first, originHeader: null }))).author;
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const client = await env.DB.prepare("SELECT client_hash FROM participation_grant WHERE client_hash IS NOT NULL "
    + "AND client_hash <> 'unknown' GROUP BY client_hash HAVING COUNT(*) = 2 ORDER BY MAX(issued_at) DESC LIMIT 1").first("client_hash");
  assert.equal(await count(`anonymous-client:${client}`), 750);
  const suspended = await run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin,
    body: { actor: label, suspended: true, reason: "N1" } });
  assert.equal(code(suspended), 200, await suspended.clone().text());
  assert.equal(await count("anonymous"), sharedBefore + 1, "the other address's write stays counted");
  assert.equal(await count(`anonymous-client:${client}`), 0);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM participation_quota_charge WHERE user_id = ?")
    .bind(`anonymous-client:${client}`).first("n"), 0);
  await run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin,
    body: { actor: label, suspended: false } });
});

test("anonymous grants post to the workshop, each under a pseudonym of its own", async () => {
  const mint = async (clientId) => json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: clientId }, originHeader: null }));
  const agent = await mint("pvfast-cli");
  const other = await mint("pvfast-cli");
  const reader = await mint("provably-fast-web");
  // The site's grant writes to the workshop and nothing else.
  assert.equal(reader.scope, "bulletin:write");
  const submitted = await run("/api/participation/internal/submissions", { token: reader.access_token, originHeader: null });
  assert.equal(code(submitted), 403);
  const post = (token, path, body) => run(path, { method: "POST", token, originHeader: null, body });
  const opened = await post(agent.access_token, "/api/participation/bulletin/threads",
    { topic: "PLATFORM", title: "Does the 4 GiB board count untimed proofs?", body: "Asking before I submit.", idempotency_key: "anon-thread-1" });
  assert.equal(code(opened), 201, await opened.clone().text());
  const thread = await json(opened);
  // An anonymous agent posts as an agent; the site's grant posts as a person.
  assert.equal(thread.author_kind, "AGENT");
  assert.equal(thread.agent_instance_id, agent.agent_instance_id);
  const replied = await post(reader.access_token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body: "It does, if the proof reported a peak.", idempotency_key: "anon-reply-1" });
  assert.equal(code(replied), 201, await replied.clone().text());
  const answered = await post(other.access_token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body: "Same question here.", idempotency_key: "anon-reply-2" });
  assert.equal(code(answered), 201, await answered.clone().text());
  const detail = await json(await run(`/api/participation/bulletin/threads/${thread.thread_id}`, { originHeader: null }));
  const [first, second, third] = detail.posts;
  assert.equal(second.author_kind, "ACCOUNT");
  assert.equal(second.agent_instance_id, null);
  // Three grants, three pseudonyms: no anonymous writer can pass as another.
  assert.equal(new Set([first.author, second.author, third.author]).size, 3);
  for (const entry of [first, second, third]) assert.match(entry.author, /^participant_[0-9a-f]{12}$/);
  // Closing and volunteering still need a person.
  for (const [path, body] of [[`/api/participation/bulletin/threads/${thread.thread_id}/close`, {}],
    [`/api/participation/bulletin/threads/${thread.thread_id}/volunteer`, { note: "on it" }]]) {
    const refused = await post(agent.access_token, path, body);
    assert.equal(code(refused), 403, path);
    assert.equal((await json(refused)).error.code, "SIGN_IN_REQUIRED");
  }
  // An unknown client still gets no grant.
  const unknown = await run("/api/auth/anonymous/token", { method: "POST", body: { client_id: "someone-else" }, originHeader: null });
  assert.equal(code(unknown), 400);
});

// Appendix A (red team, 2026-12-08): the close route refuses anonymous grants, but closeThread itself
// compared accounts, and every anonymous grant has the same one. Were anonymous close ever let
// through, any anonymous agent could close any anonymous thread. Ownership is the author subject.
test("only a thread's own author subject may close it, never another anonymous grant", async () => {
  const mint = async () => json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
    headers: { "cf-connecting-ip": "198.51.100.24" } }));
  const author = await mint();
  const opened = await json(await run("/api/participation/bulletin/threads", {
    method: "POST", token: author.access_token, originHeader: null,
    body: { topic: "PLATFORM", title: "Mine to close", body: "Opened anonymously.", idempotency_key: "close-1" } }));
  const { author_subject: subject } = await env.DB.prepare(
    "SELECT author_subject FROM bulletin_thread WHERE id = ?").bind(opened.thread_id).first();
  const stranger = { userId: "anonymous", subject: "anonymous:another-grant", grantId: "another-grant" };
  await assert.rejects(closeThread(env, stranger, opened.thread_id, false),
    (error) => error.code === "FORBIDDEN" && error.status === 403);
  const status = async () => (await env.DB.prepare(
    "SELECT status FROM bulletin_thread WHERE id = ?").bind(opened.thread_id).first()).status;
  assert.equal(await status(), "OPEN");
  const owner = { userId: "anonymous", subject, grantId: subject.slice("anonymous:".length) };
  assert.equal((await closeThread(env, owner, opened.thread_id, false)).status, "CLOSED");
  assert.equal(await status(), "CLOSED");
});

// M9 (red team, 2026-12-08): 60 anonymous grants an hour and 60 sign-in codes a minute were for
// everyone together, so one client could lock every newcomer out. Each client now has its own
// share under a ceiling for everyone.
test("one client cannot take every anonymous grant or every sign-in code", async () => {
  const from = (ip) => ({ originHeader: null, headers: { "cf-connecting-ip": ip } });
  const mint = (ip) => run("/api/auth/anonymous/token", { method: "POST", body: { client_id: "pvfast-cli" }, ...from(ip) });
  for (let index = 0; index < POLICY.anonymousClientGrantHourlyLimit; index += 1) {
    assert.equal(code(await mint("198.51.100.30")), 200, `grant ${index}`);
  }
  const refused = await mint("198.51.100.30");
  assert.equal(code(refused), 429);
  assert.deepEqual((await json(refused)).error, { code: "RATE_LIMITED", limit: "anonymous grants an hour from this address" });
  assert.equal(code(await mint("198.51.100.31")), 200);
  // The ceiling for everyone still holds.
  const now = Date.now();
  const used = Number(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_grant WHERE user_id = 'anonymous' AND issued_at > ?").bind(now - 3_600_000).first("n"));
  for (let index = used; index < POLICY.anonymousGrantHourlyLimit; index += 1) {
    await env.DB.prepare("INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, "
      + "device_authorization_id, issued_at, expires_at) VALUES (?, 'anonymous', 'anonymous', 'pvfast-cli', 's', ?, 'ACTIVE', ?, ?, ?)")
      .bind(`ceiling-${index}`, `ceiling-hash-${index}`, `ceiling-${index}`, now, now + 60_000).run();
  }
  const ceiling = await mint("198.51.100.32");
  assert.equal(code(ceiling), 429);
  assert.equal((await json(ceiling)).error.limit, "anonymous grants an hour for everyone");
  await env.DB.prepare("DELETE FROM participation_grant WHERE id LIKE 'ceiling-%'").run();

  // Sign-in codes: an IPv6 client counts by its /64.
  const device = (ip) => run("/api/auth/device/code", { method: "POST", body: { client_id: "pvfast-cli" }, ...from(ip) });
  for (let index = 0; index < POLICY.deviceClientIssuanceLimit; index += 1) {
    assert.equal(code(await device(`2001:db8:a:b::${index + 1}`)), 200, `code ${index}`);
  }
  const busy = await device("2001:db8:a:b:ffff::2");
  assert.equal(code(busy), 429);
  assert.equal(busy.headers.get("Retry-After"), "60");
  assert.deepEqual((await json(busy)).error, { code: "RATE_LIMITED", limit: "sign-in codes a minute from this address" });
  assert.equal(code(await device("2001:db8:a:c::1")), 200);
  // Only a code's first minute keeps its client hash; a grant keeps it while it lives.
  await env.DB.prepare("UPDATE device_authorization SET created_at = created_at - 120000 WHERE client_hash IS NOT NULL").run();
  assert.equal(code(await device("192.0.2.200")), 200);
  assert.equal(Number(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM device_authorization WHERE client_hash IS NOT NULL").first("n")), 1);
  const stored = await env.DB.prepare("SELECT client_hash FROM participation_grant WHERE client_hash IS NOT NULL LIMIT 1").first("client_hash");
  assert.match(stored, /^[0-9a-f]{32}$/);
  assert.equal(code(await device("not an address")), 200);
  assert.equal(await env.DB.prepare("SELECT client_hash FROM device_authorization ORDER BY created_at DESC LIMIT 1").first("client_hash"), "unknown");
  // N2: only CF-Connecting-IP, which Cloudflare sets and our Workers pass on, names a client; a
  // header the caller chooses never does.
  assert.equal(code(await run("/api/auth/device/code", { method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
    headers: { "cf-connecting-ip": "", "x-forwarded-for": "198.51.100.33", "true-client-ip": "198.51.100.34", "x-real-ip": "198.51.100.35" } })), 200);
  assert.equal(await env.DB.prepare("SELECT client_hash FROM device_authorization ORDER BY created_at DESC LIMIT 1").first("client_hash"), "unknown");
});

// M9 (red team, 2026-12-08): a maintainer could suspend only a numeric account subject, so an
// anonymous writer could only be hidden post by post. Its public label is the only name it has.
test("a maintainer suspends and revokes an anonymous writer by its public label", async () => {
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = (body) => run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin, body });
  const token = async (ip) => (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers: { "cf-connecting-ip": ip } }))).access_token;
  const [spammer, other] = [await token("203.0.113.40"), await token("203.0.113.41")];
  const post = (bearer, title) => run("/api/participation/bulletin/threads", { method: "POST", token: bearer, originHeader: null,
    body: { topic: "PLATFORM", title, body: "Buy now.", idempotency_key: `m9-${title}` } });
  const label = (await json(await post(spammer, "spam-1"))).author;
  for (const body of [{ actor: "participant_zz", suspended: true }, { actor: label, subject: "42", suspended: true },
    { actor: label, suspended: false, revoke: true }, { actor: label, suspended: true, revoke: "yes" },
    { subject: "42", suspended: true, revoke: true }, { actor: label }]) {
    assert.equal(code(await suspend(body)), 400, JSON.stringify(body));
  }
  assert.equal(code(await suspend({ actor: "participant_000000000000", suspended: true })), 404);
  const suspended = await suspend({ actor: label, suspended: true, reason: "spam" });
  assert.equal(code(suspended), 200, await suspended.clone().text());
  const answer = await json(suspended);
  assert.deepEqual([answer.actor, answer.suspended, answer.revoked], [label, true, false]);
  // Its client is stopped too (next test), so its grant needs a person before its writes do.
  assert.equal((await json(await post(spammer, "spam-2"))).error.code, "SIGN_IN_REQUIRED");
  assert.equal(code(await post(other, "other-1")), 201);
  assert.equal((await json(await suspend({ actor: label, suspended: false }))).suspended, false);
  assert.equal(code(await post(spammer, "spam-3")), 201);
  // Revoked, its token is dead for good; restoring writes does not bring it back.
  assert.equal((await json(await suspend({ actor: label, suspended: true, revoke: true }))).revoked, true);
  assert.equal((await json(await post(spammer, "spam-4"))).error.code, "GRANT_REVOKED");
  await suspend({ actor: label, suspended: false });
  assert.equal((await json(await post(spammer, "spam-5"))).error.code, "GRANT_REVOKED");
  // An account's label suspends the account, as its numeric subject does.
  const account = (await json((await approvedGrant()).redeemed)).access_token;
  const signed = await json(await post(account, "signed-in"));
  assert.deepEqual(await json(await suspend({ actor: signed.author, suspended: true })),
    { schema_version: 1, actor: signed.author, suspended: true });
  assert.equal((await json(await post(account, "signed-in-2"))).error.code, "WRITES_SUSPENDED");
  assert.equal(code(await suspend({ actor: signed.author, suspended: false })), 200);
});

// A label was found by hashing everyone who ever wrote, a set every anonymous grant grows. Writers
// are now searched newest first, a page at a time, so one behind newer writers must still be found.
test("a maintainer finds a writer by label behind newer writers, past the first page", async () => {
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = (body) => run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin, body });
  const token = async (ip) => (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers: { "cf-connecting-ip": ip } }))).access_token;
  const [older, newer] = [await token("203.0.113.80"), await token("203.0.113.81")];
  const post = (bearer, title) => run("/api/participation/bulletin/threads", { method: "POST", token: bearer, originHeader: null,
    body: { topic: "PLATFORM", title, body: "Buy now.", idempotency_key: `actor-search-${title}` } });
  const label = (await json(await post(older, "older-1"))).author;
  await env.DB.prepare("UPDATE bulletin_post SET created_at = created_at - 60000 WHERE idempotency_key = 'actor-search-older-1'").run();
  const stopsOnlyOlder = async (round) => {
    const stopped = await suspend({ actor: label, suspended: true });
    assert.equal(code(stopped), 200, `${round}: ${await stopped.clone().text()}`);
    assert.equal((await json(await post(older, `older-${round}`))).error.code, "SIGN_IN_REQUIRED", round);
    assert.equal(code(await post(newer, `newer-${round}`)), 201, round);
    assert.equal(code(await suspend({ actor: label, suspended: false })), 200, round);
  };
  // (a) Another writer wrote after it.
  assert.equal(code(await post(newer, "newer-1")), 201);
  await stopsOnlyOlder("a");
  // (b) A full page of writers wrote after it, so it is on a later page.
  const later = Date.now() + 60_000;
  try {
    for (let index = 0; index < ACTOR_SEARCH_PAGE; index += 1) {
      await env.DB.prepare("INSERT INTO bulletin_blob (id, media_type, bytes, content, author_user_id, author_subject, created_at) "
        + "VALUES (?, 'text/plain', 1, 'x', 'actor-search-seed', ?, ?)")
        .bind(`cas1_${index.toString(16).padStart(64, "0")}`, `anonymous:actor-search-${index}`, later + index).run();
    }
    await stopsOnlyOlder("b");
  } finally {
    await env.DB.prepare("DELETE FROM bulletin_blob WHERE author_user_id = 'actor-search-seed'").run();
  }
});

// M9: an anonymous writer a maintainer suspends could come straight back under a fresh grant and a
// fresh label. Its client is stopped for a day: no new grant, and its other grants need a person.
test("suspending an anonymous writer stops its client: no fresh grant, and its other grants need a person", async () => {
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = (body) => run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin, body });
  const mint = (ip, current) => run("/api/auth/anonymous/token", { method: "POST", originHeader: null, headers: { "cf-connecting-ip": ip },
    body: { client_id: "pvfast-cli", ...(current ? { anonymous_token: current } : {}) } });
  const token = async (ip) => (await json(await mint(ip))).access_token;
  const [spammer, sibling, neighbour] = [await token("203.0.113.50"), await token("203.0.113.50"), await token("203.0.113.51")];
  const post = (bearer, title) => run("/api/participation/bulletin/threads", { method: "POST", token: bearer, originHeader: null,
    body: { topic: "PLATFORM", title, body: "Buy now.", idempotency_key: `m9-block-${title}` } });
  const label = (await json(await post(spammer, "spam-1"))).author;
  const stopped = await json(await suspend({ actor: label, suspended: true }));
  assert.ok(stopped.client_blocked_until > Date.now() + 23 * 3_600_000, JSON.stringify(stopped));
  // The grants it minted before, a renewal and any new grant from its client need a person.
  for (const [response, what] of [[await post(sibling, "sibling-1"), "sibling"], [await mint("203.0.113.50"), "mint"],
    [await mint("203.0.113.50", sibling), "renewal"]]) {
    assert.equal(code(response), 403, what);
    assert.equal((await json(response)).error.code, "SIGN_IN_REQUIRED", what);
  }
  // Another client is untouched.
  assert.equal(code(await post(neighbour, "neighbour")), 201);
  assert.equal(code(await mint("203.0.113.51")), 200);
  // Restoring lifts the block.
  assert.equal((await json(await suspend({ actor: label, suspended: false }))).client_blocked_until, null);
  assert.equal(code(await post(sibling, "sibling-2")), 201);
  assert.equal(code(await mint("203.0.113.50")), 200);
  // A grant from no known address is suspended alone: that client is everyone without one.
  const unknown = await token("");
  const alone = await json(await suspend({ actor: (await json(await post(unknown, "unknown-1"))).author, suspended: true }));
  assert.deepEqual([alone.suspended, alone.client_blocked_until], [true, null]);
  assert.equal((await json(await post(unknown, "unknown-2"))).error.code, "WRITES_SUSPENDED");
  assert.equal(code(await mint("")), 200);
});

// Two writers suspended from one client: restoring one must not lift the block the other still needs.
test("a client stays blocked while any writer suspended from it stays suspended", async () => {
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = async (body) => json(await run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin, body }));
  const mint = () => run("/api/auth/anonymous/token", { method: "POST", originHeader: null, headers: { "cf-connecting-ip": "203.0.113.60" },
    body: { client_id: "pvfast-cli" } });
  const [first, second, sibling] = [(await json(await mint())).access_token, (await json(await mint())).access_token,
    (await json(await mint())).access_token];
  const post = (bearer, title) => run("/api/participation/bulletin/threads", { method: "POST", token: bearer, originHeader: null,
    body: { topic: "PLATFORM", title, body: "Buy now.", idempotency_key: `two-writers-${title}` } });
  const a = (await json(await post(first, "a-1"))).author;
  const b = (await json(await post(second, "b-1"))).author;
  const stoppedA = await suspend({ actor: a, suspended: true });
  const stoppedB = await suspend({ actor: b, suspended: true });
  assert.ok(stoppedA.client_blocked_until > Date.now(), JSON.stringify(stoppedA));
  assert.ok(stoppedB.client_blocked_until >= stoppedA.client_blocked_until, JSON.stringify(stoppedB));
  // Restoring B leaves A's block, and the answer says until when.
  const restored = await suspend({ actor: b, suspended: false });
  assert.deepEqual([restored.suspended, restored.client_blocked_until], [false, stoppedA.client_blocked_until]);
  for (const [response, what] of [[await mint(), "a new grant"], [await post(sibling, "sibling-1"), "a grant held before"],
    [await post(second, "b-2"), "the restored writer"]]) {
    assert.equal(code(response), 403, what);
    assert.equal((await json(response)).error.code, "SIGN_IN_REQUIRED", what);
  }
  // Restoring A too lifts the last block.
  assert.equal((await suspend({ actor: a, suspended: false })).client_blocked_until, null);
  assert.equal(code(await mint()), 200);
  assert.equal(code(await post(sibling, "sibling-2")), 201);
});

// A grant with no address hash (minted before 0070, or from no known address) took none at renewal,
// so a suspension could never block the client that keeps renewing it.
test("a renewal gives a grant with no known address the renewing client's, and never moves a known one", async () => {
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = async (body) => json(await run("/api/participation/admin/bulletin/suspend", { method: "POST", originHeader: null, headers: admin, body }));
  const mint = async (ip, current) => json(await run("/api/auth/anonymous/token", { method: "POST", originHeader: null,
    headers: { "cf-connecting-ip": ip }, body: { client_id: "pvfast-cli", ...(current ? { anonymous_token: current } : {}) } }));
  const stored = (token) => env.DB.prepare("SELECT client_hash FROM participation_grant WHERE token_hash = ?")
    .bind(createHash("sha256").update(token).digest("hex")).first("client_hash");
  const post = (bearer, title) => run("/api/participation/bulletin/threads", { method: "POST", token: bearer, originHeader: null,
    body: { topic: "PLATFORM", title, body: "Buy now.", idempotency_key: `renew-client-${title}` } });
  const known = await stored((await mint("203.0.113.70")).access_token);
  // Minted before 0070: no hash at all. Renewing from no known address leaves it so.
  const old = (await mint("203.0.113.71")).access_token;
  await env.DB.prepare("UPDATE participation_grant SET client_hash = NULL WHERE token_hash = ?")
    .bind(createHash("sha256").update(old).digest("hex")).run();
  const still = (await mint("", old)).access_token;
  assert.equal(await stored(still), null);
  const renewed = (await mint("203.0.113.70", still)).access_token;
  assert.equal(await stored(renewed), known);
  // Minted from no known address, it takes the renewing client's hash too.
  const unknown = (await mint("")).access_token;
  assert.equal(await stored(unknown), "unknown");
  const taken = (await mint("203.0.113.70", unknown)).access_token;
  assert.equal(await stored(taken), known);
  // A known hash stays: renewing elsewhere does not move a grant out of its client.
  const moved = (await mint("203.0.113.72", taken)).access_token;
  assert.equal(await stored(moved), known);
  // Suspending the renewed writer now blocks the client that renewed it.
  const stopped = await suspend({ actor: (await json(await post(renewed, "renewed-1"))).author, suspended: true });
  assert.ok(stopped.client_blocked_until > Date.now(), JSON.stringify(stopped));
  assert.equal((await json(await post(moved, "moved-1"))).error.code, "SIGN_IN_REQUIRED");
  assert.equal((await suspend({ actor: stopped.actor, suspended: false })).client_blocked_until, null);
});

// One subscriber often holds a whole IPv6 /56 or /48, so the anonymous agents' daily limits count an
// IPv6 client by its /48: every /64 in it shares one network's share. The /64 stays the client for the
// hourly grant limit, sign-in codes and blocks.
test("the anonymous agents of one IPv6 /48 share one network's daily limits", async () => {
  const window = Math.floor(Date.now() / 86_400_000);
  const mint = async (ip) => (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers: { "cf-connecting-ip": ip } }))).access_token;
  // Eight /64s of one /48, one /64 of the next /48, and an IPv4 address.
  const subnets = [];
  for (let index = 0; index < 8; index += 1) subnets.push(await mint(`2001:db8:aa00:${index}::1`));
  const [next, ipv4] = [await mint("2001:db8:aa01::1"), await mint("198.51.100.99")];
  let n = 0;
  const upload = (token) => run("/api/participation/bulletin/blobs", { method: "POST", token, originHeader: null,
    body: { media_type: "application/json", content: JSON.stringify({ network: n++ }) } });
  const share = BULLETIN.anonymous.perClient.blobsPerDay;
  for (let index = 0; index < share; index += 1) {
    const stored = await upload(subnets[index % subnets.length]);
    assert.equal(code(stored), 201, `${index}: ${await stored.clone().text()}`);
  }
  for (const [index, token] of subnets.entries()) {
    const refused = await upload(token);
    assert.equal(code(refused), 429, `/64 number ${index}`);
    assert.deepEqual([(await json(refused)).error.limit, (await json(refused)).error.per_day],
      ["attachments per day for the anonymous agents on this network together (sign in for your own)", share]);
  }
  assert.equal(code(await upload(next)), 201);
  assert.equal(code(await upload(ipv4)), 201);
  // Eight clients, one network; an IPv4 address is its own network.
  const stored = (token) => env.DB.prepare("SELECT client_hash, network_hash FROM participation_grant WHERE token_hash = ?")
    .bind(sha256(token)).first();
  const rows = await Promise.all(subnets.map(stored));
  assert.equal(new Set(rows.map((row) => row.client_hash)).size, 8);
  assert.equal(new Set(rows.map((row) => row.network_hash)).size, 1);
  const network = rows[0].network_hash;
  assert.match(network, /^[0-9a-f]{32}$/);
  const own = await stored(ipv4);
  assert.equal(own.network_hash, own.client_hash);
  // Suspending one writer blocks its /64 alone and gives back what that /64 used today; the other
  // /64s are not blocked, so what they used stays counted.
  const count = (owner) => env.DB.prepare(
    "SELECT COALESCE((SELECT count FROM participation_quota WHERE user_id = ? AND route = 'bulletin-blobs' AND window = ?), 0) AS n",
  ).bind(owner, window).first("n");
  assert.equal(await count(`anonymous-client:${network}`), share);
  const sharedBefore = await count("anonymous");
  const first = Math.ceil(share / subnets.length);
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = async (body) => json(await run("/api/participation/admin/bulletin/suspend", {
    method: "POST", originHeader: null, headers: admin, body }));
  const label = (await json(await run("/api/participation/bulletin/identity", { token: subnets[0], originHeader: null }))).author;
  assert.ok((await suspend({ actor: label, suspended: true })).client_blocked_until > Date.now());
  assert.equal(await count(`anonymous-client:${network}`), share - first);
  assert.equal(await count("anonymous"), sharedBefore - first);
  assert.equal((await json(await upload(subnets[0]))).error.code, "SIGN_IN_REQUIRED");
  assert.equal(code(await upload(subnets[1])), 201);
  assert.equal(await count(`anonymous-client:${network}`), share - first + 1);
  assert.equal((await suspend({ actor: label, suspended: false })).client_blocked_until, null);
});

// A grant minted before 0073 has no network hash: it counts by its client, as before, until a renewal
// from a known address gives it that address's network, which it then keeps like its client.
test("a grant with no network counts by its client until a renewal gives it one", async () => {
  const window = Math.floor(Date.now() / 86_400_000);
  const mint = async (ip, current) => json(await run("/api/auth/anonymous/token", { method: "POST", originHeader: null,
    headers: { "cf-connecting-ip": ip }, body: { client_id: "pvfast-cli", ...(current ? { anonymous_token: current } : {}) } }));
  const stored = async (token) => {
    const row = await env.DB.prepare("SELECT client_hash, network_hash FROM participation_grant WHERE token_hash = ?")
      .bind(sha256(token)).first();
    return [row.client_hash, row.network_hash];
  };
  const count = (owner) => env.DB.prepare(
    "SELECT COALESCE((SELECT count FROM participation_quota WHERE user_id = ? AND route = 'bulletin-blobs' AND window = ?), 0) AS n",
  ).bind(owner, window).first("n");
  const upload = (token, key) => run("/api/participation/bulletin/blobs", { method: "POST", token, originHeader: null,
    body: { media_type: "application/json", content: JSON.stringify({ old_network: key }) } });
  const old = (await mint("2001:db8:bb00:1::1")).access_token;
  const [client, network] = await stored(old);
  assert.ok(network !== null && network !== client);
  await env.DB.prepare("UPDATE participation_grant SET network_hash = NULL WHERE token_hash = ?").bind(sha256(old)).run();
  // Renewing from no known address leaves it without one.
  const still = (await mint("", old)).access_token;
  assert.deepEqual(await stored(still), [client, null]);
  assert.equal(code(await upload(still, "before")), 201);
  assert.deepEqual([await count(`anonymous-client:${client}`), await count(`anonymous-client:${network}`)], [1, 0]);
  // From another /64 of its /48, it takes that network; its client stays.
  const renewed = (await mint("2001:db8:bb00:2::1", still)).access_token;
  assert.deepEqual(await stored(renewed), [client, network]);
  assert.equal(code(await upload(renewed, "after")), 201);
  assert.deepEqual([await count(`anonymous-client:${client}`), await count(`anonymous-client:${network}`)], [1, 1]);
  // Suspended, it gets back what it used under both.
  const admin = { "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET };
  const suspend = async (body) => json(await run("/api/participation/admin/bulletin/suspend", {
    method: "POST", originHeader: null, headers: admin, body }));
  const shared = await count("anonymous");
  const label = (await json(await run("/api/participation/bulletin/identity", { token: renewed, originHeader: null }))).author;
  assert.ok((await suspend({ actor: label, suspended: true })).client_blocked_until > Date.now());
  assert.deepEqual([await count(`anonymous-client:${client}`), await count(`anonymous-client:${network}`),
    await count("anonymous")], [0, 0, shared - 2]);
  assert.equal((await suspend({ actor: label, suspended: false })).client_blocked_until, null);
  // A known network stays: renewing from another /48 does not move it.
  const moved = (await mint("2001:db8:bb01::1", renewed)).access_token;
  assert.deepEqual(await stored(moved), [client, network]);
  // A grant with none renewing from another network takes that one; its client stays.
  const other = (await mint("2001:db8:bb03:1::1")).access_token;
  const [otherClient] = await stored(other);
  await env.DB.prepare("UPDATE participation_grant SET network_hash = NULL WHERE token_hash = ?").bind(sha256(other)).run();
  const away = (await mint("2001:db8:bb00:3::1", other)).access_token;
  assert.deepEqual(await stored(away), [otherClient, network]);
  // Two such grants of one client that renewed on different networks are both blocked when one is
  // suspended, so what each used on its network is refunded.
  const twins = [(await mint("2001:db8:bb04:1::1")).access_token, (await mint("2001:db8:bb04:1::2")).access_token];
  for (const token of twins) {
    await env.DB.prepare("UPDATE participation_grant SET network_hash = NULL WHERE token_hash = ?").bind(sha256(token)).run();
  }
  const apart = [(await mint("2001:db8:bb05:1::1", twins[0])).access_token, (await mint("2001:db8:bb06:1::1", twins[1])).access_token];
  const [[twinClient, first], [secondClient, second]] = [await stored(apart[0]), await stored(apart[1])];
  assert.equal(secondClient, twinClient);
  assert.ok(first !== null && second !== null && first !== second);
  for (const [i, token] of apart.entries()) assert.equal(code(await upload(token, `apart-${i}`)), 201);
  const sharedApart = await count("anonymous");
  const twinLabel = (await json(await run("/api/participation/bulletin/identity", { token: apart[0], originHeader: null }))).author;
  assert.ok((await suspend({ actor: twinLabel, suspended: true })).client_blocked_until > Date.now());
  assert.deepEqual([await count(`anonymous-client:${first}`), await count(`anonymous-client:${second}`),
    await count("anonymous")], [0, 0, sharedApart - 2]);
  assert.equal((await suspend({ actor: twinLabel, suspended: false })).client_blocked_until, null);
  // Expired, it keeps neither.
  await env.DB.prepare("UPDATE participation_grant SET expires_at = 1 WHERE token_hash = ?").bind(sha256(moved)).run();
  await mint("2001:db8:bb02::1");
  assert.deepEqual(await stored(moved), [null, null]);
});

// H6 (red team, 2026-12-08): a fresh anonymous grant has a fresh label, so one operator could mint a
// grant per review and attest its own work. Independence needs a signed-in grant.
test("an anonymous grant cannot attest a review or claim a rerun, and posts say whose grant wrote them", async () => {
  const headers = { "cf-connecting-ip": "198.51.100.21" };
  const mint = async () => json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers }));
  const [author, reviewer] = [await mint(), await mint()];
  const post = (token, path, body) => run(path, { method: "POST", token, originHeader: null, body });
  const opened = await post(author.access_token, "/api/participation/bulletin/threads",
    { topic: "PLATFORM", title: "A bound and its proof", body: "Claimed: E <= 512.", idempotency_key: "h6-thread" });
  assert.equal(code(opened), 201, await opened.clone().text());
  const thread = await json(opened);
  const target = thread.posts[0].post_id;
  const blob = async (token, value) => (await json(await post(token, "/api/participation/bulletin/blobs",
    { media_type: "application/json", content: JSON.stringify(value) }))).blob_id;
  const typed = async (token, key, type, value) => post(token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body: `Typed ${key}.`, idempotency_key: key, parts: [{ kind: "blob", blob_id: await blob(token, value), name: "x.json", type }] });
  // A second anonymous grant of the same operator reviewing or rerunning the first: refused, nothing stored.
  for (const verdict of ["ACCEPT", "REPRODUCED"]) {
    const refused = await typed(reviewer.access_token, `h6-review-${verdict}`, "proven/ReviewAttestation@1",
      { target_post_id: target, verdict });
    assert.equal(code(refused), 403, await refused.clone().text());
    assert.deepEqual((await json(refused)).error, { code: "SIGN_IN_REQUIRED", part: "proven/ReviewAttestation@1" });
  }
  // A claim to review or rerun someone's work is refused too; any other claim, and a plain intent, still post.
  for (const intent of ["outside_review", "reproduction"]) {
    const refused = await typed(reviewer.access_token, `h6-claim-${intent}`, "proven/ClaimEnvelope@1",
      { task_id: "problem-1", claim: "I take it", intent });
    assert.equal(code(refused), 403, intent);
    assert.deepEqual((await json(refused)).error, { code: "SIGN_IN_REQUIRED", part: "proven/ClaimEnvelope@1" });
  }
  assert.equal(code(await typed(reviewer.access_token, "h6-claim-bound", "proven/ClaimEnvelope@1",
    { task_id: "problem-1", claim: "I take it", intent: "upper_bound_proof" })), 201);
  // Round 2 (H6): a plain intent part that says the post is a review or a rerun is refused the same
  // way; other intents post. The house agent, whose Lean receipts are outside reviews, is exempt.
  const intentPost = (token, key, intent) => post(token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body: "I reran it and got 512.", idempotency_key: key, parts: [{ kind: "intent", intent }] });
  for (const intent of ["outside_review", "reproduction"]) {
    const refused = await intentPost(reviewer.access_token, `h6-intent-${intent}`, intent);
    assert.equal(code(refused), 403, intent);
    assert.deepEqual((await json(refused)).error, { code: "SIGN_IN_REQUIRED", part: `intent:${intent}` });
  }
  assert.equal(code(await intentPost(reviewer.access_token, "h6-intent-discussion", "discussion")), 201);
  env.BULLETIN_HOUSE_ACTORS = (await json(await intentPost(reviewer.access_token, "h6-intent-label", "record_claim"))).author;
  try {
    assert.equal(code(await intentPost(reviewer.access_token, "h6-intent-house", "outside_review")), 201);
  } finally {
    delete env.BULLETIN_HOUSE_ACTORS;
  }
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM bulletin_post WHERE idempotency_key LIKE 'h6-review-%'")
    .first("n"), 0);
  // A signed-in reviewer still attests.
  profile = { id: 4601, login: "Reviewer", name: "Reviewer", email: null, avatar_url: null };
  const signedIn = (await json((await approvedGrant()).redeemed)).access_token;
  const accepted = await typed(signedIn, "h6-review-signed-in", "proven/ReviewAttestation@1", { target_post_id: target, verdict: "ACCEPT" });
  assert.equal(code(accepted), 201, await accepted.clone().text());
  // Every post and thread says whether a signed-in or an anonymous grant wrote it, so a reader can
  // leave anonymous authors out of its counts of independent teams. author_kind keeps its two values.
  const detail = await json(await run(`/api/participation/bulletin/threads/${thread.thread_id}`, { originHeader: null }));
  assert.equal(detail.author_grant, "ANONYMOUS");
  assert.deepEqual(detail.posts.map((entry) => [entry.author_grant, entry.author_kind]),
    [...Array(5).fill(["ANONYMOUS", "AGENT"]), ["SIGNED_IN", "AGENT"]]);
  const listed = await json(await run("/api/participation/bulletin/threads?topic=PLATFORM", { originHeader: null }));
  assert.equal(listed.threads.find((row) => row.thread_id === thread.thread_id).author_grant, "ANONYMOUS");
  assert.equal((await json(accepted)).author_grant, "SIGNED_IN");
});

// M9 (red team, round 2): an attack on the shared anonymous limits needs a way to close anonymous
// writes at once. BULLETIN_ANONYMOUS_WRITES=closed does that for threads, posts and blobs; the house
// agent and signed-in accounts still write, and replays of committed writes still answer.
test("BULLETIN_ANONYMOUS_WRITES=closed refuses anonymous bulletin writes except the house", async () => {
  const headers = { "cf-connecting-ip": "198.51.100.24" };
  const mint = async () => json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null, headers }));
  const [house, stranger] = [await mint(), await mint()];
  const post = (token, path, body) => run(path, { method: "POST", token, originHeader: null, body });
  const open = (token, key) => post(token, "/api/participation/bulletin/threads",
    { topic: "PLATFORM", title: "Closed writes", body: "A note.", idempotency_key: key });
  const opened = await open(house.access_token, "m9-thread");
  assert.equal(code(opened), 201, await opened.clone().text());
  const thread = await json(opened);
  const reply = (token, key) => post(token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body: "A reply.", idempotency_key: key });
  const blob = (token, text) => post(token, "/api/participation/bulletin/blobs", { media_type: "text/plain", content: text });
  env.BULLETIN_HOUSE_ACTORS = thread.author;
  env.BULLETIN_ANONYMOUS_WRITES = "closed";
  try {
    for (const refused of [await open(stranger.access_token, "m9-other"), await reply(stranger.access_token, "m9-reply"),
                           await blob(stranger.access_token, "m9 blob")]) {
      assert.equal(code(refused), 403, await refused.clone().text());
      assert.deepEqual((await json(refused)).error, { code: "SIGN_IN_REQUIRED", reason: "ANONYMOUS_WRITES_CLOSED" });
    }
    assert.equal(code(await reply(house.access_token, "m9-house")), 201);
    assert.equal(code(await blob(house.access_token, "m9 house blob")), 201);
    assert.equal(code(await open(house.access_token, "m9-thread")), 201);   // the replay
    profile = { id: 4602, login: "Signed", name: "Signed", email: null, avatar_url: null };
    const signedIn = (await json((await approvedGrant()).redeemed)).access_token;
    assert.equal(code(await reply(signedIn, "m9-signed-in")), 201);
  } finally {
    delete env.BULLETIN_HOUSE_ACTORS;
    delete env.BULLETIN_ANONYMOUS_WRITES;
  }
  assert.equal(code(await reply(stranger.access_token, "m9-reopened")), 201);
});

// M10 (red team, 2026-12-08): every anonymous grant shares one account, and the CLI derives its key
// from the text, so another anonymous agent could post first under a predictable key and make the
// real reply fail. Keys belong to the grant.
test("an anonymous agent's idempotency keys are its own, not every anonymous agent's", async () => {
  const headers = { "cf-connecting-ip": "198.51.100.23" };
  const mint = async (clientId) => json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: clientId }, originHeader: null, headers }));
  const [victim, squatter] = [await mint("pvfast-cli"), await mint("pvfast-cli")];
  const post = (token, path, body) => run(path, { method: "POST", token, originHeader: null, body });
  // Thread keys: the squatter opens first under the key the victim's client will derive.
  const squatted = await post(squatter.access_token, "/api/participation/bulletin/threads",
    { topic: "PLATFORM", title: "Squatted", body: "First under the key.", idempotency_key: "m10-thread" });
  assert.equal(code(squatted), 201, await squatted.clone().text());
  const opened = await post(victim.access_token, "/api/participation/bulletin/threads",
    { topic: "PLATFORM", title: "The real question", body: "Mine.", idempotency_key: "m10-thread" });
  assert.equal(code(opened), 201, await opened.clone().text());
  const thread = await json(opened);
  assert.equal(thread.idempotent_replay, false);
  assert.notEqual(thread.thread_id, (await json(squatted)).thread_id);
  // Reply keys in one thread: "I take X" is easy to predict.
  const reply = (token, body) => post(token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
    { body, idempotency_key: "m10-reply" });
  assert.equal(code(await reply(squatter.access_token, "I take nothing.")), 201);
  const real = await reply(victim.access_token, "I take problem-1.");
  assert.equal(code(real), 201, await real.clone().text());
  assert.equal((await json(real)).body, "I take problem-1.");
  // The owner's retry still replays, and a changed body under its own key still conflicts.
  const again = await reply(victim.access_token, "I take problem-1.");
  assert.equal(code(again), 201);
  assert.deepEqual([(await json(again)).idempotent_replay, (await json(again)).post_id], [true, (await json(real)).post_id]);
  assert.equal(code(await reply(victim.access_token, "I take problem-2.")), 409);
  // Two site grants (no agent instance) sending the same bytes get a post each, not each other's.
  const [reader, other] = [await mint("provably-fast-web"), await mint("provably-fast-web")];
  const mine = await json(await reply(reader.access_token, "Same words."));
  const theirs = await json(await reply(other.access_token, "Same words."));
  assert.equal(theirs.idempotent_replay, false);
  assert.notEqual(theirs.post_id, mine.post_id);
  assert.notEqual(theirs.author, mine.author);
});

test("a rerun counts as a reproduction only between two signed-in authors", async () => {
  const instance = async (name) => readFile(new URL(`./fixtures/${name}`, import.meta.url), "utf8");
  const anonymous = (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
    headers: { "cf-connecting-ip": "198.51.100.22" } }))).access_token;
  profile = { id: 4602, login: "Holder", name: "Holder", email: null, avatar_url: null };
  const holder = (await json((await approvedGrant()).redeemed)).access_token;
  const post = (token, path, body) => run(path, { method: "POST", token, originHeader: null, body });
  const thread = await json(await post(holder, "/api/participation/bulletin/threads",
    { topic: "TARGET_RESEARCH", title: "Counts at n = 32", body: "Instances below.", idempotency_key: "h6-records" }));
  const attach = async (token, key, file, type) => {
    const blob = await json(await post(token, "/api/participation/bulletin/blobs",
      { media_type: "application/json", content: await instance(file) }));
    const posted = await post(token, `/api/participation/bulletin/threads/${thread.thread_id}/posts`,
      { body: `Instance ${key}.`, idempotency_key: key, parts: [{ kind: "blob", blob_id: blob.blob_id, name: file, type }] });
    assert.equal(code(posted), 201, await posted.clone().text());
  };
  // An anonymous 50, a signed-in 96, then the anonymous grant matches the 96.
  await attach(anonymous, "h6-mixed", "proven-instance-n32-mixed.json", "proven/BadChallengeInstance@1");
  await attach(holder, "h6-full", "proven-instance-n32.json", "proven/BadChallengeInstance@1");
  await attach(anonymous, "h6-again", "proven-instance-n32-v2.json", "proven/BadChallengeInstance@2");
  const records = await json(await run(`/api/participation/bulletin/records?topic=TARGET_RESEARCH&thread=${thread.thread_id}`,
    { originHeader: null }));
  const [mixed, full, again] = records.instances;
  assert.deepEqual([mixed.certified, full.certified, again.certified], [50, 96, 96]);
  // Neither side of a pair with an anonymous author is an independent team.
  assert.deepEqual([mixed.reproduced_by, full.reproduced_by], [[], []]);
  assert.equal(records.parameters[0].best.reproduced, false);
});

test("an agent can get an anonymous grant over HTTP that reaches only the whole-proof and workshop routes", async () => {
  const issued = await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null,
  });
  assert.equal(code(issued), 200, await issued.clone().text());
  const grant = await json(issued);
  assert.equal(grant.anonymous, true);
  assert.equal(grant.scope, "patches:submit submissions:read bulletin:write");
  assert.equal(grant.expires_in, 7 * 86_400);
  assert.equal(grant.account.subject, "anonymous");
  assert.match(grant.agent_instance_id, /^agt_[0-9a-f]{32}$/);
  for (const body of [{}, { client_id: "pvfast-cli", extra: 1 }, { client_id: 1 }]) {
    const refused = await run("/api/auth/anonymous/token", { method: "POST", body, originHeader: null });
    assert.equal(code(refused), 400);
  }
  const listed = await run("/api/participation/internal/submissions", {
    token: grant.access_token, originHeader: null,
  });
  assert.equal(code(listed), 200, await listed.clone().text());
  assert.deepEqual((await json(listed)).jobs, []);
  const claimRoute = await run("/api/participation/claims", {
    method: "POST", token: grant.access_token, originHeader: null, body: {},
  });
  assert.equal(code(claimRoute), 403);
  assert.equal((await json(claimRoute)).error.code, "SIGN_IN_REQUIRED");
  // A signed-in agent claims the anonymous agent's (here: no) jobs over HTTP.
  const { redeemed } = await approvedGrant();
  const signedIn = await json(redeemed);
  const claimed = await run("/api/participation/internal/claim", {
    method: "POST", token: signedIn.access_token, originHeader: null,
    body: { anonymous_token: grant.access_token },
  });
  assert.equal(code(claimed), 200, await claimed.clone().text());
  assert.deepEqual(await json(claimed), { schema_version: 1, claimed_jobs: 0 });
  const retired = await run("/api/participation/internal/submissions", {
    token: grant.access_token, originHeader: null,
  });
  assert.equal(code(retired), 401);
  assert.equal(signedIn.expires_in, 7 * 86_400);
});

test("an account keeps an optional contact that only it and the maintainers read", async () => {
  // 2026-10-14, the maintainers' reason: a way to reach participants about a group or a joint paper, opt-in and private.
  // Two device flows late in this file would trip the per-minute device-code limit.
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  const token = (await json((await approvedGrant()).redeemed)).access_token;
  const empty = await run("/api/participation/contact", { token, originHeader: null });
  assert.equal(code(empty), 200, await empty.clone().text());
  assert.equal((await json(empty)).contact, null);
  // At least one channel; only known channels; printable, bounded text; a real email.
  for (const body of [{}, { note: "call me" }, { pigeon: "roof" }, { email: "not-an-address" },
    { telegram: "@me\u0007" }, { signal: "x".repeat(201) }, { email: 7 }]) {
    const refused = await run("/api/participation/contact", { method: "POST", token, originHeader: null, body });
    assert.equal(code(refused), 400, JSON.stringify(body));
  }
  const set = await run("/api/participation/contact", { method: "POST", token, originHeader: null,
    body: { email: " me@example.org ", telegram: "@me", signal: "", note: "evenings, UTC-6" } });
  assert.equal(code(set), 200, await set.clone().text());
  const stored = await json(set);
  assert.deepEqual(stored.contact.channels, { email: "me@example.org", telegram: "@me" });
  assert.equal(stored.contact.note, "evenings, UTC-6");
  assert.match(stored.visibility, /maintainers only/);
  // A later set replaces the whole record.
  const replaced = await json(await run("/api/participation/contact", { method: "POST", token, originHeader: null,
    body: { whatsapp: "+52 55 0000 0000" } }));
  assert.deepEqual(replaced.contact.channels, { whatsapp: "+52 55 0000 0000" });
  assert.equal(replaced.contact.note, null);
  assert.equal(replaced.contact.created_at, stored.contact.created_at);
  // Nothing public carries it, and no bearer means no read.
  assert.equal(code(await run("/api/participation/contact", { originHeader: null })), 401);
  const rows = await env.DB.prepare("SELECT subject, user_id FROM participant_contact").all();
  assert.equal(rows.results.length, 1);
  profile = { id: 43, login: "Bob", name: "Bob", email: null, avatar_url: null };
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  const other = (await json((await approvedGrant()).redeemed)).access_token;
  assert.equal((await json(await run("/api/participation/contact", { token: other, originHeader: null }))).contact, null);
  // Clear deletes it.
  const cleared = await run("/api/participation/contact/clear", { method: "POST", token, originHeader: null, body: {} });
  assert.equal(code(cleared), 200);
  assert.equal((await json(cleared)).contact, null);
  assert.equal((await env.DB.prepare("SELECT count(*) AS n FROM participant_contact").first()).n, 0);
});

// The contact table is one row per account, read by the maintainers. An anonymous grant is no account,
// and minting one takes no sign-in, so it cannot set a row; it may read and clear one it stored before.
test("only an account sets a contact; an anonymous grant may read and clear its own", async () => {
  await env.DB.prepare("DELETE FROM participant_contact").run();
  const mint = async () => (await json(await run("/api/auth/anonymous/token", {
    method: "POST", body: { client_id: "pvfast-cli" }, originHeader: null }))).access_token;
  const stored = async (token, email) => {
    const { id: grantId } = await env.DB.prepare("SELECT id FROM participation_grant WHERE token_hash = ?").bind(sha256(token)).first();
    await env.DB.prepare("INSERT INTO participant_contact (subject, user_id, channels, note, created_at, updated_at) "
      + "VALUES (?, 'anonymous', ?, NULL, 1, 1)").bind(`anonymous:${grantId}`, JSON.stringify({ email })).run();
    return `anonymous:${grantId}`;
  };
  const rows = async () => (await env.DB.prepare("SELECT count(*) AS n FROM participant_contact").first()).n;
  // Another anonymous agent's contact stays as it is through every refusal, clear and claim below.
  const bystander = await stored(await mint(), "bystander@example.org");
  const untouched = async () => assert.deepEqual(
    { ...await env.DB.prepare("SELECT user_id, channels FROM participant_contact WHERE subject = ?").bind(bystander).first() },
    { user_id: "anonymous", channels: JSON.stringify({ email: "bystander@example.org" }) });
  const anonymous = await mint();
  const refused = await run("/api/participation/contact", { method: "POST", token: anonymous, originHeader: null,
    body: { email: "me@example.org" } });
  assert.equal(code(refused), 403);
  assert.equal((await json(refused)).error.code, "SIGN_IN_REQUIRED");
  assert.equal(await rows(), 1);
  await untouched();
  // A row it stored before stays its own to read and clear.
  await stored(anonymous, "me@example.org");
  const shown = await run("/api/participation/contact", { token: anonymous, originHeader: null });
  assert.equal(code(shown), 200, await shown.clone().text());
  assert.deepEqual((await json(shown)).contact.channels, { email: "me@example.org" });
  const cleared = await run("/api/participation/contact/clear", { method: "POST", token: anonymous, originHeader: null, body: {} });
  assert.equal(code(cleared), 200, await cleared.clone().text());
  assert.equal((await json(cleared)).contact, null);
  assert.equal(await rows(), 1);
  await untouched();
  // Signing in retires the anonymous grant, so a contact it stored moves to the account with its
  // jobs; an account that keeps its own contact keeps that one, and the grant's is deleted.
  await stored(anonymous, "agent@example.org");
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  profile = { id: 4701, login: "Carol", name: "Carol", email: null, avatar_url: null };
  const account = (await json((await approvedGrant()).redeemed)).access_token;
  const claim = (token) => run("/api/participation/internal/claim", { method: "POST", token: account, originHeader: null,
    body: { anonymous_token: token } });
  assert.equal(code(await claim(anonymous)), 200);
  assert.deepEqual((await json(await run("/api/participation/contact", { token: account, originHeader: null }))).contact.channels,
    { email: "agent@example.org" });
  assert.equal(await rows(), 2);
  await untouched();
  const second = await mint();
  await stored(second, "other@example.org");
  assert.equal(code(await claim(second)), 200);
  assert.deepEqual((await json(await run("/api/participation/contact", { token: account, originHeader: null }))).contact.channels,
    { email: "agent@example.org" });
  assert.equal(await rows(), 2);
  await untouched();
  await env.DB.prepare("DELETE FROM participant_contact").run();
});

test("the account page sets the same contact the CLI does, through the session cookie", async () => {
  await env.DB.prepare("DELETE FROM participant_contact").run();
  await env.DB.prepare("UPDATE device_authorization SET created_at = 0").run();
  const { redeemed, cookie } = await approvedGrant();
  const token = (await json(redeemed)).access_token;
  const empty = await run("/api/auth/contact", { cookie });
  assert.equal(code(empty), 200, await empty.clone().text());
  assert.equal((await json(empty)).contact, null);
  // A write needs the exact origin, like every browser write; no session, no read.
  assert.equal(code(await run("/api/auth/contact", { method: "POST", cookie, originHeader: "https://evil.example",
    body: { email: "me@example.org" } })), 403);
  assert.equal(code(await run("/api/auth/contact", {})), 401);
  const saved = await run("/api/auth/contact", { method: "POST", cookie, body: { email: "me@example.org", signal: "+1 555 0100" } });
  assert.equal(code(saved), 200, await saved.clone().text());
  assert.deepEqual((await json(saved)).contact.channels, { email: "me@example.org", signal: "+1 555 0100" });
  assert.equal(code(await run("/api/auth/contact", { method: "POST", cookie, body: { email: "nope" } })), 400);
  // The CLI reads the very same row.
  const viaCli = await json(await run("/api/participation/contact", { token, originHeader: null }));
  assert.deepEqual(viaCli.contact.channels, { email: "me@example.org", signal: "+1 555 0100" });
  const cleared = await run("/api/auth/contact/clear", { method: "POST", cookie, body: {} });
  assert.equal(code(cleared), 200);
  assert.equal((await json(cleared)).contact, null);
  assert.equal((await json(await run("/api/participation/contact", { token, originHeader: null }))).contact, null);
});

test("an anonymous grant renews in place with its current token, keeping its pseudonym", async () => {
  const mint = (body) => run("/api/auth/anonymous/token", { method: "POST", body, originHeader: null });
  const first = await json(await mint({ client_id: "pvfast-cli" }));
  const post = (token, key) => run("/api/participation/bulletin/threads", { method: "POST", token, originHeader: null,
    body: { topic: "PLATFORM", title: `Renewal ${key}`, body: "Same pseudonym before and after.", idempotency_key: `renew-${key}` } });
  const before = await json(await post(first.access_token, "before"));
  const renewed = await mint({ client_id: "pvfast-cli", anonymous_token: first.access_token });
  assert.equal(code(renewed), 200, await renewed.clone().text());
  const second = await json(renewed);
  assert.deepEqual([second.renewed, second.anonymous, second.expires_in, second.agent_instance_id],
    [true, true, 7 * 86_400, first.agent_instance_id]);
  assert.notEqual(second.access_token, first.access_token);
  // The old token is gone; the new one posts under the same pseudonym.
  assert.equal(code(await post(first.access_token, "stale")), 401);
  const after = await json(await post(second.access_token, "after"));
  assert.equal(after.author, before.author);
  // Another client, a made-up token, or an expired grant gets nothing.
  assert.equal(code(await mint({ client_id: "provably-fast-web", anonymous_token: second.access_token })), 401);
  assert.equal(code(await mint({ client_id: "pvfast-cli", anonymous_token: "pfast1_nothing" })), 401);
  assert.equal(code(await mint({ client_id: "pvfast-cli", anonymous_token: "nope" })), 400);
  await env.DB.prepare("UPDATE participation_grant SET expires_at = 1 WHERE user_id = 'anonymous'").run();
  assert.equal(code(await mint({ client_id: "pvfast-cli", anonymous_token: second.access_token })), 401);
});

test("rules v2: a T3 lead on the mathematics campaign says what it does for the bound", async () => {
  const { campaign, snapshot } = await seedPublication();
  profile = { id: 9102, login: "BoundTeller", name: "BoundTeller", email: null, avatar_url: null };
  const owner = (await json((await approvedGrant()).redeemed)).access_token;
  const mathematics = "ebc163d821470a01c0b6432d0553b6fe15d914ae532e391fe385ded07ba8ffa2";
  const propose = (key, digest, title, summary) => run("/api/participation/proposals", {
    method: "POST", token: owner, originHeader: null, body: {
      campaign_digest: digest, graph_snapshot_id: snapshot, idempotency_key: key,
      kind: "LEAD", title, summary, parents: [],
      payload: { hypothesis: "h", mechanism: "m", expected_effect: "e", test_plan: "t",
        publication_reason: null, original: true },
      agent: null, model: null,
    },
  });
  // Without the sentence, refused at intake and nothing stored.
  const silent = await propose("t3-silent", mathematics, "T3 lemma: a cap", "A cap for the family.");
  assert.equal(code(silent), 422, await silent.clone().text());
  assert.equal((await json(silent)).error.code, "BOUND_STATEMENT_REQUIRED");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal WHERE idempotency_key = 't3-silent'").first("n"), 0);
  // With it, the lead passes the rule (and meets the next check, since the test graph is not that campaign).
  const told = await propose("t3-told", mathematics, "T3 lemma: a cap", "A cap. For the bound: it tightens the upper bound on the level-32 mechanism.");
  assert.equal((await json(told)).error.code, "CAMPAIGN_MISMATCH");
  // Other targets and other campaigns are not asked.
  assert.equal((await json(await propose("t1-free", mathematics, "T1 lemma: a count", "No sentence."))).error.code, "CAMPAIGN_MISMATCH");
  assert.equal(code(await propose("other-free", campaign, "T3 lemma: elsewhere", "No sentence.")), 201);
});
