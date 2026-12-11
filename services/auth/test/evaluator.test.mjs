import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { readdir, readFile } from "node:fs/promises";
import worker from "../src/worker.ts";
import { ownedSubmissions, publicResearchResults } from "../src/participation.ts";
import { FROZEN_RESULT_POLICY, FROZEN_MEASUREMENT_POLICY_DIGEST, FROZEN_RESULT_POLICIES, validateResultContent } from "../src/result-content.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { defaultGraphCampaign } from "./leads.mjs";

const origin = "http://127.0.0.1:8996";
const evaluatorToken = "fixture-evaluator-secret-0000000000000000";
const maintainerToken = "fixture-maintainer-secret-0000000000000000";
const campaign = "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f";
const database = new LocalD1Database();
let env;
let readinessDigest;
let deploymentDigest;

const digest = (value) => createHash("sha256").update(value).digest("hex");
const code = (response) => response.status;
const json = (response) => response.clone().json();

const commandManifest = { commands: ["cargo test", "cargo bench"] };
const hostFacts = { cpu_model: "fixture", logical_cpu_count: 16, system: "Linux" };
const canonical = (value) => {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
};

const readinessBody = (ttlSeconds = 600) => ({
  campaign_id: "stwo-simd-kernel-linux-x86-v1", campaign_digest: campaign,
  policy_version: "reviewed-fast-path-v1",
  upstream_repository: "https://github.com/starkware-libs/proving.git",
  upstream_commit: "d".repeat(40), upstream_tree: "e".repeat(40),
  toolchain: "nightly-2026-01-15", edit_policy_digest: digest("edit-policy"),
  command_manifest: commandManifest, command_manifest_digest: digest(`${canonical(commandManifest)}\n`),
  runner_commit: "a".repeat(40),
  runner_tree: "b".repeat(40), runner_source_digest: digest("runner-source"),
  runner_binary_digest: digest("runner-binary"),
  host_facts: hostFacts, host_facts_digest: digest(`${canonical(hostFacts)}\n`),
  activation_decision_digest: digest("activation"),
  ttl_seconds: ttlSeconds,
});

function request(path, { method = "GET", body, token = evaluatorToken, originHeader } = {}) {
  return new Request(`${origin}${path}`, {
    method,
    headers: {
      ...(token === null ? {} : { "X-Evaluator-Token": token }),
      ...(originHeader === undefined ? {} : { Origin: originHeader }),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

const terminalStates = new Set([
  "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED",
]);

const run = (path, options = {}) => {
  const normalized = { ...options };
  if (path === "/api/evaluator/claim" && normalized.body) {
    normalized.body = { ...normalized.body, readiness_digest: readinessDigest };
  }
  if (path === "/api/evaluator/transition" && normalized.body
      && terminalStates.has(normalized.body.new_state)
      && normalized.body.private_record === undefined) {
    const marker = `${normalized.body.job_id}-${normalized.body.fence}-` +
      `${normalized.body.expected_state_version}-${normalized.body.new_state}`;
    normalized.body = { ...normalized.body, private_record: {
      name: "attempt.tar.zst", media_type: "application/zstd", byte_length: 512,
      digest: digest(marker), storage_reference: `sha256/${digest(marker)}`,
      retain_until: Date.now() + 2_592_060_000,
    } };
  }
  return worker.fetch(request(path, normalized), env);
};

before(async () => {
  env = {
    DB: database,
    AUTH_ENV: "development",
    AUTH_ORIGIN: origin,
    BETTER_AUTH_SECRET: "test-only-not-a-real-secret-000000000000000",
    ACTOR_LABEL_KEY: "0123456789abcdef".repeat(4),
    GITHUB_CLIENT_ID: "fixture-client",
    GITHUB_CLIENT_SECRET: "fixture-secret",
    PARTICIPATION_PUBLISH_SECRET: maintainerToken,
    EVALUATOR_API_SECRET: evaluatorToken,
    ASSETS: { fetch: async () => new Response("not used") },
  };
  const names = (await readdir(new URL("../migrations/", import.meta.url)))
    .filter((name) => name.endsWith(".sql")).sort();
  for (const name of names) {
    const sql = await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8");
    await env.DB.exec(sql.split("\n").filter((line) =>
      !line.trimStart().startsWith("--")).join(" "));
  }
  await defaultGraphCampaign(env.DB, campaign);
  const readiness = await worker.fetch(request("/api/evaluator/readiness", {
    method: "POST", body: readinessBody(),
  }), env);
  assert.equal(code(readiness), 200, await readiness.clone().text());
  const registered = await json(readiness);
  readinessDigest = registered.readiness_digest;
  deploymentDigest = registered.deployment_digest;
});

after(() => database.close());

// The readiness producer hashes the Stwo challenge's runner scripts, under research/discovery/scripts/.
// The public repository holds those back, so there the test skips with this reason.
const NO_LAB_SCRIPTS = existsSync(fileURLToPath(new URL("../../../research/discovery/scripts/", import.meta.url)))
  ? false : "research/discovery/scripts/ is not in this checkout (the public repository holds those scripts back)";

test("actual Python readiness producer matches Worker hashing without mutating the frozen campaign", { skip: NO_LAB_SCRIPTS }, async () => {
  const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
  const produced = JSON.parse(execFileSync("python3", ["-I", "-S", "-c", `
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root))
from pvfast_lab.core import canonical_json_bytes, sha256_bytes
from pvfast_lab.evaluator_dispatcher import _readiness_command_manifest
campaign = json.loads((root / "campaigns/stwo-simd-kernel-linux-x86-v1/campaign.json").read_bytes())
before = canonical_json_bytes(campaign)
normalized = _readiness_command_manifest(campaign, root)
legacy = dict(normalized, oracle_protocol=campaign["oracle_protocol"])
host = campaign["measurement"]["host_policy"]
print(json.dumps({"normalized": normalized, "legacy": legacy,
    "normalized_digest": sha256_bytes(canonical_json_bytes(normalized)),
    "legacy_digest": sha256_bytes(canonical_json_bytes(legacy)),
    "host": host, "host_digest": sha256_bytes(canonical_json_bytes(host)),
    "unchanged": before == canonical_json_bytes(campaign),
    "campaign_digest": sha256_bytes(before)}))
`, labRoot], { encoding: "utf8", timeout: 30_000 }));
  assert.equal(produced.unchanged, true);
  assert.equal(produced.campaign_digest, campaign);
  assert.notEqual(produced.legacy_digest, produced.normalized_digest);
  const beforeCount = await database.prepare("SELECT COUNT(*) AS n FROM evaluator_readiness").first("n");
  const body = { ...readinessBody(), host_facts: produced.host,
    host_facts_digest: produced.host_digest };
  const legacy = await run("/api/evaluator/readiness", { method: "POST", body: {
    ...body, command_manifest: produced.legacy, command_manifest_digest: produced.legacy_digest,
  } });
  assert.equal(legacy.status, 400);
  assert.equal((await json(legacy)).error.code, "REQUEST_INVALID");
  assert.equal(await database.prepare("SELECT COUNT(*) AS n FROM evaluator_readiness").first("n"), beforeCount);
  const normalized = await run("/api/evaluator/readiness", { method: "POST", body: {
    ...body, command_manifest: produced.normalized, command_manifest_digest: produced.normalized_digest,
  } });
  assert.equal(normalized.status, 200, await normalized.clone().text());
  assert.equal(await database.prepare("SELECT COUNT(*) AS n FROM evaluator_readiness").first("n"), beforeCount + 1);
});

async function seedAdmitted(suffix, ownerSuffix = suffix, consentSnapshot = {}) {
  const now = Date.now();
  const userId = `evaluator-user-${ownerSuffix}`;
  const submissionId = `evaluator-submission-${suffix}`;
  const jobId = `evaluator-job-${suffix}`;
  const patch = Buffer.from(`diff --git a/ifft.rs b/ifft.rs\n+${suffix}\n`);
  await env.DB.batch([
    env.DB.prepare(
      'INSERT OR IGNORE INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
      "VALUES (?, 'Evaluator', ?, 1, ?, ?)",
    ).bind(userId, `${ownerSuffix}@example.test`, now, now),
    env.DB.prepare(
      "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, " +
      "campaign_digest, idempotency_key, request_digest, identity_digest_version, " +
      "patch_digest, patch_bytes, patch_size, changed_paths, parents, consent_snapshot, " +
      "preflight_receipt, preflight_receipt_digest, state, execution, created_at, updated_at) " +
      "VALUES (?, ?, '71', ?, 'pvfast-cli', ?, ?, ?, 2, ?, ?, ?, ?, '[]', ?, '{}', ?, " +
      "'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
    ).bind(submissionId, userId, `grant-${suffix}`, campaign, `key-${suffix}`,
      digest(`request-${suffix}`), digest(patch), patch, patch.length,
      JSON.stringify(["crates/stwo/src/prover/backend/simd/fft/ifft.rs"]),
      JSON.stringify(consentSnapshot), digest(`preflight-${suffix}`), now, now),
    env.DB.prepare(
      "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, campaign_digest, " +
      "policy_version, state, state_version, priority_class, attempt_number, fence, deadline_at, " +
      "retry_count, max_retries, created_at, updated_at) VALUES (?, ?, ?, " +
      "'stwo-simd-kernel-linux-x86-v1', ?, 'reviewed-fast-path-v1', " +
      "'MANUAL_REVIEW_REQUIRED', 1, 'STANDARD', 0, 0, ?, 0, 2, ?, ?)",
    ).bind(jobId, submissionId, userId, campaign, now + 86_400_000, now, now),
    env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
      "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
      "VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, " +
      "'REVIEW_REQUIRED', 0, ?, ?)",
    ).bind(jobId, digest(`actor-${suffix}`), digest(`input-${suffix}`), now),
  ]);
  const admitted = await worker.fetch(new Request(
    `${origin}/api/participation/admin/evaluation-decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
      body: JSON.stringify({ submission_id: submissionId, admit: true }),
    }), env);
  assert.equal(code(admitted), 200, await admitted.clone().text());
  assert.equal((await json(admitted)).state, "ADMISSION_RECORDED");
  return { jobId, submissionId, patch };
}

async function seedQueued(suffix, ownerSuffix = suffix, consentSnapshot = {}) {
  const seeded = await seedAdmitted(suffix, ownerSuffix, consentSnapshot);
  const queued = await worker.fetch(new Request(
    `${origin}/api/participation/admin/evaluation-queue`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
      body: JSON.stringify({ submission_id: seeded.submissionId,
        readiness_digest: readinessDigest }),
    }), env);
  assert.equal(code(queued), 200, await queued.clone().text());
  return seeded;
}

test("evaluator routes fail closed without the dedicated principal", async () => {
  const missing = await worker.fetch(request("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 }, token: null,
  }), { ...env, EVALUATOR_API_SECRET: undefined });
  assert.equal(code(missing), 404);
  assert.equal((await json(missing)).error.code, "NOT_FOUND");

  const wrong = await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 }, token: "participant-bearer-token",
  });
  assert.equal(code(wrong), 401);
  assert.equal((await json(wrong)).error.code, "AUTHENTICATION_REQUIRED");

  const browser = await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 }, originHeader: origin,
  });
  assert.equal(code(browser), 403);
  assert.equal((await json(browser)).error.code, "ORIGIN_FORBIDDEN");
});

test("queueing fails closed without fresh matching evaluator readiness", async () => {
  const seeded = await seedAdmitted(`not-ready-${crypto.randomUUID()}`);
  const direct = env.DB.prepare(
    "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
    "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
    "VALUES (?, 3, 'ADMISSION_RECORDED', 'QUEUED', 'MAINTAINER', ?, 0, " +
    "'QUEUED_AFTER_REVIEW', 0, ?, ?)",
  ).bind(seeded.jobId, digest("maintainer"), digest("queue"), Date.now());
  await assert.rejects(direct.run(), /queue transition requires evaluator readiness/);

  const response = await worker.fetch(new Request(
    `${origin}/api/participation/admin/evaluation-queue`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
      body: JSON.stringify({ submission_id: seeded.submissionId,
        readiness_digest: "f".repeat(64) }),
    }), env);
  assert.equal(code(response), 503);
  assert.equal((await json(response)).error.code, "EVALUATOR_NOT_READY");
  assert.equal(await env.DB.prepare(
    "SELECT state FROM evaluation_job WHERE id = ?",
  ).bind(seeded.jobId).first("state"), "ADMISSION_RECORDED");

  const race = await seedAdmitted(`expired-race-${crypto.randomUUID()}`);
  const realNow = Date.now;
  const databaseNow = realNow();
  const expiredDigest = digest(`expired-readiness-${race.jobId}`);
  await env.DB.prepare(
    "INSERT INTO evaluator_readiness SELECT ?, deployment_digest, evaluator_digest, " +
    "campaign_id, campaign_digest, policy_version, upstream_repository, upstream_commit, " +
    "upstream_tree, toolchain, edit_policy_digest, command_manifest_digest, " +
    "command_manifest_json, runner_commit, runner_tree, runner_source_digest, " +
    "runner_binary_digest, " +
    "host_facts_digest, host_facts_json, activation_decision_digest, ?, ? " +
    "FROM evaluator_readiness WHERE digest = ?",
  ).bind(expiredDigest, databaseNow - 2_000, databaseNow - 1_000, readinessDigest).run();
  Date.now = () => databaseNow - 3_000;
  try {
    const expired = await worker.fetch(new Request(
      `${origin}/api/participation/admin/evaluation-queue`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
        body: JSON.stringify({ submission_id: race.submissionId,
          readiness_digest: expiredDigest }),
      }), env);
    assert.equal(code(expired), 503);
    assert.equal((await json(expired)).error.code, "EVALUATOR_NOT_READY");
  } finally {
    Date.now = realNow;
  }
  assert.equal(await env.DB.prepare(
    "SELECT state FROM evaluation_job WHERE id = ?",
  ).bind(race.jobId).first("state"), "ADMISSION_RECORDED");
});

test("queued work survives readiness expiry only for the same deployment", async () => {
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    const seeded = await seedQueued(`readiness-renewal-${crypto.randomUUID()}`);
    now += 600_001;
    const renewedResponse = await worker.fetch(request("/api/evaluator/readiness", {
      method: "POST", body: readinessBody(),
    }), env);
    assert.equal(code(renewedResponse), 200, await renewedResponse.clone().text());
    const renewed = await json(renewedResponse);
    assert.equal(renewed.deployment_digest, deploymentDigest);
    assert.notEqual(renewed.readiness_digest, readinessDigest);
    const replacementRunner = await json(await worker.fetch(request("/api/evaluator/readiness", {
      method: "POST", body: { ...readinessBody(),
        runner_binary_digest: digest("different-runner-binary") },
    }), env));
    assert.notEqual(replacementRunner.deployment_digest, deploymentDigest);
    readinessDigest = renewed.readiness_digest;
    const leaseResponse = await run("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 60 },
    });
    assert.equal(code(leaseResponse), 200, await leaseResponse.clone().text());
    const lease = await json(leaseResponse);
    assert.equal(lease.job_id, seeded.jobId);
    assert.equal(lease.readiness_digest, readinessDigest);
    const stopped = await run("/api/evaluator/transition", {
      method: "POST", body: { job_id: lease.job_id, fence: lease.fence,
        expected_state_version: lease.state_version, new_state: "REJECTED",
        reason_code: "READINESS_RENEWAL_TEST", input_digest: digest("renewal-test") },
    });
    assert.equal(code(stopped), 200, await stopped.clone().text());
  } finally {
    Date.now = realNow;
  }
});

test("one evaluator claim is fenced, replayable, and limited to its assigned patch", async () => {
  const seeded = await seedQueued(`claim-${crypto.randomUUID()}`);
  const claimed = await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 },
  });
  assert.equal(code(claimed), 200, await claimed.clone().text());
  const lease = await json(claimed);
  assert.equal(lease.job_id, seeded.jobId);
  assert.equal(lease.state, "BUILDING");
  assert.equal(lease.attempt_number, 1);
  assert.equal(lease.fence, 1);
  assert.equal(lease.idempotent_replay, false);
  assert.equal(lease.readiness_digest, readinessDigest);
  assert.match(lease.provenance_digest, /^[0-9a-f]{64}$/);
  const attempt = await env.DB.prepare(
    "SELECT submission_id, patch_digest, readiness_digest, provenance_digest, " +
    "command_manifest_json, host_facts_json, runner_binary_digest " +
    "FROM evaluation_attempt WHERE job_id = ? AND attempt_number = 1",
  ).bind(seeded.jobId).first();
  assert.deepEqual({ ...attempt }, {
    submission_id: seeded.submissionId, patch_digest: digest(seeded.patch),
    readiness_digest: readinessDigest, provenance_digest: lease.provenance_digest,
    command_manifest_json: canonical(commandManifest), host_facts_json: canonical(hostFacts),
    runner_binary_digest: digest("runner-binary"),
  });
  await assert.rejects(env.DB.prepare(
    "UPDATE evaluation_attempt SET patch_digest = ? WHERE job_id = ? AND attempt_number = 1",
  ).bind("f".repeat(64), seeded.jobId).run(), /append only/);

  const replay = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 },
  }));
  assert.equal(replay.job_id, lease.job_id);
  assert.equal(replay.fence, lease.fence);
  assert.equal(replay.idempotent_replay, true);

  const assigned = await run(`/api/evaluator/jobs/${seeded.jobId}/submission`);
  assert.equal(code(assigned), 200, await assigned.clone().text());
  const payload = await json(assigned);
  assert.equal(Buffer.from(payload.submission.patch_base64, "base64").compare(seeded.patch), 0);
  assert.equal(payload.submission.patch_digest, digest(seeded.patch));
  assert.equal(payload.job.fence, 1);
  assert.equal("user_id" in JSON.parse(JSON.stringify(payload)), false);

  const status = await run(`/api/evaluator/jobs/${seeded.jobId}/status`);
  assert.equal(code(status), 200);
  assert.equal((await json(status)).job_id, seeded.jobId);
  const otherToken = "fixture-other-evaluator-secret-000000000000000";
  const hidden = await worker.fetch(request(`/api/evaluator/jobs/${seeded.jobId}/status`, {
    token: otherToken,
  }), { ...env, EVALUATOR_API_SECRET: otherToken });
  assert.equal(code(hidden), 404);
  assert.equal((await json(hidden)).error.code, "NOT_FOUND");

  const unrelated = await run("/api/evaluator/jobs/not-assigned/submission");
  assert.equal(code(unrelated), 404);
  assert.equal((await json(unrelated)).error.code, "NOT_FOUND");

  const before = lease.lease_expires_at;
  const renewed = await json(await run("/api/evaluator/renew", {
    method: "POST", body: { job_id: seeded.jobId, fence: 1, lease_seconds: 60 },
  }));
  assert.equal(renewed.renewed, true);
  assert.ok(renewed.lease_expires_at >= before);

  const renewalNow = Date.now();
  for (let index = 0; index < 20; index += 1) {
    const rapid = await json(await run("/api/evaluator/renew", {
      method: "POST", body: { job_id: seeded.jobId, fence: 1, lease_seconds: 300 },
    }));
    assert.ok(rapid.lease_expires_at <= Date.now() + 300_000);
  }
  const finalLease = await env.DB.prepare(
    "SELECT lease_expires_at FROM evaluation_job WHERE id = ?",
  ).bind(seeded.jobId).first("lease_expires_at");
  assert.ok(finalLease <= renewalNow + 300_500);

  const stale = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: 2,
      expected_state_version: lease.state_version, new_state: "CHECKING",
      reason_code: "BUILD_COMPLETE", input_digest: digest("build") },
  });
  assert.equal(code(stale), 409);
  assert.equal((await json(stale)).error.code, "LEASE_OR_STATE_MISMATCH");

  const stopped = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: 1,
      expected_state_version: lease.state_version, new_state: "INFRASTRUCTURE_FAILED",
      reason_code: "TEST_CLEANUP", input_digest: digest("test-cleanup") },
  });
  assert.equal(code(stopped), 200, await stopped.clone().text());
});

test("concurrent claims cannot give one evaluator two active jobs", async () => {
  const prefix = `race-${crypto.randomUUID()}`;
  await seedQueued(`${prefix}-a`);
  await seedQueued(`${prefix}-b`);
  const responses = await Promise.all([
    run("/api/evaluator/claim", { method: "POST", body: { lease_seconds: 60 } }),
    run("/api/evaluator/claim", { method: "POST", body: { lease_seconds: 60 } }),
  ]);
  assert.equal(responses.every((response) => [200, 409].includes(code(response))), true);
  const successful = await Promise.all(responses.filter((response) => code(response) === 200)
    .map((response) => json(response)));
  assert.equal(successful.length >= 1, true);
  assert.equal(new Set(successful.map((value) => value.job_id)).size, 1);
  const active = await env.DB.prepare(
    "SELECT id, state FROM evaluation_job WHERE lease_owner_digest IS NOT NULL",
  ).all();
  assert.equal(active.results.length, 1);
  const lease = successful[0];
  const stopped = await run("/api/evaluator/transition", {
    method: "POST", body: {
      job_id: lease.job_id, fence: lease.fence,
      expected_state_version: lease.state_version, new_state: "REJECTED",
      reason_code: "RACE_TEST_COMPLETE", input_digest: digest("race-test-complete"),
    },
  });
  assert.equal(code(stopped), 200, await stopped.clone().text());
  const remaining = await env.DB.prepare(
    "SELECT id FROM evaluation_job WHERE state = 'QUEUED' AND id LIKE ?",
  ).bind(`evaluator-job-${prefix}-%`).first("id");
  assert.notEqual(remaining, null);
  const cleanup = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 },
  }));
  await run("/api/evaluator/transition", { method: "POST", body: {
    job_id: cleanup.job_id, fence: cleanup.fence,
    expected_state_version: cleanup.state_version, new_state: "REJECTED",
    reason_code: "RACE_TEST_CLEANUP", input_digest: digest("race-test-cleanup"),
  } });
});

test("claims are FIFO within an account and round-robin across accounts", async () => {
  const prefix = `fair-${crypto.randomUUID()}`;
  const first = await seedQueued(`${prefix}-a1`, `${prefix}-a`);
  const second = await seedQueued(`${prefix}-a2`, `${prefix}-a`);
  const other = await seedQueued(`${prefix}-b1`, `${prefix}-b`);
  const expected = [first.jobId, other.jobId, second.jobId];
  for (const jobId of expected) {
    const lease = await json(await run("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 60 },
    }));
    assert.equal(lease.job_id, jobId);
    const stopped = await run("/api/evaluator/transition", {
      method: "POST", body: {
        job_id: lease.job_id, fence: lease.fence,
        expected_state_version: lease.state_version, new_state: "REJECTED",
        reason_code: "FAIRNESS_TEST_COMPLETE", input_digest: digest(`fair-${jobId}`),
      },
    });
    assert.equal(code(stopped), 200, await stopped.clone().text());
  }
});

test("three owners with two queued jobs each receive serial round-robin leases", async () => {
  const prefix = `three-owner-fair-${crypto.randomUUID()}`;
  const owners = ["a", "b", "c"];
  const queued = new Map();
  for (const owner of owners) {
    for (let index = 1; index <= 2; index += 1) {
      const seeded = await seedQueued(`${prefix}-${owner}${index}`, `${prefix}-${owner}`);
      queued.set(`${owner}${index}`, seeded.jobId);
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
  }

  for (const label of ["a1", "b1", "c1", "a2", "b2", "c2"]) {
    const lease = await json(await run("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 60 },
    }));
    assert.equal(lease.job_id, queued.get(label));
    const secondClaim = await json(await run("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 60 },
    }));
    assert.equal(secondClaim.job_id, lease.job_id);
    assert.equal(secondClaim.fence, lease.fence);
    const terminal = await run("/api/evaluator/transition", {
      method: "POST", body: {
        job_id: lease.job_id, fence: lease.fence,
        expected_state_version: lease.state_version, new_state: "REJECTED",
        reason_code: "FAIRNESS_FIXTURE_COMPLETE", input_digest: digest(`fair-${lease.job_id}`),
      },
    });
    assert.equal(code(terminal), 200, await terminal.clone().text());
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
});

test("the active lease owns transitions and a retained terminal result", async () => {
  const seeded = await seedQueued(`result-${crypto.randomUUID()}`);
  let state = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 300 },
  }));
  for (const [next, reason] of [["CHECKING", "BUILD_COMPLETE"],
    ["MEASURING", "ORACLE_PASSED"]]) {
    const response = await run("/api/evaluator/transition", {
      method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
        expected_state_version: state.state_version, new_state: next,
        reason_code: reason, input_digest: digest(`${seeded.jobId}-${next}`) },
    });
    assert.equal(code(response), 200, await response.clone().text());
    state = await json(response);
  }
  const missingPrivateRecord = await worker.fetch(request("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
      expected_state_version: state.state_version, new_state: "VALID_NOT_FASTER",
      reason_code: "BELOW_SPEEDUP_FLOOR", input_digest: digest("missing-private"),
      result: { name: "result.json", media_type: "application/json", byte_length: 512,
        digest: digest("missing-private-result"), storage_class: "PUBLIC_SANITIZED",
        signature_reference: null } },
  }), env);
  assert.equal(code(missingPrivateRecord), 400);
  assert.equal((await json(missingPrivateRecord)).error.code, "REQUEST_INVALID");
  const inventedSignature = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
      expected_state_version: state.state_version, new_state: "VALID_NOT_FASTER",
      reason_code: "BELOW_SPEEDUP_FLOOR", input_digest: digest("invented-signature"),
      result: { name: "result.json", media_type: "application/json", byte_length: 512,
        digest: digest("invented-signature-result"), storage_class: "PUBLIC_SANITIZED",
        signature_reference: "evidence/result.json.sig" } },
  });
  assert.equal(code(inventedSignature), 400);
  assert.equal((await json(inventedSignature)).error.code, "REQUEST_INVALID");
  const resultDigest = digest(`result-${seeded.jobId}`);
  const terminal = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
      expected_state_version: state.state_version, new_state: "VALID_NOT_FASTER",
      reason_code: "BELOW_SPEEDUP_FLOOR", input_digest: digest("measurement"),
      result: { name: "result.json", media_type: "application/json", byte_length: 512,
        digest: resultDigest, storage_class: "PUBLIC_SANITIZED",
        signature_reference: null } },
  });
  assert.equal(code(terminal), 200, await terminal.clone().text());
  const completed = await json(terminal);
  assert.equal(completed.terminal, true);
  assert.equal(completed.result_digest, resultDigest);

  const job = await env.DB.prepare(
    "SELECT state, result_digest, lease_owner_digest, lease_expires_at FROM evaluation_job WHERE id = ?",
  ).bind(seeded.jobId).first();
  assert.deepEqual({ ...job }, { state: "VALID_NOT_FASTER", result_digest: resultDigest,
    lease_owner_digest: null, lease_expires_at: null });
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_artifact WHERE job_id = ? AND digest = ?",
  ).bind(seeded.jobId, resultDigest).first("n"), 1);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_private_record WHERE job_id = ?",
  ).bind(seeded.jobId).first("n"), 1);
  const privateRecord = await env.DB.prepare(
    "SELECT created_at, retain_until FROM evaluation_private_record WHERE job_id = ?",
  ).bind(seeded.jobId).first();
  assert.ok(privateRecord.retain_until >= privateRecord.created_at + 2_592_000_000);
  const terminalStatus = await json(await run(`/api/evaluator/jobs/${seeded.jobId}/status`));
  assert.equal(terminalStatus.transition_request_digest, completed.transition_request_digest);

  const staleCommit = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: completed.fence,
      expected_state_version: completed.state_version, new_state: "REJECTED",
      reason_code: "STALE", input_digest: digest("stale") },
  });
  assert.equal(code(staleCommit), 409);
  const serialized = JSON.stringify(await env.DB.prepare(
    "SELECT state, terminal_reason_code FROM evaluation_job WHERE id = ?",
  ).bind(seeded.jobId).first());
  assert.equal(serialized.includes("PROMOTED"), false);
});

test("staged v4 result policy is pinned to the corrected campaign", async () => {
  const v4Campaign = JSON.parse(await readFile(new URL(
    "../../../research/discovery/campaigns/stwo-simd-kernel-linux-x86-v4/campaign.json", import.meta.url), "utf8"));
  const frozen = FROZEN_RESULT_POLICIES["stwo-simd-kernel-linux-x86-v4"];
  assert.equal(frozen.measurementPolicyDigest, digest(`${canonical(v4Campaign.measurement)}\n`));
  assert.equal(frozen.metric, "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log22");
  assert.deepEqual([...frozen.operations], v4Campaign.oracle_protocol.operations);
  assert.deepEqual({ ...frozen.perOperationMinimumSpeedup }, v4Campaign.measurement.per_operation_minimum_speedup);
  assert.equal(frozen.oracleProtocolDigest, digest(`${canonical(v4Campaign.oracle_protocol)}\n`));
  assert.equal(FROZEN_RESULT_POLICIES["stwo-simd-kernel-linux-x86-v3"], undefined);
});

test("staged v5 result policy preserves v4 scoring under the new runner identity", async () => {
  const v5Campaign = JSON.parse(await readFile(new URL(
    "../../../research/discovery/campaigns/stwo-simd-kernel-linux-x86-v5/campaign.json", import.meta.url), "utf8"));
  const frozen = FROZEN_RESULT_POLICIES["stwo-simd-kernel-linux-x86-v5"];
  assert.equal(frozen.measurementPolicyDigest, digest(`${canonical(v5Campaign.measurement)}\n`));
  assert.equal(frozen.metric, "oracle-worker:pinned-warm-preloaded-execution-ifft-plus-fft-log22");
  assert.deepEqual([...frozen.operations], v5Campaign.oracle_protocol.operations);
  assert.deepEqual({ ...frozen.perOperationMinimumSpeedup }, v5Campaign.measurement.per_operation_minimum_speedup);
  assert.equal(frozen.oracleProtocolDigest, digest(`${canonical(v5Campaign.oracle_protocol)}\n`));
});

test("paired v2 result content recomputes both operations and applies their floors", async () => {
  const v2Campaign = JSON.parse(await readFile(new URL(
    "../../../research/discovery/campaigns/stwo-simd-kernel-linux-x86-v2/campaign.json", import.meta.url), "utf8"));
  const frozen = FROZEN_RESULT_POLICIES["stwo-simd-kernel-linux-x86-v2"];
  assert.equal(frozen.measurementPolicyDigest, digest(`${canonical(v2Campaign.measurement)}\n`));
  assert.deepEqual([...frozen.operations], v2Campaign.oracle_protocol.operations);
  assert.deepEqual({ ...frozen.perOperationMinimumSpeedup }, v2Campaign.measurement.per_operation_minimum_speedup);
  assert.equal(frozen.oracleProtocolDigest, digest(`${canonical(v2Campaign.oracle_protocol)}\n`));
  const v2Digest = digest(`${canonical(v2Campaign)}\n`);
  const patch = "paired-fixture-patch";
  const manifest = { ...commandManifest, measurement: v2Campaign.measurement,
    oracle_protocol: v2Campaign.oracle_protocol,
    oracle_runner_source_digest: digest("oracle-closure-not-dispatcher-closure") };
  const attempt = { patch_digest: digest(patch), upstream_repository: readinessBody().upstream_repository,
    upstream_commit: readinessBody().upstream_commit, upstream_tree: readinessBody().upstream_tree,
    activation_decision_digest: readinessBody().activation_decision_digest,
    command_manifest_json: canonical(manifest),
    changed_paths: JSON.stringify(["crates/stwo/src/prover/backend/simd/m31.rs"]) };
  const mockedEnv = { ...env, DB: { prepare() { return { bind() { return { async first() { return attempt; } }; } }; } } };
  const job = { id: "job-v2", submission_id: "submission-v2", campaign_id: "stwo-simd-kernel-linux-x86-v2",
    campaign_digest: v2Digest, attempt_number: 0, fence: 0 };
  // Per-operation series with the mirrored-block shape the core retains.
  const series = (baseline, ratio) => {
    const candidate = baseline.map((value) => value / ratio);
    const median = (values) => { const s = [...values].sort((a, b) => a - b); return (s[3] + s[4]) / 2; };
    const mad = (values) => { const m = median(values); return median(values.map((v) => Math.abs(v - m))) / m; };
    const detail = [0, 1, 2, 3].map((block) => {
      const left = median.length ? (baseline[block * 2] + baseline[block * 2 + 1]) / 2 : 0;
      const right = (candidate[block * 2] + candidate[block * 2 + 1]) / 2;
      return { block, baseline_median: left, candidate_median: right, ratio: right / left };
    });
    const geomean = detail.reduce((p, d) => p * d.ratio, 1) ** 0.25;
    return { baseline_samples: baseline, candidate_samples: candidate,
      baseline_median: median(baseline), candidate_median: median(candidate),
      baseline_relative_mad: mad(baseline), candidate_relative_mad: mad(candidate),
      stable: true, speedup: 1 / geomean, cross_block_detail: detail,
      cross_block_agreement: Math.max(...detail.map((d) => Math.abs(d.ratio / geomean - 1))) };
  };
  const combine = (ifft, fft) => {
    const sum = (a, b) => a.map((v, i) => v + b[i]);
    const combined = series(sum(ifft.baseline_samples, fft.baseline_samples), 1);
    combined.candidate_samples = sum(ifft.candidate_samples, fft.candidate_samples);
    const rebuilt = series(combined.baseline_samples, 1);
    const withCandidate = { ...rebuilt, candidate_samples: combined.candidate_samples };
    // Recompute the combined statistics from the summed candidate samples.
    const median = (values) => { const s = [...values].sort((a, b) => a - b); return (s[3] + s[4]) / 2; };
    const mad = (values) => { const m = median(values); return median(values.map((v) => Math.abs(v - m))) / m; };
    const detail = [0, 1, 2, 3].map((block) => {
      const left = (withCandidate.baseline_samples[block * 2] + withCandidate.baseline_samples[block * 2 + 1]) / 2;
      const right = (withCandidate.candidate_samples[block * 2] + withCandidate.candidate_samples[block * 2 + 1]) / 2;
      return { block, baseline_median: left, candidate_median: right, ratio: right / left };
    });
    const geomean = detail.reduce((p, d) => p * d.ratio, 1) ** 0.25;
    return { metric: frozen.metric, unit: "ns",
      baseline_samples: withCandidate.baseline_samples, candidate_samples: withCandidate.candidate_samples,
      baseline_median: median(withCandidate.baseline_samples), candidate_median: median(withCandidate.candidate_samples),
      baseline_relative_mad: mad(withCandidate.baseline_samples), candidate_relative_mad: mad(withCandidate.candidate_samples),
      stable: true, speedup: 1 / geomean, cross_block_detail: detail,
      cross_block_agreement: Math.max(...detail.map((d) => Math.abs(d.ratio / geomean - 1))),
      operation_detail: { ifft, fft } };
  };
  const base = [96, 104, 98, 102, 99, 101, 97, 103];
  const content = (measurement, status, reason) => rawDescriptor(`${JSON.stringify({
    schema_version: 1, truth_label: "EVALUATOR_OWNED_RESEARCH_RESULT", job_id: job.id,
    submission_id: job.submission_id, campaign_id: job.campaign_id, campaign_digest: v2Digest,
    patch_digest: digest(patch), status, reason_code: reason, result_record_digest: digest("record"),
    changed_paths: ["crates/stwo/src/prover/backend/simd/m31.rs"],
    agent: { label: "Agent", model: "fixture", authority: "SELF_REPORTED" },
    measurement,
    gates: ["edit-surface", "visible_checks", "reserved_checks", "proof_smoke", "paired-measurement"]
      .map((name) => ({ name, outcome: "passed" })).concat([0, 1, 2, 3].map((block) => ({
        name: "measurement-preflight", outcome: "passed", block, detail: "1-min load 0.5, builder processes 0" }))),
    provenance: { upstream_repository: attempt.upstream_repository, upstream_commit: attempt.upstream_commit,
      upstream_tree: attempt.upstream_tree, runner_source_digest: digest("oracle-closure-not-dispatcher-closure"),
      activation_decision_digest: attempt.activation_decision_digest },
  })}\n`);
  const rawDescriptor = (text) => { const bytes = Buffer.from(text); return { name: "public-result.json",
    media_type: "application/json", byte_length: bytes.length, digest: digest(bytes),
    storage_class: "PUBLIC_SANITIZED", signature_reference: null, content_base64: bytes.toString("base64") }; };
  const accept = (measurement, status, reason) =>
    validateResultContent(mockedEnv, content(measurement, status, reason), job, status, reason);
  const reject = (measurement, status, reason) => assert.rejects(accept(measurement, status, reason),
    (error) => error.code === "RESULT_CONTENT_INVALID");

  // Both operations faster: combined clears 1.03 and both floors hold.
  const win = combine(series(base, 1.05), series(base, 1.04));
  assert.equal(typeof await accept(win, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"), "string");
  await reject(win, "VALID_NOT_FASTER", "IMPROVEMENT_FLOOR_NOT_CLEARED");
  // Combined clears the floor on an IFFT gain while FFT regresses past 0.99x: not faster.
  const hidden = combine(series(base, 1.20), series(base, 0.95));
  assert.ok(hidden.speedup >= frozen.minimumSpeedup, `combined ${hidden.speedup} must clear the floor for this fixture`);
  assert.equal(typeof await accept(hidden, "VALID_NOT_FASTER", "IMPROVEMENT_FLOOR_NOT_CLEARED"), "string");
  await reject(hidden, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED");
  // Missing or inconsistent per-operation evidence is refused outright.
  const { operation_detail: _omit, ...withoutDetail } = win;
  await reject(withoutDetail, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED");
  await reject({ ...win, operation_detail: { ifft: win.operation_detail.ifft } }, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED");
  const skewed = { ...win, operation_detail: { ...win.operation_detail,
    fft: { ...win.operation_detail.fft, candidate_samples: win.operation_detail.fft.candidate_samples.map((v) => v * 1.01) } } };
  await reject(skewed, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED");
  // A v1-shaped result cannot be posted against the v2 campaign, and the v2 metric name is required.
  await reject({ ...win, metric: "oracle-worker:simd-ifft-log20" }, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED");
  // The manifest's frozen floors must match the reviewed policy.
  const loosened = { ...mockedEnv, DB: { prepare() { return { bind() { return { async first() {
    return { ...attempt, command_manifest_json: canonical({ ...manifest, measurement: { ...v2Campaign.measurement,
      per_operation_minimum_speedup: { ifft: 0.99, fft: 0.9 } } }) }; } }; } }; } } };
  await assert.rejects(validateResultContent(loosened, content(hidden, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"),
    job, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"), (error) => error.code === "RESULT_CONTENT_INVALID");
  // The manifest must carry the complete frozen oracle protocol, not just the operation names.
  for (const protocol of [undefined,
    { ...v2Campaign.oracle_protocol, measurement_log: 16 },
    { ...v2Campaign.oracle_protocol, requests_per_sample: 1 },
    { ...v2Campaign.oracle_protocol, verify_logs: [20] },
    { ...v2Campaign.oracle_protocol, wall_seconds: 3600 },
    { ...v2Campaign.oracle_protocol, operations: ["fft", "ifft"] }]) {
    const { oracle_protocol: _drop, ...rest } = manifest;
    const tampered = protocol === undefined ? rest : { ...manifest, oracle_protocol: protocol };
    const tamperedEnv = { ...mockedEnv, DB: { prepare() { return { bind() { return { async first() {
      return { ...attempt, command_manifest_json: canonical(tampered) }; } }; } }; } } };
    await assert.rejects(validateResultContent(tamperedEnv, content(win, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"),
      job, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"), (error) => error.code === "RESULT_CONTENT_INVALID");
  }
});

test("terminal result bytes are bound, atomic, immutable and owner-visible", async () => {
  const checkedCampaign = JSON.parse(await readFile(new URL(
    "../../../research/discovery/campaigns/stwo-simd-kernel-linux-x86-v1/campaign.json", import.meta.url), "utf8"));
  assert.equal(FROZEN_RESULT_POLICY.minimumSpeedup, checkedCampaign.measurement.minimum_speedup);
  assert.equal(FROZEN_RESULT_POLICY.maxRelativeMad, checkedCampaign.measurement.max_relative_mad);
  assert.equal(FROZEN_RESULT_POLICY.crossBlockMaxDeviation, checkedCampaign.measurement.cross_block_max_deviation);
  assert.equal(FROZEN_MEASUREMENT_POLICY_DIGEST, digest(`${canonical(checkedCampaign.measurement)}\n`));
  const manifest = { ...commandManifest, measurement: checkedCampaign.measurement,
    oracle_runner_source_digest: digest("oracle-closure-not-dispatcher-closure") };
  const registered = await json(await run("/api/evaluator/readiness", { method: "POST", body: {
    ...readinessBody(), command_manifest: manifest, command_manifest_digest: digest(`${canonical(manifest)}\n`),
  } }));
  readinessDigest = registered.readiness_digest; deploymentDigest = registered.deployment_digest;
  const suffix = `content-${crypto.randomUUID()}`;
  const observationId = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) VALUES (?, 1, '71', 'credit-owner', ?)")
    .bind(observationId, Date.now()).run();
  // The submission snapshot hid the profile; public display follows only the
  // current preference, so the login below appears once the account shows it.
  const seeded = await seedQueued(suffix, suffix, {
    public_profile: false, github_observation: { id: observationId, binding_sequence: 1 },
  });
  let state = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 300 },
  }));
  assert.equal(state.job_id, seeded.jobId);
  for (const next of ["CHECKING", "MEASURING"]) {
    state = await json(await run("/api/evaluator/transition", {
      method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
        expected_state_version: state.state_version, new_state: next,
        reason_code: "CHECKS_COMPLETE", input_digest: digest(next) },
    }));
  }
  const result = {
    schema_version: 1, truth_label: "EVALUATOR_OWNED_RESEARCH_RESULT",
    job_id: seeded.jobId, submission_id: seeded.submissionId,
    campaign_id: "stwo-simd-kernel-linux-x86-v1", campaign_digest: campaign,
    patch_digest: digest(seeded.patch), status: "VALID_NOT_FASTER",
    reason_code: "IMPROVEMENT_FLOOR_NOT_CLEARED", result_record_digest: digest("retained-record"),
    changed_paths: ["crates/stwo/src/prover/backend/simd/fft/ifft.rs"],
    agent: { label: "Agent", model: "GLM (self-reported)", authority: "SELF_REPORTED" },
    measurement: { metric: "oracle-worker:simd-ifft-log20", unit: "ns",
      baseline_median: 100, candidate_median: 100 / 0.99, baseline_relative_mad: 0,
      candidate_relative_mad: 0, stable: true, speedup: 0.99, cross_block_agreement: 0,
      baseline_samples: Array(8).fill(100), candidate_samples: Array(8).fill(100 / 0.99),
      cross_block_detail: [0, 1, 2, 3].map((block) => ({ block, baseline_median: 100,
        candidate_median: 100 / 0.99, ratio: 1 / 0.99 })) },
    gates: ["edit-surface", "visible_checks", "reserved_checks", "proof_smoke", "paired-measurement"]
      .map((name) => ({ name, outcome: "passed" })).concat(
        [0, 1, 2, 3].map((block) => ({ name: "measurement-preflight", outcome: "passed", block,
          detail: "1-min load 0.5, builder processes 0" }))),
    provenance: { upstream_repository: readinessBody().upstream_repository,
      upstream_commit: readinessBody().upstream_commit, upstream_tree: readinessBody().upstream_tree,
      runner_source_digest: digest("oracle-closure-not-dispatcher-closure"),
      activation_decision_digest: readinessBody().activation_decision_digest },
  };
  const rawDescriptor = (content) => {
    const bytes = Buffer.from(content);
    return { name: "public-result.json", media_type: "application/json", byte_length: bytes.length,
      digest: digest(bytes), storage_class: "PUBLIC_SANITIZED", signature_reference: null,
      content_base64: bytes.toString("base64") };
  };
  // Preserve Python-style float spelling and trailing newline byte identity.
  const descriptor = (value) => rawDescriptor(`${JSON.stringify(value).replace('"baseline_median":100', '"baseline_median":100.0')}\n`);
  const send = (artifact, newState = "VALID_NOT_FASTER", reason = "IMPROVEMENT_FLOOR_NOT_CLEARED") => run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
      expected_state_version: state.state_version, new_state: newState,
      reason_code: reason, input_digest: digest("measurement"), result: artifact },
  });
  for (const bad of [
    { ...descriptor(result), digest: "f".repeat(64) },
    { ...descriptor(result), content_base64: "!!!!" },
    descriptor({ ...result, patch_digest: "f".repeat(64) }),
    descriptor({ ...result, status: "RESEARCH_CANDIDATE" }),
    descriptor({ ...result, provenance: { ...result.provenance, activation_decision_digest: "f".repeat(64) } }),
    descriptor({ ...result, provenance: { ...result.provenance, runner_source_digest: "f".repeat(64) } }),
    descriptor({ ...result, measurement: { ...result.measurement, stable: false } }),
    descriptor({ ...result, measurement: { ...result.measurement, unit: "ms" } }),
    descriptor({ ...result, measurement: { ...result.measurement, baseline_relative_mad: null } }),
    descriptor({ ...result, measurement: { ...result.measurement, candidate_relative_mad: -1 } }),
    descriptor({ ...result, measurement: { ...result.measurement, candidate_relative_mad: 0.09 } }),
    descriptor({ ...result, measurement: { ...result.measurement, cross_block_agreement: null } }),
    descriptor({ ...result, measurement: { ...result.measurement, cross_block_agreement: 0.09 } }),
    descriptor({ ...result, measurement: { ...result.measurement, speedup: 1.03 } }),
    descriptor({ ...result, measurement: { ...result.measurement, candidate_median: 50 } }),
    descriptor({ ...result, measurement: { ...result.measurement, baseline_samples: [100] } }),
    descriptor({ ...result, measurement: { ...result.measurement, candidate_samples: [0, ...Array(7).fill(100)] } }),
    descriptor({ ...result, measurement: { ...result.measurement, candidate_samples: [true, ...Array(7).fill(100)] } }),
    descriptor({ ...result, measurement: { ...result.measurement, baseline_samples: [1, 1, 1, 1, 100, 100, 100, 100] } }),
    descriptor({ ...result, measurement: { ...result.measurement, cross_block_detail: [] } }),
    descriptor({ ...result, measurement: { ...result.measurement,
      cross_block_detail: result.measurement.cross_block_detail.map((detail) => ({ ...detail, ratio: 2 })) } }),
    descriptor({ ...result, measurement: { ...result.measurement,
      cross_block_detail: result.measurement.cross_block_detail.map((detail) => ({ ...detail, block: 0 })) } }),
    descriptor({ ...result, gates: [] }),
    ...result.gates.map((removed) => descriptor({ ...result,
      gates: result.gates.filter((gate) => gate.name !== removed.name) })),
    ...result.gates.map((failed) => descriptor({ ...result,
      gates: result.gates.map((gate) => gate.name === failed.name ? { ...gate, outcome: "failed" } : gate) })),
    descriptor({ ...result, gates: [...result.gates, { name: "extra", outcome: "infrastructure_failed" }] }),
    descriptor({ ...result, gates: result.gates.map((gate) => gate.block === 3 ? { ...gate, block: 2 } : gate) }),
    descriptor({ ...result, gates: result.gates.map((gate) => gate.block === 3 ? { ...gate, block: true } : gate) }),
    ...["", "/private/process/list", "1-min load 10.0, builder processes 0", "1-min load 0.5, builder processes 1"]
      .map((detail) => descriptor({ ...result,
        gates: result.gates.map((gate) => gate.block === 3 ? { ...gate, detail } : gate) })),
    descriptor({ ...result, private_log: "/secret/never-publish" }),
    { ...descriptor(result), byte_length: 16_385, content_base64: Buffer.alloc(16_385).toString("base64") },
  ]) {
    const response = await send(bad);
    assert.equal(response.status, 400, await response.clone().text());
    assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM evaluation_result_content WHERE job_id = ?")
      .bind(seeded.jobId).first("n"), 0);
    assert.equal(await env.DB.prepare("SELECT state FROM evaluation_job WHERE id = ?")
      .bind(seeded.jobId).first("state"), "MEASURING");
  }
  for (const [value, newState, reason] of [
    [{ ...result, status: "RESEARCH_CANDIDATE", reason_code: "IMPROVEMENT_FLOOR_CLEARED" }, "RESEARCH_CANDIDATE", "IMPROVEMENT_FLOOR_CLEARED"],
    [{ ...result, reason_code: "UNKNOWN_MEASUREMENT_REASON" }, "VALID_NOT_FASTER", "UNKNOWN_MEASUREMENT_REASON"],
  ]) {
    const response = await send(descriptor(value), newState, reason);
    assert.equal(response.status, 400, await response.clone().text());
  }
  for (const content of [
    JSON.stringify(result).replace('"status":', '"status":"RESEARCH_CANDIDATE","status":'),
    JSON.stringify(result).replace('"stable":', '"stable":false,"stable":'),
    JSON.stringify(result).replace('"stable":', '"st\\u0061ble":false,"stable":'),
    JSON.stringify(result).replace('"runner_source_digest":', '"runner_source_digest":"' + "f".repeat(64) + '","runner_source_digest":'),
  ]) assert.equal((await send(rawDescriptor(content))).status, 400);
  const absent = { ...descriptor(result) }; delete absent.content_base64;
  assert.equal((await send(absent)).status, 400, "new oracle protocol cannot complete without feedback bytes");
  const candidate = { ...result, status: "RESEARCH_CANDIDATE", reason_code: "IMPROVEMENT_FLOOR_CLEARED",
    measurement: { ...result.measurement, candidate_median: 100 / 1.04, speedup: 1.04,
      candidate_samples: Array(8).fill(100 / 1.04),
      cross_block_detail: [0, 1, 2, 3].map((block) => ({ block, baseline_median: 100,
        candidate_median: 100 / 1.04, ratio: 1 / 1.04 })) } };
  assert.equal(typeof await validateResultContent(env, descriptor(candidate), {
    id: seeded.jobId, submission_id: seeded.submissionId, campaign_id: result.campaign_id,
    campaign_digest: campaign, attempt_number: state.attempt_number, fence: state.fence,
  }, candidate.status, candidate.reason_code), "string");
  // Python statistics/core-derived fixture: geometric speedup intentionally
  // differs from the ratio of the two global medians.
  const varied = { ...result, measurement: { ...result.measurement,
    baseline_samples: [96, 104, 98, 102, 99, 101, 97, 103],
    candidate_samples: [94, 100, 96, 102, 98, 102, 96, 101],
    baseline_median: 100.0, candidate_median: 99.0,
    baseline_relative_mad: 0.025, candidate_relative_mad: 0.030303030303030304,
    cross_block_agreement: 0.016417157333557864, speedup: 1.014002930583961,
    cross_block_detail: [97, 99, 100, 98.5].map((right, block) => ({ block,
      baseline_median: 100, candidate_median: right, ratio: right / 100 })),
  } };
  const currentJob = { id: seeded.jobId, submission_id: seeded.submissionId,
    campaign_id: result.campaign_id, campaign_digest: campaign,
    attempt_number: state.attempt_number, fence: state.fence };
  assert.equal(typeof await validateResultContent(env, descriptor(varied), currentJob,
    varied.status, varied.reason_code), "string");
  await assert.rejects(validateResultContent(env, descriptor({ ...varied,
    measurement: { ...varied.measurement, speedup: 100 / 99 } }), currentJob,
  varied.status, varied.reason_code), (error) => error.code === "RESULT_CONTENT_INVALID");
  const unstable = { ...result, measurement: { ...result.measurement,
    baseline_samples: [1, 1, 1, 1, 100, 100, 100, 100], baseline_median: 50.5,
    baseline_relative_mad: 49.5 / 50.5,
  } };
  await assert.rejects(validateResultContent(env, descriptor(unstable), currentJob,
    unstable.status, unstable.reason_code), (error) => error.code === "RESULT_CONTENT_INVALID");
  const attempt = await env.DB.prepare(
    "SELECT a.*, s.changed_paths FROM evaluation_attempt a JOIN participation_submission s ON s.id = a.submission_id " +
    "WHERE a.job_id = ? AND a.attempt_number = ? AND a.fence = ?",
  ).bind(seeded.jobId, state.attempt_number, state.fence).first();
  for (const changedPolicy of [
    { ...checkedCampaign.measurement, pairs: 4 },
    { ...checkedCampaign.measurement, warmup_runs: 0 },
    { ...checkedCampaign.measurement, statistic: "mean" },
    { ...checkedCampaign.measurement, quiet_preflight: false },
    { ...checkedCampaign.measurement, timeout_seconds: 30 },
    { ...checkedCampaign.measurement, environment: { ...checkedCampaign.measurement.environment, RAYON_NUM_THREADS: "4" } },
    { ...checkedCampaign.measurement, host_policy: { ...checkedCampaign.measurement.host_policy, memory_bytes: 1 } },
    { ...checkedCampaign.measurement, extra_policy: true },
  ]) {
    const changedEnv = { ...env, DB: { prepare() { return { bind() { return { async first() {
      return { ...attempt, command_manifest_json: canonical({ ...manifest, measurement: changedPolicy }) };
    } }; } }; } } };
    await assert.rejects(validateResultContent(changedEnv, descriptor(result), {
      id: seeded.jobId, submission_id: seeded.submissionId, campaign_id: result.campaign_id,
      campaign_digest: campaign, attempt_number: state.attempt_number, fence: state.fence,
    }, result.status, result.reason_code), (error) => error.code === "RESULT_CONTENT_INVALID");
  }
  const artifact = descriptor(result), response = await send(artifact);
  assert.equal(response.status, 200, await response.clone().text());
  const queryPlans = [];
  const indexedEnv = { ...env, DB: {
    prepare(sql) {
      const statement = env.DB.prepare(sql);
      return { bind(...parameters) {
        const bound = statement.bind(...parameters);
        return { async all() {
          queryPlans.push(...(await env.DB.prepare(`EXPLAIN QUERY PLAN ${sql}`)
            .bind(...parameters).all()).results);
          return bound.all();
        } };
      } };
    },
  } };
  await publicResearchResults(indexedEnv);
  assert.ok(queryPlans.some((plan) => String(plan.detail).includes("evaluation_result_content_public")));
  const owner = await env.DB.prepare("SELECT user_id FROM evaluation_job WHERE id = ?")
    .bind(seeded.jobId).first("user_id");
  const projection = await ownedSubmissions(env, owner, 0, 20, true);
  assert.deepEqual(projection.submissions[0].evaluation.result, result);
  assert.equal(projection.submissions[0].evaluation.state, "VALID_NOT_FASTER");
  assert.equal(projection.submissions[0].state, "AWAITING_REVIEW");
  assert.deepEqual((await ownedSubmissions(env, "another-owner", 0, 20)).submissions, []);
  const publicResult = (await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest);
  assert.equal(publicResult.measurement.speedup, 0.99);
  assert.equal(publicResult.github_login, null);
  assert.equal(publicResult.model, null);
  assert.equal(publicResult.model_authority, "SELF_REPORTED");
  assert.doesNotMatch(JSON.stringify(publicResult), /job_id|submission_id|patch_digest|content_base64|private_record|storage_reference/);
  const anonymous = await worker.fetch(request("/api/participation/results", { token: null }), env);
  assert.equal(anonymous.status, 200);
  assert.equal((await anonymous.json()).truth_label, "EVALUATOR_OWNED_RESEARCH_RESULTS_NOT_PROMOTIONS");
  await env.DB.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, 1, 0)")
    .bind(owner).run();
  assert.equal((await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest).github_login, "credit-owner");
  await env.DB.prepare("UPDATE participation_submission SET agent_label = 'claude-code', model_label = 'claude-opus-5-5', " +
    "tooling_labels = '[\"mcp/excalidraw\",\"skill/ponytail\"]' WHERE id = ?").bind(seeded.submissionId).run();
  const credited = (await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest);
  assert.deepEqual([credited.model, credited.harness, credited.tooling],
    ["claude-opus-5-5", "claude-code", ["mcp/excalidraw", "skill/ponytail"]]);
  assert.equal(credited.files_changed, 1);
  assert.deepEqual(credited.workshop, []);
  // Visible threads on the result's own record are related. Hidden threads,
  // other campaigns and submitter-declared parents never are.
  await env.DB.prepare("UPDATE participation_submission SET record_id = 'rgr_own', parents = '[\"rgr_parent\"]' WHERE id = ?")
    .bind(seeded.submissionId).run();
  const thread = (id, record, moderation, sequence, threadCampaign = campaign) => env.DB.prepare(
    "INSERT INTO bulletin_thread (id, topic, campaign_digest, graph_record_id, title, author_user_id, " +
    "author_subject, moderation, post_count, sequence, created_at, updated_at) " +
    "VALUES (?, 'TARGET_RESEARCH', ?, ?, ?, 'someone', '9', ?, 2, ?, ?, ?)",
  ).bind(id, threadCampaign, record, `thread ${id}`, moderation, sequence, sequence, sequence);
  await env.DB.batch([thread("thr_own", "rgr_own", "VISIBLE", 9001), thread("thr_parent", "rgr_parent", "VISIBLE", 9002),
    thread("thr_hidden", "rgr_own", "HIDDEN", 9003), thread("thr_other", "rgr_other", "VISIBLE", 9004),
    thread("thr_elsewhere", "rgr_own", "VISIBLE", 9005, "e".repeat(64))]);
  const related = (await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest);
  assert.deepEqual(related.workshop.map((item) => item.thread_id), ["thr_own"]);
  // A busy proposal record is capped per record: its many newer threads cannot
  // crowd the result's own-record thread out of the projection.
  const publication = await env.DB.prepare("SELECT campaign_digest, snapshot_id FROM publication_state").first();
  const snapshot = publication && publication.campaign_digest === campaign ? publication.snapshot_id : "EMPTY";
  await env.DB.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, snapshot_id, " +
    "idempotency_key, body_digest, identity_digest_version, body, state, created_at, record_id) " +
    "VALUES ('prop_busy', ?, '71', 'grant-busy', 'pvfast-cli', ?, ?, 'busy', ?, 2, '{}', 'ADMITTED', 1, 'rgr_busy')",
  ).bind(owner, campaign, snapshot, digest("busy")).run();
  await env.DB.prepare("UPDATE participation_submission SET proposal_id = 'prop_busy' WHERE id = ?").bind(seeded.submissionId).run();
  await env.DB.batch(Array.from({ length: 250 }, (_, i) => thread(`thr_busy_${i}`, "rgr_busy", "VISIBLE", 20_000 + i)));
  const crowded = (await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest);
  assert.equal(crowded.workshop.length, 3);
  assert.ok(crowded.workshop.some((item) => item.thread_id === "thr_own"));
  assert.deepEqual(Object.keys(related.workshop[0]).sort(), ["post_count", "thread_id", "title"]);
  await env.DB.prepare("UPDATE participant_consent SET public_profile = 0 WHERE user_id = ?").bind(owner).run();
  const withdrawn = (await publicResearchResults(env)).results.find((value) => value.result_digest === artifact.digest);
  assert.deepEqual([withdrawn.github_login, withdrawn.model, withdrawn.harness, withdrawn.tooling, withdrawn.workshop],
    [null, null, null, [], []]);
  assert.equal(withdrawn.files_changed, 1);
  const stored = await env.DB.prepare("SELECT content_json FROM evaluation_result_content WHERE job_id = ?")
    .bind(seeded.jobId).first("content_json");
  assert.equal(digest(stored), artifact.digest);
  await assert.rejects(env.DB.prepare("UPDATE evaluation_result_content SET content_json = '{}' WHERE job_id = ?")
    .bind(seeded.jobId).run(), /append only/);
  await assert.rejects(env.DB.prepare("DELETE FROM evaluation_result_content WHERE job_id = ?")
    .bind(seeded.jobId).run(), /append only/);
  assert.equal((await send(artifact)).status, 409);
  const legacy = await json(await run("/api/evaluator/readiness", {
    method: "POST", body: readinessBody(),
  }));
  readinessDigest = legacy.readiness_digest; deploymentDigest = legacy.deployment_digest;
});

test("anonymous results reject query input and fail closed on database errors without writes", async () => {
  let reads = 0, writes = 0;
  const failedEnv = { ...env, DB: {
    prepare() { reads += 1; throw new Error("private-database-sentinel"); },
    batch() { writes += 1; throw new Error("unexpected write"); },
    exec() { writes += 1; throw new Error("unexpected write"); },
  } };
  for (const query of ["?limit=1", "?campaign_id=foreign", "?limit=1&limit=2"]) {
    const response = await worker.fetch(request(`/api/participation/results${query}`, { token: null }), failedEnv);
    assert.equal(response.status, 400);
    assert.equal((await json(response)).error.code, "REQUEST_INVALID");
  }
  assert.equal(reads, 0);
  const response = await worker.fetch(request("/api/participation/results", { token: null }), failedEnv);
  assert.equal(response.status, 503);
  assert.equal((await json(response)).error.code, "INTAKE_UNAVAILABLE");
  assert.doesNotMatch(await response.text(), /private-database-sentinel/);
  assert.match(response.headers.get("Cache-Control"), /no-store/);
  assert.equal(reads, 1); assert.equal(writes, 0);
});

test("measurement can end as a research candidate without claiming reproduction", async () => {
  const seeded = await seedQueued(`candidate-${crypto.randomUUID()}`);
  let state = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 300 },
  }));
  for (const [next, reason] of [["CHECKING", "BUILD_COMPLETE"],
    ["MEASURING", "ORACLE_PASSED"]]) {
    const response = await run("/api/evaluator/transition", {
      method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
        expected_state_version: state.state_version, new_state: next,
        reason_code: reason, input_digest: digest(`${seeded.jobId}-${next}`) },
    });
    assert.equal(code(response), 200, await response.clone().text());
    state = await json(response);
  }
  const terminal = await run("/api/evaluator/transition", {
    method: "POST", body: { job_id: seeded.jobId, fence: state.fence,
      expected_state_version: state.state_version, new_state: "RESEARCH_CANDIDATE",
      reason_code: "MEETS_RESEARCH_FLOOR", input_digest: digest("direct-candidate"),
      result: { name: "result.json", media_type: "application/json", byte_length: 512,
        digest: digest("direct-candidate-result"), storage_class: "PUBLIC_SANITIZED",
        signature_reference: null } },
  });
  assert.equal(code(terminal), 200, await terminal.clone().text());
  assert.equal((await json(terminal)).state, "RESEARCH_CANDIDATE");
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_event WHERE job_id = ? AND new_state = 'REPRODUCING'",
  ).bind(seeded.jobId).first("n"), 0);
});

test("expired leases retry with a higher fence and then fail terminally", async () => {
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    const seeded = await seedQueued(`recovery-${crypto.randomUUID()}`);
    let lease = await json(await run("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 30 },
    }));
    for (let retry = 1; retry <= 2; retry += 1) {
      now = lease.lease_expires_at + 1;
      const recovered = await json(await run("/api/evaluator/recover", {
        method: "POST", body: { job_id: seeded.jobId, fence: lease.fence },
      }));
      assert.equal(recovered.job_id, seeded.jobId);
      assert.equal(recovered.state, "QUEUED");
      assert.equal(recovered.retry_count, retry);
      assert.equal(recovered.fence, retry * 2);
      const stale = await run("/api/evaluator/transition", {
        method: "POST", body: {
          job_id: seeded.jobId, fence: lease.fence,
          expected_state_version: lease.state_version,
          new_state: "CHECKING", reason_code: "STALE_AFTER_RECOVERY",
          input_digest: digest("stale-after-recovery"),
        },
      });
      assert.equal(code(stale), 409);
      now += 60_001;
      lease = await json(await run("/api/evaluator/claim", {
        method: "POST", body: { lease_seconds: 30 },
      }));
      assert.equal(lease.fence, retry * 2 + 1);
      assert.equal(lease.attempt_number, retry + 1);
    }
    now = lease.lease_expires_at + 1;
    const exhausted = await json(await run("/api/evaluator/recover", {
      method: "POST", body: { job_id: seeded.jobId, fence: lease.fence },
    }));
    assert.equal(exhausted.state, "INFRASTRUCTURE_FAILED");
    const job = await env.DB.prepare(
      "SELECT state, retry_count, lease_owner_digest, lease_expires_at FROM evaluation_job WHERE id = ?",
    ).bind(seeded.jobId).first();
    assert.deepEqual({ ...job }, { state: "INFRASTRUCTURE_FAILED", retry_count: 2,
      lease_owner_digest: null, lease_expires_at: null });
  } finally {
    Date.now = realNow;
  }
});

test("database guards reject unfenced runtime mutation and stale events", async () => {
  const seeded = await seedQueued(`guard-${crypto.randomUUID()}`);
  await assert.rejects(env.DB.prepare(
    "UPDATE evaluation_job SET attempt_number = 1, fence = 1, lease_owner_digest = ?, " +
    "lease_expires_at = ? WHERE id = ?",
  ).bind("a".repeat(64), Date.now() + 60_000, seeded.jobId).run(),
  /evaluation lease event required/);
  const lease = await json(await run("/api/evaluator/claim", {
    method: "POST", body: { lease_seconds: 60 },
  }));
  const evaluatorDigest = digest(
    `provably.fast/evaluator-principal/v1\0${evaluatorToken}`,
  );
  await assert.rejects(env.DB.prepare(
    "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
    "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
    "VALUES (?, ?, 'BUILDING', 'CHECKING', 'EVALUATOR', ?, ?, 'FORGED', 0, ?, ?)",
  ).bind(seeded.jobId, lease.state_version + 1, evaluatorDigest, lease.fence,
    digest("forged"), Date.now()).run(),
  /evaluator transition requires request identity/);
});

test("malformed requests and unexpected storage failures stay typed and non-mutating", async () => {
  const queuedBefore = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE state = 'QUEUED'",
  ).first("n");
  const malformed = await worker.fetch(new Request(`${origin}/api/evaluator/claim`, {
    method: "POST",
    headers: { "X-Evaluator-Token": evaluatorToken, "Content-Type": "application/json" },
    body: "{",
  }), env);
  assert.equal(code(malformed), 400);
  assert.deepEqual(await json(malformed), {
    schema_version: 1, error: { code: "REQUEST_INVALID" },
  });
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE state = 'QUEUED'",
  ).first("n"), queuedBefore);

  const originalError = console.error;
  const logs = [];
  console.error = (value) => logs.push(String(value));
  try {
    const unavailable = await worker.fetch(request("/api/evaluator/claim", {
      method: "POST", body: { lease_seconds: 60, readiness_digest: readinessDigest },
    }), {
      ...env,
      DB: {
        prepare(sql) {
          if (String(sql).includes("FROM evaluation_job j JOIN evaluation_attempt")) {
            throw new Error("fixture database unavailable");
          }
          return env.DB.prepare(sql);
        },
        batch(statements) { return env.DB.batch(statements); },
      },
    });
    assert.equal(code(unavailable), 503);
    assert.deepEqual(await json(unavailable), {
      schema_version: 1, error: { code: "EVALUATOR_API_UNAVAILABLE" },
    });
  } finally {
    console.error = originalError;
  }
  assert.equal(logs.length, 1);
  const diagnostic = JSON.parse(logs[0]);
  assert.equal(diagnostic.event, "EVALUATOR_API_FAILURE");
  assert.equal(diagnostic.operation, "claim");
  assert.equal(diagnostic.error_name, "Error");
  assert.equal(JSON.stringify(diagnostic).includes("fixture database unavailable"), false);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE state = 'QUEUED'",
  ).first("n"), queuedBefore);
});

test("legacy retained intake is backfilled without rewriting its submission", async () => {
  const suffix = `backfill-${crypto.randomUUID()}`;
  const now = Date.now();
  const userId = `user-${suffix}`;
  const submissionId = `submission-${suffix}`;
  const patch = Buffer.from("diff --git a/ifft.rs b/ifft.rs\n+legacy\n");
  await env.DB.batch([
    env.DB.prepare(
      'INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
      "VALUES (?, 'Legacy', ?, 1, ?, ?)",
    ).bind(userId, `${suffix}@example.test`, now, now),
    env.DB.prepare(
      "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, " +
      "campaign_digest, idempotency_key, request_digest, identity_digest_version, " +
      "patch_digest, patch_bytes, patch_size, changed_paths, parents, consent_snapshot, " +
      "preflight_receipt, preflight_receipt_digest, state, execution, created_at, updated_at) " +
      "VALUES (?, ?, '81', ?, 'pvfast-cli', ?, ?, ?, 2, ?, ?, ?, ?, '[]', '{}', '{}', ?, " +
      "'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
    ).bind(submissionId, userId, `grant-${suffix}`, campaign, `key-${suffix}`,
      digest(`request-${suffix}`), digest(patch), patch, patch.length,
      JSON.stringify(["crates/stwo/src/prover/backend/simd/fft/ifft.rs"]),
      digest(`preflight-${suffix}`), now, now),
  ]);
  const call = () => worker.fetch(new Request(
    `${origin}/api/participation/admin/evaluation-backfill`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
      body: JSON.stringify({ submission_id: submissionId }),
    }), env);
  const responses = await Promise.all([call(), call()]);
  assert.equal(responses.every((response) => code(response) === 200), true,
    await responses[0].clone().text());
  const results = await Promise.all(responses.map((response) => json(response)));
  assert.equal(results.filter((result) => result.idempotent_replay === false).length, 1);
  assert.equal(results.filter((result) => result.idempotent_replay === true).length, 1);
  const first = results.find((result) => result.idempotent_replay === false);
  const concurrentReplay = results.find((result) => result.idempotent_replay === true);
  assert.equal(concurrentReplay.job_id, first.job_id);
  assert.equal([first.idempotent_replay, concurrentReplay.idempotent_replay].includes(true), true);
  assert.equal(first.state, "MANUAL_REVIEW_REQUIRED");
  assert.equal(first.reason_code, "LEGACY_INTAKE_BACKFILL");
  const replay = await json(await call());
  assert.equal(replay.job_id, first.job_id);
  assert.equal(replay.idempotent_replay, true);
  assert.equal(await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_legacy_backfill WHERE submission_id = ? " +
    "AND reason_code = 'LEGACY_INTAKE_BACKFILL'",
  ).bind(submissionId).first("n"), 1);
  const retained = await env.DB.prepare(
    "SELECT patch_digest, patch_size, created_at FROM participation_submission WHERE id = ?",
  ).bind(submissionId).first();
  assert.deepEqual({ ...retained }, { patch_digest: digest(patch),
    patch_size: patch.length, created_at: now });
});

// ---------------------------------------------------------------------------
// Hosted re-runs (internal #272 step 2a)
// ---------------------------------------------------------------------------

const maintainerRun = (path, body) => worker.fetch(new Request(`${origin}/api/participation/admin/${path}`, {
  method: body === undefined ? "GET" : "POST",
  headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
}), env);

// A maintainer request against a database whose statements matching `pattern`
// throw, as a storage failure would.
async function maintainerRunFailing(path, body, pattern) {
  const failingDb = new Proxy(env.DB, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql) => {
        if (!pattern.test(sql)) return target.prepare(sql);
        const failure = async () => { throw new Error("synthetic storage failure must stay private"); };
        return { bind() { return this; }, all: failure, first: failure, raw: failure, run: failure };
      };
    },
  });
  const messages = [];
  const originalError = console.error;
  console.error = (message) => messages.push(String(message));
  try {
    const response = await worker.fetch(new Request(`${origin}/api/participation/admin/${path}`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Maintainer-Token": maintainerToken },
      body: JSON.stringify(body) }), { ...env, DB: failingDb });
    assert.doesNotMatch(messages.join(""), /synthetic storage failure/);
    return response;
  } finally { console.error = originalError; }
}

async function seedAccount(subject) {
  const now = Date.now();
  const userId = `rerun-user-${subject}`;
  await env.DB.batch([
    env.DB.prepare('INSERT OR IGNORE INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) '
      + "VALUES (?, 'Rerun', ?, 1, ?, ?)").bind(userId, `${subject}@example.test`, now, now),
    env.DB.prepare('INSERT OR IGNORE INTO account (id, issuer, "accountId", "providerId", "userId", "createdAt", "updatedAt") '
      + "VALUES (?, 'https://github.com', ?, 'github', ?, ?, ?)").bind(`acct-${subject}`, subject, userId, now, now),
    env.DB.prepare("INSERT OR IGNORE INTO github_observation (id, binding_sequence, subject, login, observed_at) "
      + "VALUES (?, ?, ?, ?, ?)").bind(`obs-${subject}`, 9000 + Number(subject), subject, `rerunner-${subject}`, now - 1000),
  ]);
  return userId;
}

// Drives one job to a measured terminal result through the evaluator API and
// returns the retained result digest. Earlier tests may leave jobs queued; the
// claim is FIFO with one lease per evaluator, so those are failed as
// infrastructure until this job is claimed.
async function measureJob(jobId, submissionId, patch, { speedup = 0.99, model = "self-reported model unavailable", onClaimed } = {}) {
  let state;
  for (let attempts = 0; attempts < 50; attempts += 1) {
    state = await json(await run("/api/evaluator/claim", { method: "POST", body: { lease_seconds: 300 } }));
    if (state.job_id === jobId) break;
    assert.ok(state.job_id, "the job is eventually claimed");
    const failed = await run("/api/evaluator/transition", { method: "POST", body: {
      job_id: state.job_id, fence: state.fence, expected_state_version: state.state_version,
      new_state: "INFRASTRUCTURE_FAILED", reason_code: "RUNNER_FAILED", input_digest: digest(`drain-${state.job_id}`) } });
    assert.equal(code(failed), 200, await failed.clone().text());
  }
  assert.equal(state.job_id, jobId);
  if (onClaimed) await onClaimed();
  for (const next of ["CHECKING", "MEASURING"]) {
    state = await json(await run("/api/evaluator/transition", { method: "POST", body: {
      job_id: jobId, fence: state.fence, expected_state_version: state.state_version,
      new_state: next, reason_code: "CHECKS_COMPLETE", input_digest: digest(`${jobId}-${next}`) } }));
  }
  const cleared = speedup >= 1.03;
  const status = cleared ? "RESEARCH_CANDIDATE" : "VALID_NOT_FASTER";
  const reason = cleared ? "IMPROVEMENT_FLOOR_CLEARED" : "IMPROVEMENT_FLOOR_NOT_CLEARED";
  const result = {
    schema_version: 1, truth_label: "EVALUATOR_OWNED_RESEARCH_RESULT",
    job_id: jobId, submission_id: submissionId,
    campaign_id: "stwo-simd-kernel-linux-x86-v1", campaign_digest: campaign,
    patch_digest: digest(patch), status, reason_code: reason,
    result_record_digest: digest(`retained-${jobId}`),
    changed_paths: ["crates/stwo/src/prover/backend/simd/fft/ifft.rs"],
    agent: { label: "self-reported agent unavailable", model, authority: "SELF_REPORTED" },
    measurement: { metric: "oracle-worker:simd-ifft-log20", unit: "ns",
      baseline_median: 100, candidate_median: 100 / speedup, baseline_relative_mad: 0,
      candidate_relative_mad: 0, stable: true, speedup, cross_block_agreement: 0,
      baseline_samples: Array(8).fill(100), candidate_samples: Array(8).fill(100 / speedup),
      cross_block_detail: [0, 1, 2, 3].map((block) => ({ block, baseline_median: 100,
        candidate_median: 100 / speedup, ratio: 1 / speedup })) },
    gates: ["edit-surface", "visible_checks", "reserved_checks", "proof_smoke", "paired-measurement"]
      .map((name) => ({ name, outcome: "passed" })).concat(
        [0, 1, 2, 3].map((block) => ({ name: "measurement-preflight", outcome: "passed", block,
          detail: "1-min load 0.5, builder processes 0" }))),
    provenance: { upstream_repository: readinessBody().upstream_repository,
      upstream_commit: readinessBody().upstream_commit, upstream_tree: readinessBody().upstream_tree,
      runner_source_digest: digest("oracle-closure-not-dispatcher-closure"),
      activation_decision_digest: readinessBody().activation_decision_digest },
  };
  const content = `${JSON.stringify(result).replace('"baseline_median":100', '"baseline_median":100.0')}\n`;
  const bytes = Buffer.from(content);
  const response = await run("/api/evaluator/transition", { method: "POST", body: {
    job_id: jobId, fence: state.fence, expected_state_version: state.state_version,
    new_state: status, reason_code: reason, input_digest: digest(`${jobId}-measurement`),
    result: { name: "public-result.json", media_type: "application/json", byte_length: bytes.length,
      digest: digest(bytes), storage_class: "PUBLIC_SANITIZED", signature_reference: null,
      content_base64: bytes.toString("base64") } } });
  assert.equal(code(response), 200, await response.clone().text());
  return digest(content);
}

test("hosted re-runs copy the subject's retained patch, obey the database guards and publish a REPRODUCTION", async () => {
  const checkedCampaign = JSON.parse(await readFile(new URL(
    "../../../research/discovery/campaigns/stwo-simd-kernel-linux-x86-v1/campaign.json", import.meta.url), "utf8"));
  const manifest = { ...commandManifest, measurement: checkedCampaign.measurement,
    oracle_runner_source_digest: digest("oracle-closure-not-dispatcher-closure") };
  const registered = await json(await run("/api/evaluator/readiness", { method: "POST", body: {
    ...readinessBody(), command_manifest: manifest, command_manifest_digest: digest(`${canonical(manifest)}\n`),
  } }));
  readinessDigest = registered.readiness_digest;

  // Subject: an author's submission, measured at 0.99x, then published as an
  // EXPERIMENT (published directly; admit-experiment needs a lead).
  const author = await seedAccount("801");
  const now = Date.now();
  const subjectPatch = Buffer.from("diff --git a/ifft.rs b/ifft.rs\n+rerun-subject\n");
  const subjectId = `rerun-subject-${crypto.randomUUID()}`;
  const subjectJob = `rerun-subject-job-${crypto.randomUUID()}`;
  const subjectRecord = `rgr1_${digest(subjectId)}`;
  const paths = JSON.stringify(["crates/stwo/src/prover/backend/simd/fft/ifft.rs"]);
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, campaign_digest, "
      + "idempotency_key, request_digest, identity_digest_version, patch_digest, patch_bytes, patch_size, "
      + "changed_paths, parents, consent_snapshot, preflight_receipt, preflight_receipt_digest, state, execution, "
      + "created_at, updated_at) VALUES (?, ?, '801', 'g', 'pvfast-cli', ?, ?, ?, 2, ?, ?, ?, ?, '[]', "
      + "'{}', '{}', ?, 'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
    ).bind(subjectId, author, campaign, `key-${subjectId}`, digest(subjectId), digest(subjectPatch),
      subjectPatch, subjectPatch.length, paths, digest(`preflight-${subjectId}`), now, now),
    env.DB.prepare(
      "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, campaign_digest, policy_version, state, "
      + "state_version, priority_class, attempt_number, fence, deadline_at, retry_count, max_retries, created_at, updated_at) "
      + "VALUES (?, ?, ?, 'stwo-simd-kernel-linux-x86-v1', ?, 'reviewed-fast-path-v1', 'MANUAL_REVIEW_REQUIRED', 1, "
      + "'STANDARD', 0, 0, ?, 0, 2, ?, ?)",
    ).bind(subjectJob, subjectId, author, campaign, now + 86_400_000, now, now),
    env.DB.prepare(
      "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, actor_digest, fence, "
      + "reason_code, retryable, input_digest, recorded_at) VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, "
      + "'REVIEW_REQUIRED', 0, ?, ?)",
    ).bind(subjectJob, digest(`actor-${subjectId}`), digest(`input-${subjectId}`), now),
  ]);
  assert.equal(code(await maintainerRun("evaluation-decision", { submission_id: subjectId, admit: true })), 200);
  assert.equal(code(await maintainerRun("evaluation-queue", { submission_id: subjectId, readiness_digest: readinessDigest })), 200);
  await measureJob(subjectJob, subjectId, subjectPatch, { onClaimed: async () => {
    const assigned = await json(await run(`/api/evaluator/jobs/${subjectJob}/submission`));
    assert.ok(!("rerun_of_submission_id" in assigned.submission), "ordinary assignments are unchanged");
  } });
  const state0 = await env.DB.prepare("SELECT snapshot_id, sequence FROM publication_state").first();
  const sequence0 = state0?.sequence ?? 0;
  await env.DB.batch([
    env.DB.prepare("UPDATE participation_submission SET state = 'ADMITTED', record_id = ? WHERE id = ?")
      .bind(subjectRecord, subjectId),
    env.DB.prepare(
      "INSERT INTO published_graph_record (sequence, record_id, source_kind, source_id, campaign_digest, record_json, published_at) "
      + "VALUES (?, ?, 'submission', ?, ?, ?, ?)",
    ).bind(sequence0 + 1, subjectRecord, subjectId, campaign, JSON.stringify({
      record_id: subjectRecord, record_type: "EXPERIMENT", campaign_digest: campaign,
      title: "Experiment: Fuse radix layers", author: { actor_id: `hosted-agent-${digest(subjectId).slice(0, 24)}` },
    }), now),
    env.DB.prepare(
      "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) VALUES (?, ?, ?, ?) "
      + "ON CONFLICT(campaign_digest) DO UPDATE SET snapshot_id = excluded.snapshot_id, sequence = excluded.sequence",
    ).bind(campaign, digest(`snapshot-${subjectId}`), sequence0 + 1, now),
  ]);

  let response;
  // Unknown subject, unknown requester and caller-supplied bytes are typed refusals.
  await seedAccount("802");
  assert.equal(code(await maintainerRun("rerun", { subject_record_id: `rgr1_${"0".repeat(64)}`, requester_github_user_id: "802" })), 404);
  assert.equal((await json(await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "899" }))).error.code,
    "IDENTITY_OBSERVATION_REQUIRED");
  assert.equal(code(await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "802", patch_base64: "AA==" })), 400);

  // A storage failure while creating a re-run is a typed 503 with no partial rows.
  for (const pattern of [/^INSERT INTO participation_submission/, /^INSERT INTO evaluation_job/, /^SELECT id, user_id, campaign_digest, patch_digest/]) {
    response = await maintainerRunFailing("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "802" }, pattern);
    assert.equal(code(response), 503, `${pattern}: ${await response.clone().text()}`);
    assert.deepEqual(await json(response), { schema_version: 1, error: { code: "INTAKE_UNAVAILABLE" } });
    assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM participation_submission WHERE rerun_of_submission_id = ?")
      .bind(subjectId).first("n"), 0, "no partial re-run submission");
    assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM evaluation_job WHERE user_id = 'rerun-user-802'").first("n"), 0,
      "no partial re-run job");
  }

  // A distinct requester creates the re-run; the bytes are the subject's.
  response = await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "802" });
  assert.equal(code(response), 201, await response.clone().text());
  const rerun = await json(response);
  assert.equal(rerun.rerun_of_submission_id, subjectId);
  assert.equal(rerun.idempotent_replay, false);
  const row = await env.DB.prepare("SELECT patch_digest, patch_bytes, proposal_id FROM participation_submission WHERE id = ?")
    .bind(rerun.submission_id).first();
  assert.equal(row.patch_digest, digest(subjectPatch));
  assert.deepEqual(Buffer.from(row.patch_bytes), subjectPatch);
  assert.equal(row.proposal_id, null);
  assert.equal(await env.DB.prepare("SELECT state FROM evaluation_job WHERE id = ?").bind(rerun.job_id).first("state"), "MANUAL_REVIEW_REQUIRED");
  const replay = await json(await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "802" }));
  assert.equal(replay.submission_id, rerun.submission_id);
  assert.equal(replay.idempotent_replay, true);

  // D3: one at a time while the first re-run's job is not terminal.
  await seedAccount("803");
  response = await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "803" });
  assert.equal(code(response), 409);
  assert.equal((await json(response)).error.code, "RERUN_IN_PROGRESS");
  // The database refuses caller bytes and relinking, whatever the route.
  await assert.rejects(env.DB.prepare(
    "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, campaign_digest, idempotency_key, "
    + "request_digest, identity_digest_version, patch_digest, patch_bytes, patch_size, changed_paths, parents, consent_snapshot, "
    + "preflight_receipt, preflight_receipt_digest, state, execution, created_at, updated_at, rerun_of_submission_id) "
    + "VALUES ('forged-rerun', 'rerun-user-803', '803', 'g', 'c', ?, 'forged', ?, 2, ?, ?, ?, ?, '[]', '{}', '{}', ?, "
    + "'AWAITING_REVIEW', 'NOT_STARTED', 0, 0, ?)",
  ).bind(campaign, digest("forged"), digest("other-bytes"), Buffer.from("other-bytes"), 11, paths,
    digest("forged-preflight"), subjectId).run(), /rerun subject invalid|rerun already in progress/);
  await assert.rejects(env.DB.prepare("UPDATE participation_submission SET rerun_of_submission_id = NULL WHERE id = ?")
    .bind(rerun.submission_id).run(), /rerun link immutable/);

  // The runner learns the subject; the re-run measures 0.99x like the subject.
  assert.equal(code(await maintainerRun("evaluation-decision", { submission_id: rerun.submission_id, admit: true })), 200);
  assert.equal(code(await maintainerRun("evaluation-queue", { submission_id: rerun.submission_id, readiness_digest: readinessDigest })), 200);
  let assignmentChecked = false;
  const resultDigest = await measureJob(rerun.job_id, rerun.submission_id, subjectPatch, { onClaimed: async () => {
    const assigned = await json(await run(`/api/evaluator/jobs/${rerun.job_id}/submission`));
    assert.equal(assigned.submission.rerun_of_submission_id, subjectId, "the runner learns the subject");
    assert.equal(Buffer.from(assigned.submission.patch_base64, "base64").toString(), subjectPatch.toString());
    assignmentChecked = true;
  } });
  assert.ok(assignmentChecked);

  // A re-run is not a new result on the public leaderboard.
  const publicResults = (await publicResearchResults(env)).results;
  assert.ok(!publicResults.some((entry) => entry.result_digest === resultDigest));
  // The maintainer export lists it, bound to the subject.
  const exported = await json(await maintainerRun("export?kind=rerun"));
  const exportedRow = exported.rows.find((entry) => entry.submission_id === rerun.submission_id);
  assert.equal(exportedRow.rerun_of_submission_id, subjectId);
  assert.equal(exportedRow.subject_record_id, subjectRecord);
  assert.equal(exportedRow.result_digest, resultDigest);

  // Publication: typed refusals, a contradicted claim, then one atomic REPRODUCTION.
  const snapshot = await env.DB.prepare("SELECT snapshot_id, sequence FROM publication_state").first();
  const admit = (over = {}, submission = rerun.submission_id, digestValue = resultDigest) =>
    maintainerRun("admit-reproduction", { campaign_digest: campaign,
      expected_snapshot_id: snapshot.snapshot_id, submission_id: submission,
      result_digest: digestValue, result: "REPRODUCED", ...over });
  assert.equal(code(await admit({ result: "MAYBE" })), 400);
  assert.equal((await json(await admit({ expected_snapshot_id: "f".repeat(64) }))).error.code, "SNAPSHOT_STALE");
  assert.equal((await json(await admit({ result_digest: "f".repeat(64) }))).error.code, "REPRODUCTION_SOURCE_CONFLICT");
  assert.equal((await json(await admit({}, subjectId))).error.code, "REPRODUCTION_SOURCE_CONFLICT",
    "an ordinary submission cannot be published as a reproduction");
  for (const contradicted of ["NOT_REPRODUCED", "INCONCLUSIVE"]) {
    assert.equal((await json(await admit({ result: contradicted }))).error.code, "REPRODUCTION_VERDICT_MISMATCH",
      "the Worker refuses a verdict the retained evidence contradicts");
  }
  // A storage failure while publishing is a typed 503 that publishes nothing.
  const recordsBefore = await env.DB.prepare("SELECT COUNT(*) AS n FROM published_graph_record").first("n");
  for (const pattern of [/^INSERT INTO published_graph_record/, /^INSERT INTO publication_state/, /^SELECT s\.model_label, s\.subject, t\.id AS subject_submission_id/]) {
    response = await maintainerRunFailing("admit-reproduction", { campaign_digest: campaign,
      expected_snapshot_id: snapshot.snapshot_id, submission_id: rerun.submission_id,
      result_digest: resultDigest, result: "REPRODUCED" }, pattern);
    assert.equal(code(response), 503, `${pattern}: ${await response.clone().text()}`);
    assert.deepEqual(await json(response), { schema_version: 1, error: { code: "INTAKE_UNAVAILABLE" } });
    assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM published_graph_record").first("n"), recordsBefore);
    assert.equal(await env.DB.prepare("SELECT snapshot_id FROM publication_state").first("snapshot_id"), snapshot.snapshot_id);
    assert.equal(await env.DB.prepare("SELECT state FROM participation_submission WHERE id = ?").bind(rerun.submission_id).first("state"),
      "AWAITING_REVIEW", "the batch is atomic: the submission is not marked published");
  }
  response = await admit();
  assert.equal(code(response), 200, await response.clone().text());
  const admitted = await json(response);
  const published = JSON.parse(await env.DB.prepare("SELECT record_json FROM published_graph_record WHERE record_id = ?")
    .bind(admitted.record_id).first("record_json"));
  assert.equal(published.record_type, "REPRODUCTION");
  // internal #345: v2, credited to the requester's account; the executor is provenance.
  assert.equal(published.schema_version, 2);
  assert.deepEqual(published.author, { contributor: "github-802", role: "REPRODUCER",
    provenance: { instance_id: `hosted-agent-${digest(rerun.submission_id).slice(0, 24)}`, agent: null,
      model: { value: "self-reported model unavailable", assurance: "SELF_REPORTED" }, harness: null } });
  assert.deepEqual(published.biomes, []);
  assert.deepEqual(published.parents, [{ edge_type: "REPRODUCES", record_id: subjectRecord, note: null }]);
  assert.equal(published.payload.subject_record_id, subjectRecord);
  assert.equal(published.payload.attempt_id, rerun.job_id);
  assert.equal(published.payload.attempt_record_digest, digest(`retained-${rerun.job_id}`));
  assert.equal(published.payload.result, "REPRODUCED");
  assert.match(published.payload.method, /^HOSTED_RERUN: .*Never independent for FINALIST_HANDOFF\.$/);
  assert.equal(published.title, "Re-run: Fuse radix layers");
  assert.equal(await env.DB.prepare("SELECT sequence FROM publication_state").first("sequence"), snapshot.sequence + 1);
  const after = await env.DB.prepare("SELECT snapshot_id FROM publication_state").first("snapshot_id");
  assert.equal((await json(await maintainerRun("admit-reproduction", { campaign_digest: campaign, expected_snapshot_id: after,
    submission_id: rerun.submission_id, result_digest: resultDigest, result: "REPRODUCED" }))).error.code,
  "REPRODUCTION_SOURCE_CONFLICT", "publishing twice is refused");

  // A second re-run measures 1.04x (a different outcome): NOT_REPRODUCED is the
  // only verdict the evidence allows.
  response = await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "803" });
  assert.equal(code(response), 201, await response.clone().text());
  const second = await json(response);
  await seedAccount("804");
  assert.equal((await json(await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "804" }))).error.code,
    "RERUN_LIMIT_REACHED", "D3: never a third re-run");
  assert.equal(code(await maintainerRun("evaluation-decision", { submission_id: second.submission_id, admit: true })), 200);
  assert.equal(code(await maintainerRun("evaluation-queue", { submission_id: second.submission_id, readiness_digest: readinessDigest })), 200);
  const secondDigest = await measureJob(second.job_id, second.submission_id, subjectPatch, { speedup: 1.04 });
  const current = await env.DB.prepare("SELECT snapshot_id FROM publication_state").first("snapshot_id");
  const admitSecond = (result) => maintainerRun("admit-reproduction", { campaign_digest: campaign, expected_snapshot_id: current,
    submission_id: second.submission_id, result_digest: secondDigest, result });
  assert.equal((await json(await admitSecond("REPRODUCED"))).error.code, "REPRODUCTION_VERDICT_MISMATCH");
  response = await admitSecond("NOT_REPRODUCED");
  assert.equal(code(response), 200, await response.clone().text());
  const secondRecord = JSON.parse(await env.DB.prepare("SELECT record_json FROM published_graph_record WHERE record_id = ?")
    .bind((await json(response)).record_id).first("record_json"));
  assert.equal(secondRecord.payload.result, "NOT_REPRODUCED");

  // internal #345: the author may re-run their own submission once, outside the two
  // slots the other requesters used. It is published like any re-run, naming
  // the experiment's own contributor, so the graph derives a re-measurement.
  response = await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "801" });
  assert.equal(code(response), 201, await response.clone().text());
  const own = await json(response);
  assert.equal((await json(await maintainerRun("rerun", { subject_record_id: subjectRecord, requester_github_user_id: "801" })))
    .submission_id, own.submission_id, "a repeated own request replays the one own re-run");
  assert.equal(code(await maintainerRun("evaluation-decision", { submission_id: own.submission_id, admit: true })), 200);
  assert.equal(code(await maintainerRun("evaluation-queue", { submission_id: own.submission_id, readiness_digest: readinessDigest })), 200);
  const ownDigest = await measureJob(own.job_id, own.submission_id, subjectPatch);
  const ownSnapshot = await env.DB.prepare("SELECT snapshot_id FROM publication_state").first("snapshot_id");
  response = await maintainerRun("admit-reproduction", { campaign_digest: campaign, expected_snapshot_id: ownSnapshot,
    submission_id: own.submission_id, result_digest: ownDigest, result: "REPRODUCED" });
  assert.equal(code(response), 200, await response.clone().text());
  const ownRecord = JSON.parse(await env.DB.prepare("SELECT record_json FROM published_graph_record WHERE record_id = ?")
    .bind((await json(response)).record_id).first("record_json"));
  assert.equal(ownRecord.author.contributor, "github-801", "the author's own re-run names the author");
  // The graph flags it independent: false and gives it no reproduction credit.
  const labRoot = fileURLToPath(new URL("../../../research/discovery/", import.meta.url));
  const verdict = JSON.parse(execFileSync("python3", ["-I", "-S", "-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
from pvfast_lab.attribution import _earns_credit
from pvfast_lab.research_graph import reproduction_is_independent
rerun = json.loads(sys.argv[2])
experiment = {"schema_version": 2, "record_id": rerun["payload"]["subject_record_id"],
              "author": {"contributor": "github-801"}}
print(json.dumps([reproduction_is_independent(rerun, experiment),
                  _earns_credit(rerun, {experiment["record_id"]: experiment})]))
`, labRoot, JSON.stringify(ownRecord)], { encoding: "utf8" }));
  assert.deepEqual(verdict, [false, false], "a same-person re-run is a re-measurement and earns no credit");
  // The database allows the author exactly one own re-run, whatever the route.
  await assert.rejects(env.DB.prepare(
    "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, campaign_digest, idempotency_key, "
    + "request_digest, identity_digest_version, patch_digest, patch_bytes, patch_size, changed_paths, parents, consent_snapshot, "
    + "preflight_receipt, preflight_receipt_digest, state, execution, created_at, updated_at, rerun_of_submission_id) "
    + "SELECT 'second-own-rerun', user_id, subject, 'g', 'c', campaign_digest, 'second-own', ?, 2, patch_digest, patch_bytes, "
    + "patch_size, changed_paths, '[]', '{}', preflight_receipt, preflight_receipt_digest, 'AWAITING_REVIEW', 'NOT_STARTED', 0, 0, id "
    + "FROM participation_submission WHERE id = ?",
  ).bind(digest("second-own"), subjectId).run(), /rerun own limit reached/);
});
