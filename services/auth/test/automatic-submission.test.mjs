import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { EVALUATION_POLICY, POLICY, agentInstanceId, bearerGrant, listSubmissions,
  revokeGrant, storeProposal, storeSubmission, submissionEvents } from "../src/participation.ts";
import { PUBLIC_PREFLIGHT } from "../src/public-preflight.ts";
import { PUBLIC_PREFLIGHT_BASE } from "../src/public-preflight-base.ts";
import { LocalD1Database } from "./local-d1.mjs";
import { admittedLead, registerGraphCampaign } from "./leads.mjs";

// Production closes the FFT campaign, the only one with automatic evaluation.
// These tests drive its intake while open, so the file reopens it; the closed
// campaign's own test closes it again.
const closedCampaigns = [...EVALUATION_POLICY.closedCampaigns];
EVALUATION_POLICY.closedCampaigns.clear();

const databases = [];
const path = "crates/stwo/src/prover/backend/simd/fft/ifft.rs";
const grant = {
  userId: "user-1", subject: "github:42", grantId: "grant-1",
  clientId: "pvfast-cli", scopes: ["patches:submit"], observationBindingSequence: 1,
};

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}

function candidatePatch({ unsafe = false, changedPath = path } = {}) {
  const oldBlob = PUBLIC_PREFLIGHT.paths[path].baseBlob;
  const baseline = PUBLIC_PREFLIGHT_BASE[path];
  const lines = baseline.slice(0, -1).split("\n");
  const line = 10;
  const oldLine = lines[line - 1];
  const replacement = unsafe
    ? "unsafe { work() }"
    : `${oldLine} // automatic submission fixture`;
  lines[line - 1] = replacement;
  const candidate = `${lines.join("\n")}\n`;
  const newBlob = createHash("sha1")
    .update(`blob ${Buffer.byteLength(candidate)}\0`).update(candidate).digest("hex");
  return Buffer.from(
    `diff --git a/${changedPath} b/${changedPath}\n` +
    `index ${oldBlob}..${newBlob} 100644\n` +
    `--- a/${changedPath}\n+++ b/${changedPath}\n` +
    `@@ -${line - 1},2 +${line - 1},2 @@\n ${lines[line - 2]}\n-${oldLine}\n+${replacement}\n`,
  );
}

function preflightReceipt(patch, changedPaths = [path]) {
  const body = {
    schema: PUBLIC_PREFLIGHT.schema, status: "PASS",
    truth_label: "PUBLIC_STATIC_POLICY_CONFORMANCE_NOT_AN_EVALUATION",
    reason_code: "PUBLIC_PREFLIGHT_PASSED",
    campaign_id: PUBLIC_PREFLIGHT.campaignId,
    campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
    public_policy_digest: PUBLIC_PREFLIGHT.policyDigest,
    base_commit: PUBLIC_PREFLIGHT.upstreamCommit,
    base_tree: PUBLIC_PREFLIGHT.upstreamTree,
    patch_digest: sha256(patch), patch_size: patch.length,
    changed_paths: changedPaths,
    client_version: PUBLIC_PREFLIGHT.minimumClientVersion,
    completed_at: "2026-09-15T00:00:00Z",
    checks: ["source-identity", "canonical-patch", "edit-surface",
      "zero-net-new-executable-tokens", "protected-test-regions"]
      .map((name) => ({ name, outcome: "passed" })),
    violations: [], uploaded: false,
  };
  return { ...body, receipt_digest: sha256(`${canonical(body)}\n`) };
}

async function setup({ ready = true, legacy = false } = {}) {
  const database = new LocalD1Database();
  databases.push(database);
  const migrations = (await readdir(new URL("../migrations/", import.meta.url)))
    .filter((name) => name.endsWith(".sql")).sort();
  for (const name of legacy ? migrations.slice(0, 13) : migrations) {
    await database.exec(await readFile(
      new URL(`../migrations/${name}`, import.meta.url), "utf8",
    ));
  }
  const now = Date.now();
  await database.prepare(
    'INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
    "VALUES (?, ?, ?, 1, ?, ?)",
  ).bind(grant.userId, "Alice", "alice@example.test", now, now).run();
  await database.prepare(
    "INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) " +
    "VALUES (?, 1, ?, 'alice', ?)",
  ).bind("observation-1", grant.subject, now - 1).run();
  if (ready) {
    const objectJson = "{}";
    await database.prepare(
      "INSERT INTO evaluator_readiness (digest, deployment_digest, evaluator_digest, " +
      "campaign_id, campaign_digest, policy_version, upstream_repository, upstream_commit, " +
      "upstream_tree, toolchain, edit_policy_digest, command_manifest_digest, " +
      "command_manifest_json, runner_commit, runner_tree, runner_source_digest, " +
      "runner_binary_digest, host_facts_digest, host_facts_json, activation_decision_digest, " +
      "registered_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind("1".repeat(64), "2".repeat(64), "3".repeat(64),
      PUBLIC_PREFLIGHT.campaignId, PUBLIC_PREFLIGHT.campaignDigest,
      EVALUATION_POLICY.version, "https://github.com/starkware-libs/proving.git",
      PUBLIC_PREFLIGHT.upstreamCommit, PUBLIC_PREFLIGHT.upstreamTree,
      "nightly-2026-01-15", "4".repeat(64), sha256(`${objectJson}\n`), objectJson,
      "5".repeat(40), "6".repeat(40), "7".repeat(64), "8".repeat(64),
      sha256(`${objectJson}\n`), objectJson, "9".repeat(64), now, now + 600_000).run();
  }
  return database;
}

function requestBody(patch, overrides = {}) {
  const paths = overrides.changed_paths ?? [path];
  return {
    campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
    idempotency_key: overrides.idempotency_key ?? "submission-1",
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: paths, parents: [], agent: "Codex", model: "gpt-5",
    proposal_id: null, preflight_receipt: preflightReceipt(patch, paths),
    ...overrides,
  };
}

afterEach(() => {
  while (databases.length) databases.pop().close();
});

test("legacy receipt-less retries return retained intake without queueing", async () => {
  const database = await setup({ legacy: true });
  const patch = candidatePatch();
  const body = requestBody(patch);
  delete body.preflight_receipt;
  const envelope = { campaign_digest: body.campaign_digest, proposal_id: null,
    patch_digest: body.patch_sha256, changed_paths: body.changed_paths, parents: [],
    agent_instance_id: await agentInstanceId(grant.grantId),
    agent: body.agent, model: body.model };
  await database.prepare(
    "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, " +
    "campaign_digest, idempotency_key, request_digest, identity_digest_version, patch_digest, " +
    "patch_bytes, patch_size, changed_paths, parents, agent_label, model_label, consent_snapshot, " +
    "state, execution, created_at, updated_at) " +
    "VALUES ('legacy-submission', ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?, ?, '[]', ?, ?, '{}', " +
    "'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
  ).bind(grant.userId, grant.subject, grant.grantId, grant.clientId,
    body.campaign_digest, body.idempotency_key, sha256(JSON.stringify(envelope)),
    body.patch_sha256, patch, patch.length, JSON.stringify(body.changed_paths),
    body.agent, body.model, Date.now(), Date.now()).run();
  // And one from before the identity rollout: its digest names no instance.
  const unbound = { ...envelope };
  delete unbound.agent_instance_id;
  await database.prepare(
    "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, " +
    "campaign_digest, idempotency_key, request_digest, identity_digest_version, patch_digest, " +
    "patch_bytes, patch_size, changed_paths, parents, agent_label, model_label, consent_snapshot, " +
    "state, execution, created_at, updated_at) " +
    "VALUES ('legacy-unbound', ?, ?, ?, ?, ?, 'submission-unbound', ?, NULL, ?, ?, ?, ?, '[]', ?, ?, '{}', " +
    "'AWAITING_REVIEW', 'NOT_STARTED', ?, ?)",
  ).bind(grant.userId, grant.subject, grant.grantId, grant.clientId,
    body.campaign_digest, sha256(JSON.stringify(unbound)),
    body.patch_sha256, patch, patch.length, JSON.stringify(body.changed_paths),
    body.agent, body.model, Date.now(), Date.now()).run();
  for (const name of ["0014_public_preflight_receipt.sql", "0015_automatic_intake_transitions.sql"]) {
    await database.exec(await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"));
  }
  const replay = await storeSubmission({ DB: database }, grant, body);
  assert.equal(replay.submission_id, "legacy-submission");
  assert.equal(replay.idempotent_replay, true);
  assert.equal(replay.preflight_receipt_digest, null);
  assert.equal(await database.prepare("SELECT COUNT(*) AS n FROM evaluation_job").first("n"), 0);
  await assert.rejects(storeSubmission({ DB: database }, grant, { ...body, model: "changed" }),
    (error) => error.code === "IDEMPOTENCY_CONFLICT");
  // A note (internal #347) is part of the request: adding one is not the same retry,
  // under either retained digest form.
  for (const key of [body.idempotency_key, "submission-unbound"]) {
    await assert.rejects(storeSubmission({ DB: database }, grant,
      { ...body, idempotency_key: key, note: "added later" }),
    (error) => error.code === "IDEMPOTENCY_CONFLICT", key);
  }
  assert.equal((await storeSubmission({ DB: database }, grant,
    { ...body, idempotency_key: "submission-unbound" })).submission_id, "legacy-unbound");
  await assert.rejects(storeSubmission({ DB: database }, grant, { ...body, idempotency_key: "new-key" }),
    (error) => error.code === "PREFLIGHT_RECEIPT_REQUIRED");
});

test("readiness expiry during queue insertion is retryable and leaves no intake", async () => {
  for (const message of ["fresh matching evaluator readiness required",
    "queue transition requires evaluator readiness"]) {
    const database = await setup();
    const body = requestBody(candidatePatch(), { proposal_id: await admittedLead(database, grant, PUBLIC_PREFLIGHT.campaignDigest) });
    database.batch = async () => { throw new Error(message); };
    await assert.rejects(storeSubmission({ DB: database }, grant, body),
      (error) => error.code === "EVALUATOR_NOT_READY" && error.status === 503);
    for (const table of ["participation_submission", "evaluation_job", "participation_quota"]) {
      assert.equal(await database.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first("n"), 0);
    }
  }
});

test("a passing public submission is atomically queued against live readiness", async () => {
  const database = await setup();
  const patch = candidatePatch();
  const lead = await admittedLead(database, grant, PUBLIC_PREFLIGHT.campaignDigest);
  const first = await storeSubmission({ DB: database }, grant, requestBody(patch, { proposal_id: lead }));
  assert.equal(first.evaluation.state, "QUEUED");
  assert.equal(first.evaluation.state_version, 3);
  assert.equal(first.evaluation.owner_kind, "AUTOMATIC_EVALUATOR");
  assert.equal(first.preflight_receipt_digest,
    requestBody(patch).preflight_receipt.receipt_digest);
  const events = await database.prepare(
    "SELECT sequence, new_state, reason_code FROM evaluation_event ORDER BY sequence",
  ).all();
  assert.deepEqual(events.results.map(({ sequence, new_state, reason_code }) =>
    [sequence, new_state, reason_code]), [
    [1, "MANUAL_REVIEW_REQUIRED", "REVIEW_REQUIRED"],
    [2, "ADMISSION_RECORDED", "PUBLIC_POLICY_ADMISSION"],
    [3, "QUEUED", "QUEUED_AFTER_PUBLIC_POLICY"],
  ]);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_queue_authorization",
  ).first("n"), 1);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_event WHERE actor_kind = 'MAINTAINER'",
  ).first("n"), 0);

  const retryReceipt = preflightReceipt(patch);
  retryReceipt.completed_at = "2026-09-15T00:00:01Z";
  const retryBody = { ...retryReceipt };
  delete retryBody.receipt_digest;
  retryReceipt.receipt_digest = sha256(`${canonical(retryBody)}\n`);
  const replay = await storeSubmission({ DB: database }, grant,
    requestBody(patch, { preflight_receipt: retryReceipt, proposal_id: lead }));
  assert.equal(replay.submission_id, first.submission_id);
  assert.equal(replay.idempotent_replay, true);
  assert.equal(replay.evaluation.state, "QUEUED");
  assert.equal(await database.prepare("SELECT COUNT(*) AS n FROM evaluation_job").first("n"), 1);
});

test("forged receipts do not emit parity alerts or retain intake", async () => {
  const database = await setup();
  const patch = candidatePatch({ unsafe: true });
  const body = requestBody(patch);
  body.preflight_receipt.status = "FORGED";
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (...values) => warnings.push(values);
  try {
    await assert.rejects(storeSubmission({ DB: database }, grant, body),
      (error) => error.code === "PREFLIGHT_RECEIPT_INVALID" && error.status === 400);
  } finally {
    console.warn = originalWarn;
  }
  assert.deepEqual(warnings, []);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission",
  ).first("n"), 0);
});

test("self-generated receipts never turn invalid patches into parity alerts or intake", async () => {
  const database = await setup();
  const patch = candidatePatch({ unsafe: true });
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (...values) => warnings.push(values);
  try {
    await assert.rejects(
      storeSubmission({ DB: database }, grant, requestBody(patch)),
      (error) => error.code === "EDIT_SURFACE_VIOLATION" && error.status === 400,
    );
  } finally {
    console.warn = originalWarn;
  }
  assert.deepEqual(warnings, []);
  for (const table of ["participation_submission", "participation_quota",
    "evaluation_job", "evaluation_event", "evaluation_queue_authorization"]) {
    assert.equal(await database.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first("n"), 0);
  }
});

test("a passing patch is not retained when the evaluator is not ready", async () => {
  const database = await setup({ ready: false });
  const patch = candidatePatch();
  await assert.rejects(
    storeSubmission({ DB: database }, grant, requestBody(patch, { proposal_id: await admittedLead(database, grant, PUBLIC_PREFLIGHT.campaignDigest) })),
    (error) => error.code === "EVALUATOR_NOT_READY" && error.status === 503,
  );
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission",
  ).first("n"), 0);
});

test("a closed campaign refuses new work at once and for good, and replays a committed key", async () => {
  assert.deepEqual(closedCampaigns, [PUBLIC_PREFLIGHT.campaignDigest]);
  const campaign = PUBLIC_PREFLIGHT.campaignDigest;
  const database = await setup();
  const lead = await admittedLead(database, grant, campaign);
  await database.prepare(
    "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, "
    + "snapshot_id, idempotency_key, body_digest, body, state, created_at) "
    + "VALUES ('pending-lead', ?, ?, ?, ?, ?, 'EMPTY', 'pending-lead', ?, '{}', 'PROPOSED', ?)",
  ).bind(grant.userId, grant.subject, grant.grantId, grant.clientId, campaign,
    "0".repeat(64), Date.now()).run();
  const committed = requestBody(candidatePatch(), { proposal_id: lead });
  const created = await storeSubmission({ DB: database }, grant, committed);
  const offline = await setup({ ready: false });
  const offlineLead = await admittedLead(offline, grant, campaign);
  const tables = ["participation_submission", "participation_quota", "evaluation_job",
    "evaluation_event", "evaluation_queue_authorization"];
  const counts = (db) => Promise.all(tables.map((table) =>
    db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first("n")));
  const before = [await counts(database), await counts(offline)];
  EVALUATION_POLICY.closedCampaigns.add(campaign);
  try {
    // Open, these would be queued, or refused LEAD_REQUIRED, PROPOSAL_PENDING (retry in
    // 60 s), EDIT_SURFACE_VIOLATION, REQUEST_INVALID and EVALUATOR_NOT_READY (retry in 30 s).
    for (const [db, body] of [
      [database, requestBody(candidatePatch(), { idempotency_key: "queued", proposal_id: lead })],
      [database, requestBody(candidatePatch(), { idempotency_key: "no-lead" })],
      [database, requestBody(candidatePatch(), { idempotency_key: "pending", proposal_id: "pending-lead" })],
      [database, requestBody(candidatePatch({ unsafe: true }), { idempotency_key: "unsafe", proposal_id: lead })],
      [database, { campaign_digest: campaign, idempotency_key: "bare" }],
      [offline, requestBody(candidatePatch(), { proposal_id: offlineLead })],
    ]) {
      await assert.rejects(storeSubmission({ DB: db }, grant, body), (error) =>
        error.code === "CAMPAIGN_CLOSED" && error.status === 409
        && error.retryAfterSeconds === undefined, body.idempotency_key);
    }
    assert.deepEqual([await counts(database), await counts(offline)], before);
    const replay = await storeSubmission({ DB: database }, grant, committed);
    assert.equal(replay.submission_id, created.submission_id);
    assert.equal(replay.idempotent_replay, true);
    assert.equal(replay.evaluation.state, "QUEUED");
    await assert.rejects(storeSubmission({ DB: database }, grant, { ...committed, model: "changed" }),
      (error) => error.code === "IDEMPOTENCY_CONFLICT");
  } finally {
    EVALUATION_POLICY.closedCampaigns.delete(campaign);
  }
});

test("three owners can identify five agents each without bypassing per-owner capacity", async () => {
  const database = await setup();
  await registerGraphCampaign(database, PUBLIC_PREFLIGHT.campaignDigest);
  const patch = candidatePatch();
  const now = Date.now();
  const owners = [
    grant,
    { ...grant, userId: "user-2", subject: "github:43", observationBindingSequence: 2 },
    { ...grant, userId: "user-3", subject: "github:44", observationBindingSequence: 3 },
  ];
  for (const [ownerIndex, owner] of owners.entries()) {
    if (ownerIndex > 0) {
      await database.prepare(
        'INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
        "VALUES (?, ?, ?, 1, ?, ?)",
      ).bind(owner.userId, `Owner ${ownerIndex}`, `owner${ownerIndex}@example.test`, now, now).run();
      await database.prepare(
        "INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) " +
        "VALUES (?, ?, ?, ?, ?)",
      ).bind(`observation-owner-${ownerIndex}`, owner.observationBindingSequence,
        owner.subject, `owner${ownerIndex}`, now - 1).run();
    }
  }

  const instanceIds = new Set();
  const participants = [];
  const submissions = [];
  for (const [ownerIndex, owner] of owners.entries()) {
    for (let agentIndex = 0; agentIndex < 5; agentIndex += 1) {
      const grantId = `owner-${ownerIndex}-agent-${agentIndex}`;
      const deviceId = `device-${grantId}`;
      const token = `pfast1_fixture-${grantId}`;
      await database.prepare(
        "INSERT INTO device_authorization (id, client_id, scopes, device_code_hash, " +
        "user_code, state, user_id, subject, created_at, expires_at, " +
        "observation_binding_sequence) VALUES (?, 'pvfast-cli', ?, ?, ?, " +
        "'REDEEMED', ?, ?, ?, ?, ?)",
      ).bind(deviceId, POLICY.scopeBundle, sha256(deviceId), `CODE-${grantId}`,
        owner.userId, owner.subject, now, now + 600_000,
        owner.observationBindingSequence).run();
      await database.prepare(
        "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, " +
        "token_hash, state, device_authorization_id, issued_at, expires_at, " +
        "observation_binding_sequence) VALUES (?, ?, ?, 'pvfast-cli', ?, ?, " +
        "'ACTIVE', ?, ?, ?, ?)",
      ).bind(grantId, owner.userId, owner.subject, POLICY.scopeBundle,
        sha256(token), deviceId, now, now + 600_000,
        owner.observationBindingSequence).run();
      const request = new Request("http://127.0.0.1:8996/api/participation/proposals", {
        headers: { Authorization: `Bearer ${token}` },
      });
      const participant = await bearerGrant({ DB: database }, request, "proposals:write");
      assert.equal(participant.userId, owner.userId);
      participants.push({ participant, token, ownerIndex, agentIndex });
      const proposal = await storeProposal({ DB: database }, participant, {
        campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
        graph_snapshot_id: "EMPTY",
        idempotency_key: `proposal-${ownerIndex}-${agentIndex}`,
        kind: "LEAD",
        title: `Inert capacity fixture ${ownerIndex}-${agentIndex}`,
        summary: "Contract test only; not a research finding.",
        parents: [], payload: { hypothesis: "h", mechanism: "m", expected_effect: "e", test_plan: "t", original: true },
      });
      assert.equal(proposal.agent_instance_id, await agentInstanceId(participant.grantId));
      instanceIds.add(proposal.agent_instance_id);
      // Submissions are only accepted against an admitted lead (internal #230).
      await database.prepare(
        "UPDATE participation_proposal SET state = 'ADMITTED', record_id = ? WHERE id = ?",
      ).bind(`rgr1_fixture_${ownerIndex}_${agentIndex}`, proposal.proposal_id).run();
      // ...and published, as admit-lead does in one batch (internal #347).
      await database.prepare(
        "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at, source_kind, source_id) "
        + "VALUES (?, ?, ?, ?, 0, 'proposal', ?)",
      ).bind(ownerIndex * 5 + agentIndex + 1, `rgr1_fixture_${ownerIndex}_${agentIndex}`, PUBLIC_PREFLIGHT.campaignDigest,
        JSON.stringify({ record_type: "LEAD" }), proposal.proposal_id).run();
      if (agentIndex < 2) {
        const body = requestBody(patch, {
          idempotency_key: `submission-${ownerIndex}-${agentIndex}`,
          proposal_id: proposal.proposal_id,
        });
        const accepted = await storeSubmission({ DB: database }, participant, body);
        assert.equal(accepted.evaluation.state, "QUEUED");
        submissions.push({ ownerIndex, id: accepted.submission_id });
        const retry = await storeSubmission({ DB: database }, participant, body);
        assert.equal(retry.submission_id, accepted.submission_id);
        assert.equal(retry.idempotent_replay, true);
      } else if (agentIndex === 2) {
        await assert.rejects(
          storeSubmission({ DB: database }, participant, requestBody(patch, {
            idempotency_key: `submission-${ownerIndex}-${agentIndex}`,
            proposal_id: proposal.proposal_id,
          })),
          (error) => error.code === "EVALUATION_ACCOUNT_CAPACITY" && error.status === 429,
        );
      }
    }
  }
  assert.equal(instanceIds.size, 15);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM participation_grant WHERE state = 'ACTIVE'",
  ).first("n"), 15);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM participation_proposal",
  ).first("n"), 15);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM participation_submission",
  ).first("n"), 6);
  assert.equal(await database.prepare(
    "SELECT COUNT(*) AS n FROM evaluation_job WHERE state = 'QUEUED'",
  ).first("n"), 6);
  for (const { participant, ownerIndex } of participants) {
    const own = await listSubmissions({ DB: database }, participant, 0, 20);
    assert.equal(own.submissions.length, 2);
    assert.ok(own.submissions.every((entry) =>
      submissions.some((item) => item.ownerIndex === ownerIndex && item.id === entry.submission_id)));
    const foreign = submissions.find((item) => item.ownerIndex !== ownerIndex);
    await assert.rejects(
      submissionEvents({ DB: database }, participant, foreign.id, 0, 10),
      (error) => error.code === "NOT_FOUND" && error.status === 404,
    );
  }
  const revoked = participants[0];
  await revokeGrant({ DB: database }, revoked.participant.userId, revoked.participant.grantId);
  await assert.rejects(
    bearerGrant({ DB: database }, new Request("http://127.0.0.1:8996/api/participation/proposals", {
      headers: { Authorization: `Bearer ${revoked.token}` },
    }), "proposals:write"),
    (error) => error.code === "GRANT_REVOKED" && error.status === 401,
  );
});
