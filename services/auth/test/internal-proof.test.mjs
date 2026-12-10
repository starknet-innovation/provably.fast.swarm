import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { afterEach, test } from "node:test";

import { admitLead, admittedLead, defaultGraphCampaign, proposedLead } from "./leads.mjs";
import { LocalD1Database } from "./local-d1.mjs";
import {
  admitWholeProofExperiment, wholeProofCandidates, wholeProofGraphResults,
} from "../src/whole-proof-graph.ts";
import worker from "../src/worker.ts";
import { contractObjective, SEASONS } from "../src/seasons.ts";
import {
  ACTIVE_INTERNAL_CONTRACT, EARLIER_INTERNAL_CONTRACTS, INTAKE_INTERNAL_CONTRACT, INTERNAL_PROOF,
  OPENING_SCORER_DIGEST, claimInternalProof,
  completeInternalProof, getInternalProof, getInternalProofEvidence, heartbeatInternalProof,
  holdInternalIntake, inspectInternalProofForEvaluator, internalAvailability, listInternalProofEvents,
  listInternalProofs, ownedInternalProofs, publicInternalResults, registerInternalReadiness,
  storeInternalProofEvidence, submitInternalProof, withdrawInternalProof, withdrawInternalReadiness,
} from "../src/internal-proof.ts";
import {
  ANONYMOUS_USER_ID, bearerGrant, claimAnonymousWork, createDeviceAuthorization,
  decideDeviceAuthorization, issueAnonymousGrant, previewDeviceAuthorization, redeemDeviceCode, UNKNOWN_CLIENT,
} from "../src/participation.ts";

const databases = [];
const now = 1_800_000_000_000;
const campaign = "a".repeat(64);
const policy = "b".repeat(64);
const scorer = "c".repeat(64);
const sourcePath = "crates/stwo/src/prover/backend/simd/fft/ifft.rs";
const baseBlob = "0".repeat(40);
// Leads come from a graph campaign apart from the rotating contract digest (internal #343).
const contract = { campaignId: "stwo-privacy-whole-proof-internal-v1",
  campaignDigest: campaign, policyDigest: policy, scorerDigest: scorer,
  baseBlobs: { [sourcePath]: baseBlob }, frontier: { commit: "9".repeat(40), ratio: 1 },
  leadCampaign: "d".repeat(64) };
const patch = Buffer.from([
  `diff --git a/${sourcePath} b/${sourcePath}`,
  `index ${baseBlob}..${"1".repeat(40)} 100644`,
  `--- a/${sourcePath}`,
  `+++ b/${sourcePath}`,
  "@@ -1 +1 @@",
  "-old",
  "+new",
  "",
].join("\n"));
const evidenceJson = JSON.stringify({ schema_version: 1, pairs: [] });
const origin = "http://127.0.0.1:8996";

function sha256(value) { return createHash("sha256").update(value).digest("hex"); }
function mapDigest(map) {
  return sha256(JSON.stringify(Object.entries(map).sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0)));
}
function readiness(map = contract.baseBlobs) {
  return { campaign_id: contract.campaignId,
    campaign_digest: campaign, policy_digest: policy,
    source_map_digest: mapDigest(map), scorer_digest: scorer };
}
function request(key = "key-1", overrides = {}) {
  return { campaign_digest: campaign, policy_digest: policy,
    source_map_digest: mapDigest(contract.baseBlobs), idempotency_key: key,
    patch_sha256: sha256(patch), patch_base64: patch.toString("base64"),
    changed_paths: [sourcePath], agent: "Agent", model: "Model", ...overrides };
}
function intakeRequest(key = "intake-key-1") {
  const [path, baseBlob] = Object.entries(INTAKE_INTERNAL_CONTRACT.baseBlobs)[0];
  const activePatch = Buffer.from([
    `diff --git a/${path} b/${path}`,
    `index ${baseBlob}..${"1".repeat(40)} 100644`,
    `--- a/${path}`,
    `+++ b/${path}`,
    "@@ -1 +1 @@",
    "-old",
    "+new",
    "",
  ].join("\n"));
  return { campaign_digest: INTAKE_INTERNAL_CONTRACT.campaignDigest,
    policy_digest: INTAKE_INTERNAL_CONTRACT.policyDigest,
    source_map_digest: mapDigest(INTAKE_INTERNAL_CONTRACT.baseBlobs),
    idempotency_key: key, patch_sha256: sha256(activePatch),
    patch_base64: activePatch.toString("base64"), changed_paths: [path],
    agent: "Agent", model: "Model" };
}
// Routes read the module's contracts: a test points the active and the intake contract at a
// fixture, then puts both back.
async function withLiveContract(fixture, run) {
  const live = [ACTIVE_INTERNAL_CONTRACT, INTAKE_INTERNAL_CONTRACT];
  const saved = live.map((item) => ({ ...item }));
  try {
    for (const item of live) Object.assign(item, fixture);
    return await run();
  } finally {
    live.forEach((item, index) => Object.assign(item, saved[index]));
  }
}
function grant(index) {
  return { userId: `user-${index}`, subject: String(index), grantId: `grant-${index}`,
    clientId: "pvfast-cli", scopes: ["patches:submit", "submissions:read"],
    observationBindingSequence: index };
}
async function attachEvidence(env, claim, at = now + 3) {
  return storeInternalProofEvidence(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token,
    evidence_json: evidenceJson, evidence_sha256: sha256(evidenceJson),
  }, at);
}
async function setup(ownerCount = 3, observationSubjects = {}) {
  const db = new LocalD1Database();
  databases.push(db);
  for (const name of (await readdir(new URL("../migrations/", import.meta.url)))
    .filter((name) => name.endsWith(".sql")).sort()) {
    await db.exec(await readFile(new URL(`../migrations/${name}`, import.meta.url), "utf8"));
  }
  for (let index = 1; index <= ownerCount; index += 1) {
    const owner = grant(index);
    await db.prepare(
      'INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) ' +
      "VALUES (?, ?, ?, 1, ?, ?)",
    ).bind(owner.userId, `Owner ${index}`, `owner${index}@example.test`, now, now).run();
    await db.prepare(
      "INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at) " +
      "VALUES (?, ?, ?, ?, ?)",
    ).bind(`observation-${index}`, index, observationSubjects[index] ?? owner.subject,
      `owner${index}`, now).run();
    await db.prepare(
      "INSERT INTO device_authorization (id, client_id, scopes, device_code_hash, " +
      "user_code, state, user_id, subject, created_at, expires_at, " +
      "observation_binding_sequence) VALUES (?, 'pvfast-cli', ?, ?, ?, " +
      "'REDEEMED', ?, ?, ?, ?, ?)",
    ).bind(`device-${index}`, "patches:submit submissions:read", sha256(`device-${index}`),
      `CODE-${index}`, owner.userId, owner.subject, now, now + 600_000, index).run();
    await db.prepare(
      "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, " +
      "token_hash, state, device_authorization_id, issued_at, expires_at, " +
      "observation_binding_sequence) VALUES (?, ?, ?, 'pvfast-cli', ?, ?, " +
      "'ACTIVE', ?, ?, ?, ?)",
    ).bind(owner.grantId, owner.userId, owner.subject, "patches:submit submissions:read",
      sha256(`pfast1_token-${index}`), `device-${index}`, now, now + 600_000, index).run();
  }
  leads.clear();
  for (let index = 1; index <= ownerCount; index += 1) {
    // Admitted before every job a test submits: a claim waits for its lead's admission.
    leads.set(grant(index).userId, await admittedLead(db, grant(index), graphCampaign,
      { decidedAt: now - 60_000 }));
  }
  return { DB: db, AUTH_ENV: "development", AUTH_ORIGIN: origin };
}

// A signed-in submission names the admitted lead its patch tests (internal #343): the owner's
// fixture lead, unless the test names one itself or submits anonymously.
const graphCampaign = contract.leadCampaign;
const leads = new Map();
function withLead(owner, body) {
  return owner.userId === ANONYMOUS_USER_ID || typeof body !== "object" || "proposal_id" in body
    ? body : { ...body, proposal_id: leads.get(owner.userId) };
}
function submit(env, owner, body, ...rest) {
  return submitInternalProof(env, owner, withLead(owner, body), ...rest);
}

function routeRequest(body) {
  return new Request(`${origin}/api/participation/internal/submissions`, {
    method: "POST",
    headers: { Origin: origin, Authorization: "Bearer pfast1_token-1",
      "Content-Type": "application/json" },
    // A routed submission names no lead unless the test adds one (withLead).
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

afterEach(() => { while (databases.length) databases.pop().close(); });

test("hosted internal lane stays closed with only the checked source policy", async () => {
  const env = await setup(1);
  const policies = {};
  for (const name of ["internal-stwo-prover-tier5-v1.json", "internal-stwo-prover-provable-v1.json",
    "internal-stwo-prover-provable-100-v1.json", "internal-stwo-prover-provable-100-v2.json",
    "internal-stwo-prover-mainnet-v1.json"]) {
    const bytes = await readFile(new URL(`../../../research/discovery/policies/${name}`, import.meta.url));
    policies[sha256(bytes)] = JSON.parse(bytes);
  }
  // Each live contract pins one season's policy; the seasons share the surface and patch limit.
  for (const live of [ACTIVE_INTERNAL_CONTRACT, INTAKE_INTERNAL_CONTRACT]) {
    const policyDocument = policies[live.policyDigest];
    assert.ok(policyDocument, `${live.campaignId} names an unknown policy`);
    assert.deepEqual(live.baseBlobs, Object.fromEntries(Object.entries(policyDocument.path_policy)
      .map(([path, entry]) => [path, entry.base_blob])));
  }
  const [tier5, ...provable] = Object.values(policies);
  const crateRoots = ["crates/common/src/lib.rs", "crates/constraint-framework/src/lib.rs",
    "crates/stwo/src/lib.rs"];
  for (const later of provable) {
    assert.deepEqual(tier5.surface.roots, later.surface.roots);
    // The v2 rules (the 100-bit v2 and the mainnet policy) open the crate roots; they exclude
    // nothing else less.
    assert.deepEqual(later.surface.excluded,
      later.schema.endsWith("/v2") ? tier5.surface.excluded.filter((item) => !crateRoots.includes(item))
        : tier5.surface.excluded);
    assert.equal(INTERNAL_PROOF.maxPatchBytes, later.max_patch_bytes);
  }
  assert.equal(INTERNAL_PROOF.maxPatchBytes, tier5.max_patch_bytes);
  assert.equal(ACTIVE_INTERNAL_CONTRACT.campaignDigest,
    "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d");
  assert.equal(ACTIVE_INTERNAL_CONTRACT.scorerDigest,
    "23eb898fc08948746a120ccea7d49b84548a33bee712ef9bcd5259fbdbb109a6");
  const policyOnly = { ...ACTIVE_INTERNAL_CONTRACT, campaignDigest: null, scorerDigest: null };
  assert.equal((await internalAvailability(env, policyOnly, now)).state,
    "UNAVAILABLE");
  await assert.rejects(registerInternalReadiness(env, readiness(), policyOnly, now),
    (error) => error.code === "INTERNAL_POLICY_NOT_READY");
  await assert.rejects(submit(env, grant(1), request(), policyOnly, now),
    (error) => error.code === "INTERNAL_POLICY_NOT_READY");
  for (const badContract of [
    { ...contract, baseBlobs: null },
    { ...contract, baseBlobs: {} },
    { ...contract, baseBlobs: { [sourcePath]: "f".repeat(39) } },
    { ...contract, baseBlobs: { "crates/airs/src/lib.rs": baseBlob } },
    { ...contract, frontier: null },
    { ...contract, leadCampaign: "not-a-digest" },
    { ...contract, frontier: { commit: "9".repeat(39), ratio: 0.75 } },
    { ...contract, frontier: { commit: "9".repeat(40), ratio: 0 } },
    { ...contract, frontier: { commit: "9".repeat(40), ratio: 1.2 } },
  ]) {
    assert.equal((await internalAvailability(env, badContract, now)).state, "UNAVAILABLE");
    await assert.rejects(registerInternalReadiness(env, readiness(), badContract, now),
      (error) => error.code === "INTERNAL_POLICY_NOT_READY");
  }
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first("n"), 0);
});

test("internal submission HTTP boundary rejects malformed, oversized and unavailable requests", async () => {
  const env = await setup(1);
  const oversized = "x".repeat(Math.ceil(INTERNAL_PROOF.maxPatchBytes / 3) * 4 + 65_537);
  for (const [body, status, code] of [
    ["{", 400, "REQUEST_INVALID"],
    [oversized, 413, "REQUEST_TOO_LARGE"],
    // The intake contract names the Challenge 2 graph (internal #461), so a signed-in job needs its lead
    // before readiness is even consulted; readiness is covered with the test contract.
    [intakeRequest(), 422, "LEAD_REQUIRED"],
  ]) {
    const response = await worker.fetch(routeRequest(body), env);
    assert.equal(response.status, status);
    assert.equal((await response.json()).error.code, code);
  }
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first()).n, 0);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_event").first()).n, 0);
});

test("internal submission HTTP boundary maps storage outages without persisting work", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, Date.now());
  await withLiveContract(contract, async () => {
    const failedEnv = { ...env, DB: {
      prepare: env.DB.prepare.bind(env.DB),
      batch: () => { throw new Error("synthetic storage outage"); },
    } };
    const response = await worker.fetch(routeRequest(withLead(grant(1), request("storage-outage"))), failedEnv);
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error.code, "INTAKE_UNAVAILABLE");
  });
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first()).n, 0);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_event").first()).n, 0);
});

test("intake is owner-bound, idempotent and separate from signed public jobs", async () => {
  const env = await setup();
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request(), contract, now + 1);
  assert.equal(first.state, "QUEUED_FOR_CHECK");
  assert.equal(first.idempotent_replay, false);
  assert.equal((await submit(env, grant(1), request(), contract, now + 2)).job_id,
    first.job_id);
  await assert.rejects(submit(env, grant(1), request("key-1", { model: "Other" }),
    contract, now + 3), (error) => error.code === "IDEMPOTENCY_CONFLICT");
  await assert.rejects(getInternalProof(env, grant(2), first.job_id),
    (error) => error.code === "NOT_FOUND");
  assert.equal((await getInternalProof(env, grant(1), first.job_id)).patch_digest,
    sha256(patch));
  assert.equal((await listInternalProofs(env, grant(2))).jobs.length, 0);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM evaluation_job").first("n"), 0);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM participation_submission").first("n"), 0);
  assert.equal((await internalAvailability(env, contract)).state, "AVAILABLE");
  assert.equal((await internalAvailability(env, contract)).campaign_digest, campaign);
  assert.equal((await submit(env, grant(1), request(), contract, now + 90_001)).job_id,
    first.job_id);
  // Readiness has lapsed: a new job still queues and waits for the evaluator.
  assert.equal((await submit(env, grant(2), request("late"), contract, now + 90_001)).state,
    "QUEUED_FOR_CHECK");
});

test("intake rejects mismatched bytes, paths and excess owner work", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  await assert.rejects(submit(env, grant(1), request("too-large", {
    patch_base64: Buffer.alloc(INTERNAL_PROOF.maxPatchBytes + 1, 65).toString("base64"),
  }), contract, now), (error) => error.code === "REQUEST_INVALID");
  await assert.rejects(submit(env, grant(1), request("bad", {
    patch_sha256: "d".repeat(64),
  }), contract, now), (error) => error.code === "DIGEST_MISMATCH");
  await assert.rejects(submit(env, grant(1), request("bad-path", {
    changed_paths: ["crates/airs/src/lib.rs"],
  }), contract, now), (error) => error.code === "REQUEST_INVALID");
  const forbidden = "crates/stwo/src/prover/backend/cpu/mod.rs";
  const forbiddenPatch = patch.toString().replaceAll(sourcePath, forbidden);
  await assert.rejects(submit(env, grant(1), request("forbidden", {
    changed_paths: [forbidden], patch_base64: Buffer.from(forbiddenPatch).toString("base64"),
    patch_sha256: sha256(forbiddenPatch),
  }), contract, now), (error) => error.code === "PATCH_OUTSIDE_POLICY");
  const stalePatch = patch.toString().replace(baseBlob, "f".repeat(40));
  await assert.rejects(submit(env, grant(1), request("stale-base", {
    patch_base64: Buffer.from(stalePatch).toString("base64"),
    patch_sha256: sha256(stalePatch),
  }), contract, now), (error) => error.code === "PATCH_OUTSIDE_POLICY");
  const verifierPath = "crates/airs/src/lib.rs";
  const concealed = patch.toString().replaceAll(sourcePath, verifierPath);
  await assert.rejects(submit(env, grant(1), request("concealed", {
    patch_base64: Buffer.from(concealed).toString("base64"),
    patch_sha256: sha256(concealed),
  }), contract, now), (error) => error.code === "CHANGED_PATHS_MISMATCH");
  const malformed = patch.toString().replace("@@ -1 +1 @@", "@@ -1,2 +1 @@");
  await assert.rejects(submit(env, grant(1), request("bad-hunk", {
    patch_base64: Buffer.from(malformed).toString("base64"),
    patch_sha256: sha256(malformed),
  }), contract, now), (error) => error.code === "REQUEST_INVALID");
  await submit(env, grant(1), request("first"), contract, now + 1);
  await submit(env, grant(1), request("second"), contract, now + 2);
  // However many of their jobs already wait, the next one queues too (migration 0041).
  await submit(env, grant(1), request("third"), contract, now + 3);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first("n"), 3);
  // A new .rs file under a directory root is accepted next to an edit; one under an excluded
  // directory or outside the roots is not.
  const added = (path) => {
    const block = Buffer.from([`diff --git a/${path} b/${path}`, "new file mode 100644",
      `index ${"0".repeat(40)}..${"2".repeat(40)}`, "--- /dev/null", `+++ b/${path}`,
      "@@ -0,0 +1 @@", "+pub fn added() {}", ""].join("\n"));
    return Buffer.concat(path < sourcePath ? [block, patch] : [patch, block]);
  };
  const withNew = (key, path) => request(key, { changed_paths: [sourcePath, path].sort(),
    patch_base64: added(path).toString("base64"), patch_sha256: sha256(added(path)) });
  assert.equal((await submit(env, grant(2), withNew("new-file",
    "crates/stwo/src/prover/zz_added.rs"), contract, now + 4)).state, "QUEUED_FOR_CHECK");
  await assert.rejects(submit(env, grant(2), withNew("new-excluded",
    "crates/stwo/src/prover/backend/cpu/zz.rs"), contract, now + 5),
  (error) => error.code === "PATCH_OUTSIDE_POLICY");
  await assert.rejects(submit(env, grant(2), withNew("new-outside",
    "crates/airs/src/zz.rs"), contract, now + 6), (error) => error.code === "REQUEST_INVALID");
});

test("a waiting job knows its place in the queue and, with history, its ETA", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request("q-1"), contract, now + 1);
  const second = await submit(env, grant(2), request("q-2"), contract, now + 2);
  // No history yet: positions, no estimate.
  const a = await getInternalProof(env, grant(1), first.job_id, now + 3);
  assert.deepEqual(a.queue, { position: 1, ahead: 0, median_job_seconds: null, eta_seconds: null,
    evaluator_running: true });
  const listed = await listInternalProofs(env, grant(2), null, 50, now + 3);
  assert.deepEqual(listed.jobs[0].queue, { position: 2, ahead: 1, median_job_seconds: null, eta_seconds: null,
    evaluator_running: true });
  // The first job runs: it reports elapsed time; the second moves up.
  const claim = (await claimInternalProof(env, contract, now + 10_000)).job;
  assert.equal(claim.job_id, first.job_id);
  const running = await getInternalProof(env, grant(1), first.job_id, now + 70_000);
  assert.deepEqual(running.progress, { elapsed_seconds: 60, median_job_seconds: null });
  assert.equal((await getInternalProof(env, grant(2), second.job_id, now + 70_000)).queue.position, 1);
  // One completed attempt gives a median (claim to terminal: four minutes here, inside the lease).
  const finished = now + 10_000 + 4 * 60_000;
  await attachEvidence(env, claim, now + 20_000);
  await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NOT_FASTER_IN_EVERY_SESSION",
    result: { primary_ratio: 1.01, lower95: 1.0, upper95: 1.02, evidence_digest: sha256(evidenceJson) } },
  finished);
  const done = await getInternalProof(env, grant(1), first.job_id, finished + 1);
  assert.equal(done.queue, undefined);
  assert.equal(done.progress, undefined);
  // With the evaluator gone (its readiness lapsed, nothing under a lease) there is no estimate.
  const stalled = await getInternalProof(env, grant(2), second.job_id, finished + 1);
  assert.deepEqual(stalled.queue, { position: 1, ahead: 0, median_job_seconds: 240, eta_seconds: null,
    evaluator_running: false });
  await registerInternalReadiness(env, readiness(), contract, finished + 1);
  const waiting = await getInternalProof(env, grant(2), second.job_id, finished + 1);
  assert.deepEqual(waiting.queue, { position: 1, ahead: 0, median_job_seconds: 240, eta_seconds: 240,
    evaluator_running: true });
  // A running job ahead counts for what is left of it.
  const third = await submit(env, grant(1), request("q-3"), contract, finished + 2);
  const claim2 = (await claimInternalProof(env, contract, finished + 3)).job;
  assert.equal(claim2.job_id, second.job_id);
  const behind = await getInternalProof(env, grant(1), third.job_id, finished + 3 + 60_000);
  assert.deepEqual(behind.queue, { position: 1, ahead: 0, median_job_seconds: 240, eta_seconds: 180 + 240,
    evaluator_running: true });
});

test("readiness cannot switch scorer while work is active", async () => {
  const env = await setup(1);
  const nextContract = { ...contract, scorerDigest: "d".repeat(64) };
  await assert.rejects(registerInternalReadiness(env, readiness(), nextContract, now),
    (error) => error.code === "REQUEST_INVALID");
  await registerInternalReadiness(env, readiness(), contract, now);
  const queued = await submit(env, grant(1), request(), contract, now + 1);
  await assert.rejects(registerInternalReadiness(env, {
    ...readiness(), scorer_digest: "d".repeat(64),
  }, nextContract, now + 2), (error) => error.code === "ACTIVE_JOBS_USE_OTHER_SCORER");
  await registerInternalReadiness(env, readiness(), contract, now + 2);
  const claimed = (await claimInternalProof(env, contract, now + 3)).job;
  assert.equal(claimed.job_id, queued.job_id);
  await completeInternalProof(env, claimed.job_id, {
    fence: claimed.fence, lease_token: claimed.lease_token,
    state: "REJECTED", reason_code: "POLICY_REJECTED", result: null,
  }, now + 4);
  await registerInternalReadiness(env, {
    ...readiness(), scorer_digest: "d".repeat(64),
  }, nextContract, now + 5);
});

test("intake queues jobs while the evaluator is down, and nothing claims them until readiness", async () => {
  const env = await setup(1);
  assert.equal((await internalAvailability(env, contract)).state, "AVAILABLE");
  const queued = await submit(env, grant(1), request(), contract, now);
  assert.equal(queued.state, "QUEUED_FOR_CHECK");
  await assert.rejects(claimInternalProof(env, contract, now + 1),
    (error) => error.code === "EVALUATOR_NOT_READY");
  // The autopilot still sends a hold before a rotation; it is validated and changes nothing.
  assert.equal((await holdInternalIntake(env, { ...readiness(), hold_seconds: 14_400 }, contract,
    now)).state, "HELD");
  for (const hold of [59, 14_401, 1.5, "600", null, undefined]) {
    await assert.rejects(holdInternalIntake(env, { ...readiness(), hold_seconds: hold }, contract, now),
      (error) => error.code === "REQUEST_INVALID");
  }
  await registerInternalReadiness(env, readiness(), contract, now + 2);
  assert.equal((await claimInternalProof(env, contract, now + 3)).job.job_id, queued.job_id);
  // Readiness lapses again: the next job still queues, and nothing is refused.
  const lapsed = now + 2 + INTERNAL_PROOF.readinessMs;
  assert.equal((await submit(env, grant(1), request("key-2"), contract, lapsed)).state,
    "QUEUED_FOR_CHECK");
});

const nextContract = { ...contract, campaignDigest: "e".repeat(64), scorerDigest: "d".repeat(64) };
const nextReadiness = () => ({ ...readiness(), campaign_digest: "e".repeat(64),
  scorer_digest: "d".repeat(64) });
const retiredContract = () => ({ campaignDigest: campaign, policyDigest: policy,
  sourceMapDigest: mapDigest(contract.baseBlobs), scorerDigest: scorer });

test("a rotation carries the retired contract's waiting work to the new contract", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const queued = await submit(env, grant(1), request(), contract, now + 1);
  await assert.rejects(registerInternalReadiness(env, nextReadiness(), nextContract, now + 2, null),
    (error) => error.code === "ACTIVE_JOBS_USE_OTHER_SCORER");
  await registerInternalReadiness(env, nextReadiness(), nextContract, now + 3, retiredContract());
  const claimed = (await claimInternalProof(env, nextContract, now + 4)).job;
  assert.equal(claimed.job_id, queued.job_id);
  assert.equal(claimed.campaign_digest, "e".repeat(64));
  assert.equal(claimed.scorer_digest, "d".repeat(64));
});

test("a job still running under the retired contract blocks the switch and moves nothing", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  await submit(env, grant(1), request(), contract, now + 1);
  const waiting = await submit(env, grant(2), request("key-2"), contract, now + 2);
  assert.ok((await claimInternalProof(env, contract, now + 3)).job);
  await assert.rejects(registerInternalReadiness(env, nextReadiness(), nextContract, now + 4,
    retiredContract()), (error) => error.code === "ACTIVE_JOBS_USE_OTHER_SCORER");
  const row = await env.DB.prepare("SELECT campaign_digest FROM internal_proof_job WHERE id = ?")
    .bind(waiting.job_id).first();
  assert.equal(row.campaign_digest, campaign);
});

// A season opening: the new season's intake contract, its base as the frontier and no scorer yet.
const openingBlob = "3".repeat(40);
const opening = { campaignId: "stwo-privacy-provable-whole-proof-v1", campaignDigest: "1".repeat(64),
  policyDigest: "2".repeat(64), scorerDigest: OPENING_SCORER_DIGEST,
  baseBlobs: { [sourcePath]: openingBlob }, frontier: { commit: "4".repeat(40), ratio: 1 },
  leadCampaign: contract.leadCampaign };
function openingRequest(key) {
  const openingPatch = Buffer.from(patch.toString().replace(`index ${baseBlob}..`, `index ${openingBlob}..`));
  return { campaign_digest: opening.campaignDigest, policy_digest: opening.policyDigest,
    source_map_digest: mapDigest(opening.baseBlobs), idempotency_key: key,
    patch_sha256: sha256(openingPatch), patch_base64: openingPatch.toString("base64"),
    changed_paths: [sourcePath], agent: "Agent", model: "Model" };
}

test("a season opens: its jobs queue apart, the active queue runs out, then they move to its first contract", async () => {
  const env = await setup(3);
  await registerInternalReadiness(env, readiness(), contract, now, null, opening);
  const draining = await submit(env, grant(1), request("memory"), contract, now + 1);
  const waiting = await submit(env, grant(2), openingRequest("provable"), opening, now + 2);
  assert.equal(waiting.policy_digest, opening.policyDigest);
  // The opening season's queued job keeps neither the active evaluator out nor itself in.
  await registerInternalReadiness(env, readiness(), contract, now + 3, null, opening);
  const claim = (await claimInternalProof(env, contract, now + 4)).job;
  assert.equal(claim.job_id, draining.job_id);
  await attachEvidence(env, claim, now + 5);
  await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NOT_FASTER_IN_EVERY_SESSION",
    result: { primary_ratio: 1.01, lower95: 1.0, upper95: 1.02, evidence_digest: sha256(evidenceJson) },
  }, now + 6);
  assert.equal((await claimInternalProof(env, contract, now + 7)).job, null);
  // A job left under the retired season's policy (here, one requeued after the queue ran out)
  // ends when the season's first contract registers; the opening's jobs move to that contract.
  const stranded = await submit(env, grant(3), request("stranded"), contract, now + 8);
  const first = { ...opening, scorerDigest: "5".repeat(64) };
  const provisional = { campaignDigest: opening.campaignDigest, policyDigest: opening.policyDigest,
    sourceMapDigest: mapDigest(opening.baseBlobs), scorerDigest: OPENING_SCORER_DIGEST };
  await registerInternalReadiness(env, { campaign_id: first.campaignId,
    campaign_digest: first.campaignDigest, policy_digest: first.policyDigest,
    source_map_digest: mapDigest(first.baseBlobs), scorer_digest: first.scorerDigest },
  first, now + 9, provisional);
  const row = await env.DB.prepare(
    "SELECT state, reason_code, state_version FROM internal_proof_job WHERE id = ?",
  ).bind(stranded.job_id).first();
  assert.deepEqual({ ...row }, { state: "INFRASTRUCTURE_FAILED", reason_code: "SEASON_CLOSED",
    state_version: 2 });
  const events = (await env.DB.prepare(
    "SELECT sequence, state, reason_code FROM internal_proof_event WHERE job_id = ? ORDER BY sequence",
  ).bind(stranded.job_id).all()).results.map((event) => ({ ...event }));
  assert.deepEqual(events.at(-1), { sequence: 2, state: "INFRASTRUCTURE_FAILED", reason_code: "SEASON_CLOSED" });
  const moved = (await claimInternalProof(env, first, now + 10)).job;
  assert.equal(moved.job_id, waiting.job_id);
  assert.equal(moved.scorer_digest, first.scorerDigest);
});

test("an opening season's job keeps its place but no estimate while the closing queue runs", async () => {
  const env = await setup(3);
  await registerInternalReadiness(env, readiness(), contract, now, null, opening);
  const draining = await submit(env, grant(1), request("closing"), contract, now + 1);
  const waiting = await submit(env, grant(2), openingRequest("opening"), opening, now + 2);
  const behind = await submit(env, grant(3), openingRequest("opening-2"), opening, now + 3);
  // One finished attempt gives the queue a median.
  const claim = (await claimInternalProof(env, contract, now + 4)).job;
  await attachEvidence(env, claim, now + 5);
  await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NOT_FASTER_IN_EVERY_SESSION",
    result: { primary_ratio: 1.01, lower95: 1.0, upper95: 1.02, evidence_digest: sha256(evidenceJson) },
  }, now + 4 + 240_000);
  const later = now + 4 + 240_001;
  await registerInternalReadiness(env, readiness(), contract, later, null, opening);
  const second = await submit(env, grant(1), request("closing-2"), contract, later + 1);
  // The closing contract's job is next for the evaluator: it alone gets an estimate.
  assert.deepEqual((await getInternalProof(env, grant(1), second.job_id, later + 2)).queue,
    { position: 1, ahead: 0, median_job_seconds: 240, eta_seconds: 240, evaluator_running: true });
  // The opening's jobs wait for its first rotation, not for the jobs ahead of them: the evaluator
  // is not running for them, so clients say they keep their place.
  assert.deepEqual((await getInternalProof(env, grant(2), waiting.job_id, later + 2)).queue,
    { position: 1, ahead: 0, median_job_seconds: 240, eta_seconds: null, evaluator_running: false });
  assert.deepEqual((await getInternalProof(env, grant(3), behind.job_id, later + 2)).queue,
    { position: 2, ahead: 1, median_job_seconds: 240, eta_seconds: null, evaluator_running: false });
  assert.equal(draining.state, "QUEUED_FOR_CHECK");
});

test("the evaluator can register every season's campaign", async () => {
  // The 100-bit season's first rotation stopped at pinning on 2026-10-13: readiness's CHECK named
  // only the two earlier campaigns (migration 0046 widened it).
  const env = await setup(1);
  for (const season of SEASONS) {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO internal_proof_readiness (id, campaign_id, campaign_digest, policy_digest, " +
      "scorer_digest, registered_at, expires_at, source_map_digest) VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(season.campaignId, campaign, policy, scorer, now, now + 60_000, "d".repeat(64)).run();
    const row = await env.DB.prepare("SELECT campaign_id FROM internal_proof_readiness WHERE id = 1").first();
    assert.equal(row.campaign_id, season.campaignId);
  }
});

test("the leaderboard follows the contract new jobs enter, with every season's board", async () => {
  const env = await setup(1);
  const response = await worker.fetch(new Request(`${origin}/api/participation/internal/results`), env);
  assert.equal(response.status, 200);
  const board = await response.json();
  assert.equal(board.campaign_id, INTAKE_INTERNAL_CONTRACT.campaignId);
  assert.equal(board.campaign_digest, INTAKE_INTERNAL_CONTRACT.campaignDigest);
  assert.deepEqual(board.seasons.map((season) => [season.campaign_id, season.objective]), [
    ["stwo-privacy-whole-proof-internal-v1", "memory"], ["stwo-privacy-provable-whole-proof-v1", "time"],
    ["stwo-privacy-provable-100-whole-proof-v1", "time"], ["stwo-privacy-mainnet-whole-proof-v1", "time"]]);
  const availability = await worker.fetch(
    new Request(`${origin}/api/participation/internal/availability`), env);
  assert.equal((await availability.json()).campaign_id, INTAKE_INTERNAL_CONTRACT.campaignId);
});

test("the evaluator can withdraw matching readiness immediately and idempotently", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  assert.equal((await internalAvailability(env, contract)).state, "AVAILABLE");
  const withdrawn = await withdrawInternalReadiness(env, readiness(), contract);
  assert.deepEqual(withdrawn, {
    schema_version: 1, state: "NOT_READY", campaign_digest: campaign,
    policy_digest: policy, source_map_digest: mapDigest(contract.baseBlobs),
    scorer_digest: scorer,
  });
  await assert.rejects(claimInternalProof(env, contract, now + 1),
    (error) => error.code === "EVALUATOR_NOT_READY");
  assert.equal((await withdrawInternalReadiness(env, readiness(), contract)).state, "NOT_READY");
  await registerInternalReadiness(env, readiness(), contract, now + 2);
  await assert.rejects(withdrawInternalReadiness(env, {
    ...readiness(), scorer_digest: "d".repeat(64),
  }, contract), (error) => error.code === "REQUEST_INVALID");
  assert.equal((await internalAvailability(env, contract)).state, "AVAILABLE");
});

test("the evaluator can authenticate a terminal result before retention", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now);
  const claimed = await claimInternalProof(env, contract, now + 1);
  await completeInternalProof(env, submitted.job_id, {
    fence: claimed.job.fence, lease_token: claimed.job.lease_token,
    state: "REJECTED", reason_code: "POLICY_REJECTED", result: null,
  }, now + 2);
  assert.deepEqual(await inspectInternalProofForEvaluator(
    env, submitted.job_id, readiness(), contract), {
    schema_version: 1, job_id: submitted.job_id, state: "REJECTED",
    attempt_number: 1, fence: 1, reason_code: "POLICY_REJECTED", evidence_digest: null,
  });
  await assert.rejects(inspectInternalProofForEvaluator(env, submitted.job_id, {
    ...readiness(), campaign_digest: "f".repeat(64),
  }, contract), (error) => error.code === "REQUEST_INVALID");
});

test("evaluator status recovers an expired interrupted attempt for retention", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now);
  const claimed = await claimInternalProof(env, contract, now + 1);
  const recovered = await inspectInternalProofForEvaluator(
    env, submitted.job_id, readiness(), contract,
    claimed.job.lease_expires_at + 1,
  );
  assert.equal(recovered.state, "QUEUED_FOR_CHECK");
  assert.equal(recovered.attempt_number, 1);
  assert.equal(recovered.fence, 1);
  assert.equal(recovered.reason_code, null);
});

test("source-map drift cannot reuse readiness, claim or an active queue", async () => {
  const env = await setup(1);
  const changed = { ...contract, baseBlobs: { [sourcePath]: "f".repeat(40) } };
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  assert.notEqual(submitted.source_map_digest, mapDigest(changed.baseBlobs));
  assert.equal((await internalAvailability(env, changed)).source_map_digest,
    mapDigest(changed.baseBlobs));
  // A client that preflighted under the old map is stale; one naming the new map still
  // cannot queue a patch built on the old base blobs.
  await assert.rejects(submit(env, grant(1), request("new"), changed, now + 2),
    (error) => error.code === "CLIENT_POLICY_STALE" && error.status === 409);
  await assert.rejects(submit(env, grant(1), request("new", {
    source_map_digest: mapDigest(changed.baseBlobs) }), changed, now + 2),
    (error) => error.code === "PATCH_OUTSIDE_POLICY");
  await assert.rejects(submit(env, grant(1), request("policy", {
    policy_digest: "e".repeat(64) }), contract, now + 2),
    (error) => error.code === "CLIENT_POLICY_STALE");
  const { policy_digest: _unnamed, ...unnamed } = request("unnamed");
  await assert.rejects(submit(env, grant(1), unnamed, contract, now + 2),
    (error) => error.code === "REQUEST_INVALID");
  await assert.rejects(claimInternalProof(env, changed, now + 2),
    (error) => error.code === "EVALUATOR_NOT_READY");
  await assert.rejects(registerInternalReadiness(env, readiness(changed.baseBlobs), changed,
    now + 2), (error) => error.code === "ACTIVE_JOBS_USE_OTHER_SCORER");
  const claimed = (await claimInternalProof(env, contract, now + 3)).job;
  assert.equal(claimed.job_id, submitted.job_id);
  assert.equal(claimed.source_map_digest, submitted.source_map_digest);
});

test("source-map identity is independent of object insertion order", async () => {
  const env = await setup(1);
  const secondPath = "crates/stwo/src/prover/backend/simd/fft/rfft.rs";
  const map = { [sourcePath]: baseBlob, [secondPath]: "f".repeat(40) };
  const reordered = { [secondPath]: "f".repeat(40), [sourcePath]: baseBlob };
  assert.equal(mapDigest(map), mapDigest(reordered));
  await registerInternalReadiness(env, readiness(map), { ...contract, baseBlobs: reordered }, now);
  assert.equal((await internalAvailability(env, { ...contract, baseBlobs: map })).state,
    "AVAILABLE");
});

test("owner listing has stable descending keyset pagination", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request("one"), contract, now + 1);
  const second = await submit(env, grant(1), request("two"), contract, now + 1);
  const page = await listInternalProofs(env, grant(1), null, 1);
  assert.equal(page.jobs.length, 1);
  assert.ok(page.next_cursor);
  const next = await listInternalProofs(env, grant(1), page.next_cursor, 1);
  assert.equal(next.jobs.length, 1);
  assert.notEqual(next.jobs[0].job_id, page.jobs[0].job_id);
  assert.deepEqual(new Set([next.jobs[0].job_id, page.jobs[0].job_id]),
    new Set([first.job_id, second.job_id]));
  await assert.rejects(listInternalProofs(env, grant(1), "bad", 1),
    (error) => error.code === "REQUEST_INVALID");
});

test("a signed-in person's browser lists exactly their own whole-proof jobs", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const mine = await submit(env, grant(1), request("mine"), contract, now + 1);
  await submit(env, grant(2), request("theirs"), contract, now + 2);
  const anon = await anonymousAgent(env);
  await submit(env, anon.agent, request("anon"), contract, now + 3);
  const page = await ownedInternalProofs(env, "user-1", null, 50);
  assert.deepEqual(page.jobs.map((job) => job.job_id), [mine.job_id]);
  assert.equal(page.next_cursor, null);
  assert.deepEqual((await ownedInternalProofs(env, "user-3", null, 50)).jobs, []);
  // The shared anonymous account is never a browser owner.
  await assert.rejects(ownedInternalProofs(env, ANONYMOUS_USER_ID, null, 50),
    (error) => error.code === "SIGN_IN_REQUIRED");
  await assert.rejects(ownedInternalProofs(env, "user-1", "bad", 50),
    (error) => error.code === "REQUEST_INVALID");
});

test("owners can follow their ordered evaluator timeline but other owners cannot", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  const claim = (await claimInternalProof(env, contract, now + 2)).job;
  await heartbeatInternalProof(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token, phase: "BUILD",
  }, now + 3);
  const first = await listInternalProofEvents(env, grant(1), submitted.job_id, 0, 2);
  assert.deepEqual(first.events.map((event) => event.reason_code),
    ["AWAITING_EVALUATOR_CHECK", "EVALUATOR_CLAIMED"]);
  assert.equal(first.next_cursor, 2);
  const rest = await listInternalProofEvents(env, grant(1), submitted.job_id,
    first.next_cursor);
  assert.deepEqual(rest.events.map((event) => event.phase), ["BUILD"]);
  assert.equal(rest.next_cursor, null);
  await assert.rejects(listInternalProofEvents(env, grant(2), submitted.job_id),
    (error) => error.code === "NOT_FOUND");
  await assert.rejects(listInternalProofEvents(env, grant(1), submitted.job_id, -1),
    (error) => error.code === "REQUEST_INVALID");
});

test("an owner reads what the autopilot decided about each of their jobs; nobody else does", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const promoted = await submit(env, grant(1), request("promoted"), contract, now + 1);
  const refused = await submit(env, grant(1), request("refused"), contract, now + 2);
  const passed = await submit(env, grant(1), request("passed"), contract, now + 3);
  const waiting = await submit(env, grant(1), request("waiting"), contract, now + 4);
  assert.equal((await getInternalProof(env, grant(1), promoted.job_id)).promotion, null);
  const commit = "7a1b6eae312d3495bb68e5b8768177a0447d2044";
  const record = (job, outcome, fields = {}) => env.DB.prepare(
    "INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, retimed_job_id, " +
    "detail, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).bind(job, outcome, fields.commit ?? null, fields.retimed ?? null, fields.detail ?? null, now + 5).run();
  await record(promoted.job_id, "PROMOTED", { commit });
  await record(refused.job_id, "REFUSED", { detail: "crates/stwo/src/lib.rs:3: std::net (network access)" });
  await record(passed.job_id, "PASSED_OVER", { commit, retimed: waiting.job_id });
  assert.deepEqual((await getInternalProof(env, grant(1), promoted.job_id)).promotion,
    { outcome: "PROMOTED", frontier_commit: commit, retimed_job_id: null, detail: null });
  const listed = new Map((await listInternalProofs(env, grant(1))).jobs
    .map((job) => [job.job_id, job.promotion]));
  assert.deepEqual(listed.get(refused.job_id), { outcome: "REFUSED", frontier_commit: null,
    retimed_job_id: null, detail: "crates/stwo/src/lib.rs:3: std::net (network access)" });
  assert.deepEqual(listed.get(passed.job_id), { outcome: "PASSED_OVER", frontier_commit: commit,
    retimed_job_id: waiting.job_id, detail: null });
  assert.equal(listed.get(waiting.job_id), null);
  const browser = (await ownedInternalProofs(env, "user-1", null, 50)).jobs;
  assert.equal(browser.find((job) => job.job_id === promoted.job_id).promotion.outcome, "PROMOTED");
  await assert.rejects(getInternalProof(env, grant(2), promoted.job_id),
    (error) => error.code === "NOT_FOUND");
  assert.deepEqual((await listInternalProofs(env, grant(2))).jobs, []);
  // A promotion names its frontier and a refusal what its checks reported.
  for (const [outcome, fields] of [["PROMOTED", {}], ["REFUSED", {}], ["REFUSED", { commit }],
    ["PASSED_OVER", {}], ["MERGED", { commit }]]) {
    await assert.rejects(record(waiting.job_id, outcome, fields), /CHECK constraint failed/);
  }
});

test("a season lists its whole record history after its records leave the 20 fastest and the 20 newest", async () => {
  const env = await setup(3);
  await env.DB.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, 1, 0), (?, 1, 0), (?, 1, 0)")
    .bind("user-1", "user-2", "user-3").run();
  await registerInternalReadiness(env, readiness(), contract, now);
  const GiB = 2 ** 30;
  // The season's first result is its first record, and the leanest proof yet; 21 faster results
  // follow, of which only the first is a record and the fifth the next leanest. The first result is
  // then neither among the 20 fastest nor among the 20 newest.
  const runs = [[0.95, 10], ...Array.from({ length: 21 }, (_, i) => [Number((0.9301 + i * 0.0001).toFixed(4)), i === 4 ? 9 : 12])];
  for (const [index, [ratio, peak]] of runs.entries()) {
    const at = now + 10 + index * 10;
    const submitted = await submit(env, grant(1 + (index % 3)), request(`history-${index}`), contract, at);
    const claim = (await claimInternalProof(env, contract, at + 1)).job;
    assert.equal(claim.job_id, submitted.job_id);
    await attachEvidence(env, claim, at + 2);
    await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
      state: "MEASURED_IMPROVEMENT", reason_code: "FASTER_IN_EVERY_SESSION",
      result: { primary_ratio: ratio, lower95: ratio - 0.001, upper95: ratio + 0.001, evidence_digest: sha256(evidenceJson),
        peak_memory_bytes: peak * GiB, frontier_peak_memory_bytes: 13 * GiB } }, at + 3);
  }
  const season = (await publicInternalResults(env, contract)).seasons[0];
  assert.equal(season.objective, "memory");
  assert.equal(season.results.length, 20);
  assert.equal(season.recent.length, 20);
  assert.ok(![...season.results, ...season.recent].some((row) => row.ratio === 0.95), "the first record has left both windows");
  assert.deepEqual(season.records.map((row) => [row.ratio, row.github_login]), [[0.95, "owner1"], [0.9301, "owner2"]]);
  assert.deepEqual(season.memory_records.map((row) => row.peak_memory_bytes / GiB), [10, 9]);
  assert.equal(season.opened_at, season.records[0].evaluated_at);
  // A time season keeps no memory records.
  assert.ok((await publicInternalResults(env, contract)).seasons.slice(1).every((other) => other.memory_records.length === 0));
});

test("the whole-proof leaderboard lists measured results of the exact active contract, fastest first", async () => {
  // Owner 5's observed GitHub login is deliberately bound to a different subject.
  // Even with public-profile consent, that substituted observation must not name the row.
  const env = await setup(5, { 5: "substituted-subject" });
  await env.DB.prepare(
    "INSERT INTO participant_consent (user_id, public_profile, git_credit) " +
    "VALUES (?, 1, 0), (?, 0, 0), (?, 1, 0)",
  ).bind("user-1", "user-2", "user-5").run();
  const measured = (ratio, lower, upper) => ({ primary_ratio: ratio, lower95: lower, upper95: upper,
    evidence_digest: sha256(evidenceJson) });

  // A faster result with the same campaign, policy and scorer but a different
  // source map is an older contract and must not rank beside the active map.
  const oldBlob = "f".repeat(40);
  const oldContract = { ...contract, baseBlobs: { [sourcePath]: oldBlob } };
  const oldPatch = Buffer.from([
    `diff --git a/${sourcePath} b/${sourcePath}`,
    `index ${oldBlob}..${"e".repeat(40)} 100644`,
    `--- a/${sourcePath}`,
    `+++ b/${sourcePath}`,
    "@@ -1 +1 @@", "-old", "+new", "",
  ].join("\n"));
  const oldRequest = { campaign_digest: campaign, policy_digest: policy,
    source_map_digest: mapDigest(oldContract.baseBlobs), idempotency_key: "old-map",
    patch_sha256: sha256(oldPatch), patch_base64: oldPatch.toString("base64"),
    changed_paths: [sourcePath], agent: "Old agent", model: "Old model" };
  await registerInternalReadiness(env, readiness(oldContract.baseBlobs), oldContract, now - 20);
  const oldSubmitted = await submit(env, grant(4), oldRequest, oldContract, now - 19);
  const oldClaim = (await claimInternalProof(env, oldContract, now - 18)).job;
  assert.equal(oldClaim.job_id, oldSubmitted.job_id);
  await attachEvidence(env, oldClaim, now - 17);
  await completeInternalProof(env, oldClaim.job_id, { fence: oldClaim.fence,
    lease_token: oldClaim.lease_token, state: "MEASURED_IMPROVEMENT",
    reason_code: "FASTER_IN_EVERY_SESSION", result: measured(0.9, 0.89, 0.91) }, now - 16);

  await registerInternalReadiness(env, readiness(), contract, now);
  for (const [owner, state, reason, result, at] of [
    [1, "VALID_NOT_FASTER", "NOT_FASTER_IN_EVERY_SESSION", measured(1.003, 0.999, 1.006), now + 10],
    [2, "MEASURED_IMPROVEMENT", "FASTER_IN_EVERY_SESSION", measured(0.9665, 0.9591, 0.974), now + 20],
    [3, "INCONCLUSIVE", "INSUFFICIENT_PRIMARY_EVIDENCE", { evidence_digest: sha256(evidenceJson) }, now + 30],
    [5, "VALID_NOT_FASTER", "NOT_FASTER_IN_EVERY_SESSION", measured(0.98, 0.97, 0.99), now + 40],
  ]) {
    const submitted = await submit(env, grant(owner), request(`key-${owner}`), contract, at);
    const claim = (await claimInternalProof(env, contract, at + 1)).job;
    assert.equal(claim.job_id, submitted.job_id);
    await attachEvidence(env, claim, at + 2);
    await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
      state, reason_code: reason, result }, at + 3);
  }
  const board = await publicInternalResults(env, contract);
  assert.equal(board.truth_label, "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS");
  assert.deepEqual(board.frontier, { commit: contract.frontier.commit, ratio: contract.frontier.ratio });
  // Owner 2 hid their profile; owner 5's observation has the wrong subject; owner 3 was inconclusive.
  assert.deepEqual(board.results.map((row) => [row.status, row.ratio, row.github_login, row.harness]), [
    ["MEASURED_IMPROVEMENT", 0.9665, null, null],
    ["VALID_NOT_FASTER", 0.98, null, null],
    ["VALID_NOT_FASTER", 1.003, "owner1", "Agent"],
  ]);
  assert.deepEqual(board.results[0].ratio_ci95, [0.9591, 0.974]);
  // `recent` lists timed results newest first, so a slow recent result is never hidden.
  assert.deepEqual(board.recent.map((row) => row.ratio), [0.98, 0.9665, 1.003]);
  for (const row of board.results) {
    assert.deepEqual(Object.keys(row).sort(), ["evaluated_at", "frontier_peak_memory_bytes",
      "github_login", "harness", "measured_against", "measured_ratio", "measured_ratio_ci95",
      "model", "model_authority", "peak_memory_bytes", "ratio", "ratio_ci95", "reason_code",
      "result_digest", "status"]);
    assert.equal(row.peak_memory_bytes, null);
    assert.equal(row.measured_against, contract.frontier.commit);
    assert.equal(row.measured_ratio, row.ratio);
  }
  // Results without peak memory, from evaluators before it was reported, are on no memory board.
  assert.deepEqual(board.memory_boards.map((cap) => [cap.cap_bytes / 2 ** 30, cap.results.length]),
    [[10, 0], [8, 0], [6, 0], [4, 0]]);
  // The fixture's season comes first and repeats the top-level leaderboard under its campaign and
  // objective; after it, every other season a retired contract belongs to.
  const listed = SEASONS.filter((season, index) => index === 0 || EARLIER_INTERNAL_CONTRACTS.some(
    (retired) => season.frontiers.some((entry) => entry.campaign_digest === retired.campaignDigest)));
  assert.deepEqual(board.seasons.map((season) => [season.campaign_id, season.objective]),
    listed.map((season) => [season.campaignId, season.objective]));
  assert.deepEqual(board.seasons.slice(0, 1).map((season) => [season.campaign_id, season.objective]),
    [["stwo-privacy-whole-proof-internal-v1", "memory"]]);
  assert.deepEqual(board.seasons[0].results, board.results);
  assert.deepEqual(board.seasons[0].recent, board.recent);
  assert.deepEqual(board.seasons[0].memory_boards, board.memory_boards);
  assert.deepEqual(board.seasons[0].frontier, board.frontier);
  // After a rotation the frontier is the old contract's best result: a new result's measured
  // ratio is against it, and the board ranks both contracts in time vs the unmodified prover.
  const rotated = { ...contract, scorerDigest: "e".repeat(64),
    frontier: { commit: "8".repeat(40), ratio: 0.9665 } };
  await registerInternalReadiness(env, { ...readiness(), scorer_digest: rotated.scorerDigest },
    rotated, now + 50);
  const next = await submit(env, grant(1), request("after-rotation"), rotated, now + 51);
  const nextClaim = (await claimInternalProof(env, rotated, now + 52)).job;
  assert.equal(nextClaim.job_id, next.job_id);
  await attachEvidence(env, nextClaim, now + 53);
  await completeInternalProof(env, nextClaim.job_id, { fence: nextClaim.fence,
    lease_token: nextClaim.lease_token, state: "MEASURED_IMPROVEMENT",
    reason_code: "FASTER_IN_EVERY_SESSION", result: { ...measured(0.98, 0.975, 0.985),
      peak_memory_bytes: 9 * 2 ** 30, frontier_peak_memory_bytes: 11 * 2 ** 30 } }, now + 54);
  const chained = await publicInternalResults(env, rotated, [{ campaignDigest: campaign,
    policyDigest: policy, sourceMapDigest: mapDigest(contract.baseBlobs), scorerDigest: scorer,
    frontier: contract.frontier }]);
  assert.deepEqual(chained.results.map((row) => [row.status, row.ratio, row.measured_ratio,
    row.measured_against]), [
    ["MEASURED_IMPROVEMENT", 0.9665 * 0.98, 0.98, "8".repeat(40)],
    ["MEASURED_IMPROVEMENT", 0.9665, 0.9665, "9".repeat(40)],
    ["VALID_NOT_FASTER", 0.98, 0.98, "9".repeat(40)],
    ["VALID_NOT_FASTER", 1.003, 1.003, "9".repeat(40)],
  ]);
  assert.deepEqual(chained.results[0].ratio_ci95, [0.9665 * 0.975, 0.9665 * 0.985]);
  assert.deepEqual(chained.results[0].measured_ratio_ci95, [0.975, 0.985]);
  assert.equal(chained.results[0].peak_memory_bytes, 9 * 2 ** 30);
  assert.equal(chained.results[0].frontier_peak_memory_bytes, 11 * 2 ** 30);
  assert.deepEqual(chained.memory_boards.map((cap) => cap.results.map((row) => row.ratio)),
    [[0.9665 * 0.98], [], [], []]);
  // A memory board ranks by time whatever the speed: a slower result that fits a cap tops it.
  const lean = await submit(env, grant(2), request("lean-but-slow"), rotated, now + 55);
  const leanClaim = (await claimInternalProof(env, rotated, now + 56)).job;
  assert.equal(leanClaim.job_id, lean.job_id);
  await attachEvidence(env, leanClaim, now + 57);
  await completeInternalProof(env, leanClaim.job_id, { fence: leanClaim.fence,
    lease_token: leanClaim.lease_token, state: "VALID_NOT_FASTER",
    reason_code: "NOT_FASTER_IN_EVERY_SESSION", result: { ...measured(1.02, 1.015, 1.025),
      peak_memory_bytes: 6 * 2 ** 30, frontier_peak_memory_bytes: 11 * 2 ** 30 } }, now + 58);
  // A result over every cap is on none; one that peaked exactly at a cap fits it.
  for (const [key, peak, frontierPeak] of [["fat", 12, 11], ["at-cap", 8, 11]]) {
    const job = await submit(env, grant(3), request(key), rotated, now + 59);
    const claim = (await claimInternalProof(env, rotated, now + 60)).job;
    assert.equal(claim.job_id, job.job_id);
    await attachEvidence(env, claim, now + 61);
    await completeInternalProof(env, claim.job_id, { fence: claim.fence,
      lease_token: claim.lease_token, state: "VALID_NOT_FASTER",
      reason_code: "NOT_FASTER_IN_EVERY_SESSION", result: { ...measured(1.001, 0.996, 1.006),
        peak_memory_bytes: Math.round(peak * 2 ** 30),
        frontier_peak_memory_bytes: frontierPeak * 2 ** 30 } },
    now + 62);
  }
  // An INCONCLUSIVE job that reported its peaks is on the boards it fits, after every timed
  // result, with no time; it never joins the speed board.
  const untimed = await submit(env, grant(3), request("lean-untimed"), rotated, now + 63);
  const untimedClaim = (await claimInternalProof(env, rotated, now + 64)).job;
  assert.equal(untimedClaim.job_id, untimed.job_id);
  await attachEvidence(env, untimedClaim, now + 65);
  await completeInternalProof(env, untimedClaim.job_id, { fence: untimedClaim.fence,
    lease_token: untimedClaim.lease_token, state: "INCONCLUSIVE",
    reason_code: "PRIMARY_UNRESOLVED_OR_SPLIT", result: { evidence_digest: sha256(evidenceJson),
      peak_memory_bytes: 7 * 2 ** 30, frontier_peak_memory_bytes: 11 * 2 ** 30 } }, now + 66);
  const leanBoard = await publicInternalResults(env, rotated, []);
  assert.deepEqual(leanBoard.memory_boards.map((cap) => cap.results.map((row) =>
    row.peak_memory_bytes / 2 ** 30)), [[9, 8, 6, 7], [8, 6, 7], [6], []]);
  const untimedRow = leanBoard.memory_boards[0].results[3];
  assert.deepEqual([untimedRow.status, untimedRow.ratio, untimedRow.ratio_ci95,
    untimedRow.measured_ratio, untimedRow.measured_ratio_ci95, untimedRow.frontier_peak_memory_bytes],
  ["INCONCLUSIVE", null, null, null, null, 11 * 2 ** 30]);
  assert.equal(leanBoard.results.length, 4);
  // Without the retired contract listed, only the rotated contract's results show.
  assert.deepEqual((await publicInternalResults(env, rotated, [])).results.map((row) => row.ratio),
    [0.9665 * 0.98, 0.9665 * 1.001, 0.9665 * 1.001, 0.9665 * 1.02]);
  await env.DB.prepare("UPDATE participant_consent SET public_profile = 0 WHERE user_id = ?")
    .bind("user-1").run();
  const withdrawn = await publicInternalResults(env, contract);
  assert.equal(withdrawn.results.find((row) => row.ratio === 1.003).github_login, null);
  assert.equal(withdrawn.results.find((row) => row.ratio === 1.003).harness, null);
  await env.DB.prepare("UPDATE participant_consent SET public_profile = 1 WHERE user_id = ?")
    .bind("user-1").run();
  // A result measured under another scorer never ranks beside the active contract's.
  assert.deepEqual((await publicInternalResults(env, { ...contract, scorerDigest: "d".repeat(64) })).results, []);

  await withLiveContract(contract, async () => {
    const response = await worker.fetch(new Request(`${origin}/api/participation/internal/results`), env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await response.json(), board);
    const queried = await worker.fetch(
      new Request(`${origin}/api/participation/internal/results?user=user-2`), env);
    assert.equal(queried.status, 400);
  });
});

test("the whole-proof results route fails closed for an invalid contract or storage outage", async () => {
  const env = await setup(1);
  await withLiveContract({ ...contract, campaignDigest: null }, async () => {
    const invalidContract = await worker.fetch(
      new Request(`${origin}/api/participation/internal/results`), env);
    assert.equal(invalidContract.status, 503);
    assert.equal((await invalidContract.json()).error.code, "INTERNAL_POLICY_NOT_READY");
  });
  await withLiveContract(contract, async () => {
    const failedEnv = { ...env, DB: {
      prepare: () => { throw new Error("synthetic storage outage"); },
      batch: env.DB.batch.bind(env.DB),
    } };
    const storageFailure = await worker.fetch(
      new Request(`${origin}/api/participation/internal/results`), failedEnv);
    assert.equal(storageFailure.status, 503);
    assert.equal((await storageFailure.json()).error.code, "INTAKE_UNAVAILABLE");
  });
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first()).n, 0);
  assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_event").first()).n, 0);
});

test("one evaluator lease runs at a time; stale completion cannot change a result", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request("first"), contract, now + 1);
  await submit(env, grant(2), request("second"), contract, now + 2);
  const claimed = (await claimInternalProof(env, contract, now + 3)).job;
  assert.equal(claimed.job_id, first.job_id);
  assert.equal(Buffer.from(claimed.patch_base64, "base64").toString(), patch.toString());
  assert.equal((await claimInternalProof(env, contract, now + 4)).job, null);
  await heartbeatInternalProof(env, claimed.job_id, {
    fence: claimed.fence, lease_token: claimed.lease_token, phase: "MEASURE",
  }, now + 5);
  await attachEvidence(env, claimed, now + 5);
  const done = await completeInternalProof(env, claimed.job_id, {
    fence: claimed.fence, lease_token: claimed.lease_token,
    state: "MEASURED_IMPROVEMENT", reason_code: "CI_CLEARS_FLOOR",
    result: { primary_ratio: 0.98, lower95: 0.97, upper95: 0.99,
      evidence_digest: sha256(evidenceJson) },
  }, now + 6);
  assert.equal(done.state, "MEASURED_IMPROVEMENT");
  assert.equal(done.result.primary_ratio, 0.98);
  await assert.rejects(completeInternalProof(env, claimed.job_id, {
    fence: claimed.fence, lease_token: claimed.lease_token,
    state: "REJECTED", reason_code: "LATE", result: null,
  }, now + 7), (error) => error.code === "LEASE_STALE");
  assert.equal((await getInternalProof(env, grant(1), first.job_id)).state,
    "MEASURED_IMPROVEMENT");
  const next = (await claimInternalProof(env, contract, now + 8)).job;
  assert.ok(next);
  assert.notEqual(next.job_id, first.job_id);
  const events = await env.DB.prepare(
    "SELECT sequence, state, phase, reason_code FROM internal_proof_event " +
    "WHERE job_id = ? ORDER BY sequence",
  ).bind(first.job_id).all();
  assert.deepEqual(events.results.map((row) => [row.sequence, row.state, row.phase]), [
    [1, "QUEUED_FOR_CHECK", null], [2, "RUNNING", "ADMISSION"],
    [3, "RUNNING", "MEASURE"], [4, "RUNNING", "MEASURE"],
    [5, "MEASURED_IMPROVEMENT", null],
  ]);
  assert.equal(events.results[2].reason_code, "PHASE_CHANGED");
  assert.equal(events.results[3].reason_code, "EVIDENCE_STORED");
  assert.deepEqual((await getInternalProofEvidence(env, grant(1), first.job_id)).evidence,
    JSON.parse(evidenceJson));
  await assert.rejects(getInternalProofEvidence(env, grant(2), first.job_id),
    (error) => error.code === "NOT_FOUND");
  await assert.rejects(env.DB.prepare(
    "UPDATE internal_proof_event SET phase = 'BUILD' WHERE job_id = ? AND sequence = 3",
  ).bind(first.job_id).run(), /internal proof event immutable/);
  await assert.rejects(env.DB.prepare(
    "DELETE FROM internal_proof_event WHERE job_id = ? AND sequence = 3",
  ).bind(first.job_id).run(), /internal proof event immutable/);
});

test("the next owner is served before one owner takes a second slot", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  await submit(env, grant(1), request("owner-one-first"), contract, now + 1);
  await submit(env, grant(1), request("owner-one-second"), contract, now + 2);
  const other = await submit(env, grant(2), request("owner-two"), contract, now + 3);
  const first = (await claimInternalProof(env, contract, now + 4)).job;
  await completeInternalProof(env, first.job_id, {
    fence: first.fence, lease_token: first.lease_token,
    state: "REJECTED", reason_code: "POLICY_REJECTED", result: null,
  }, now + 5);
  assert.equal((await claimInternalProof(env, contract, now + 6)).job.job_id, other.job_id);
});

test("ten owners queue past twenty jobs and each gets a first turn before second jobs", async () => {
  const env = await setup(11);
  await registerInternalReadiness(env, readiness(), contract, now);
  const firstJobs = new Set();
  let at = now + 1;
  for (let owner = 1; owner <= 10; owner += 1) {
    firstJobs.add((await submit(
      env, grant(owner), request(`owner-${owner}-first`), contract, at++,
    )).job_id);
    await submit(
      env, grant(owner), request(`owner-${owner}-second`), contract, at++,
    );
  }
  // Twenty jobs wait, and intake stays open (migration 0041).
  assert.equal((await internalAvailability(env, contract)).state, "AVAILABLE");
  const eleventh = await submit(env, grant(11), request("owner-11-first"), contract, at++);
  assert.equal(eleventh.state, "QUEUED_FOR_CHECK");
  firstJobs.add(eleventh.job_id);

  const firstRound = new Set();
  for (let turn = 0; turn < 11; turn += 1) {
    const claimed = (await claimInternalProof(env, contract, at++)).job;
    assert.ok(claimed);
    firstRound.add(claimed.job_id);
    await completeInternalProof(env, claimed.job_id, {
      fence: claimed.fence, lease_token: claimed.lease_token,
      state: "REJECTED", reason_code: "POLICY_REJECTED", result: null,
    }, at++);
  }
  assert.deepEqual(firstRound, firstJobs);
});

test("an invalid measured result does not consume the evaluator lease", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  const claim = (await claimInternalProof(env, contract, now + 2)).job;
  await attachEvidence(env, claim, now + 3);
  await assert.rejects(completeInternalProof(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token,
    state: "MEASURED_IMPROVEMENT", reason_code: "CI_CLEARS_FLOOR",
    result: { primary_ratio: 0.98, lower95: 0.97, upper95: 1.01,
      evidence_digest: sha256(evidenceJson) },
  }, now + 3), (error) => error.code === "REQUEST_INVALID");
  const valid = { primary_ratio: 0.98, lower95: 0.97, upper95: 0.985,
    evidence_digest: sha256(evidenceJson) };
  for (const memory of [{ peak_memory_bytes: 2 ** 30 }, { peak_memory_bytes: 0,
    frontier_peak_memory_bytes: 2 ** 30 }, { peak_memory_bytes: 1.5,
    frontier_peak_memory_bytes: 2 ** 30 }, { peak_memory_bytes: "1",
    frontier_peak_memory_bytes: 2 ** 30 }]) {
    await assert.rejects(completeInternalProof(env, claim.job_id, {
      fence: claim.fence, lease_token: claim.lease_token,
      state: "MEASURED_IMPROVEMENT", reason_code: "CI_CLEARS_FLOOR",
      result: { ...valid, ...memory },
    }, now + 3), (error) => error.code === "REQUEST_INVALID");
  }
  assert.equal((await getInternalProof(env, grant(1), submitted.job_id)).state, "RUNNING");
  await completeInternalProof(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token,
    state: "INCONCLUSIVE", reason_code: "UNCERTAIN_INTERVAL",
    result: { evidence_digest: sha256(evidenceJson) },
  }, now + 4);
  const done = await getInternalProof(env, grant(1), submitted.job_id);
  assert.equal(done.state, "INCONCLUSIVE");
  assert.deepEqual(done.result, { evidence_digest: sha256(evidenceJson) });
});

test("measured status requires a stored, immutable, owner-readable evidence receipt", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  const claim = (await claimInternalProof(env, contract, now + 2)).job;
  const terminal = { fence: claim.fence, lease_token: claim.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NO_GAIN",
    result: { primary_ratio: 1.01, lower95: 1, upper95: 1.02,
      evidence_digest: sha256(evidenceJson) } };
  await assert.rejects(getInternalProofEvidence(env, grant(1), submitted.job_id),
    (error) => error.code === "EVIDENCE_NOT_READY");
  await assert.rejects(completeInternalProof(env, claim.job_id, terminal, now + 3),
    (error) => error.code === "EVIDENCE_NOT_STORED");
  await assert.rejects(storeInternalProofEvidence(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token,
    evidence_json: evidenceJson, evidence_sha256: "f".repeat(64),
  }, now + 3), (error) => error.code === "DIGEST_MISMATCH");
  assert.equal((await attachEvidence(env, claim, now + 3)).idempotent_replay, false);
  assert.equal((await attachEvidence(env, claim, now + 4)).idempotent_replay, true);
  await assert.rejects(storeInternalProofEvidence(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token,
    evidence_json: '{"other":true}', evidence_sha256: sha256('{"other":true}'),
  }, now + 4), (error) => error.code === "EVIDENCE_CONFLICT");
  await assert.rejects(env.DB.prepare(
    "UPDATE internal_proof_evidence SET evidence_json = ? WHERE job_id = ? AND fence = ?",
  ).bind('{"other":true}', claim.job_id, claim.fence).run(),
  /internal proof evidence immutable/);
  await assert.rejects(getInternalProofEvidence(env, grant(2), submitted.job_id),
    (error) => error.code === "NOT_FOUND");
  const result = await completeInternalProof(env, claim.job_id, terminal, now + 5);
  assert.equal(result.evidence_digest, sha256(evidenceJson));
  assert.deepEqual((await getInternalProofEvidence(env, grant(1), submitted.job_id)).evidence,
    JSON.parse(evidenceJson));
});

test("claim refuses stored patch bytes that no longer match their digest", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  await env.DB.prepare("UPDATE internal_proof_job SET patch_bytes = ? WHERE id = ?")
    .bind(Buffer.from("changed"), submitted.job_id).run();
  const claimed = await claimInternalProof(env, contract, now + 2);
  assert.equal(claimed.job, null);
  assert.equal(claimed.failed_job_id, submitted.job_id);
  const result = await getInternalProof(env, grant(1), submitted.job_id);
  assert.equal(result.state, "INFRASTRUCTURE_FAILED");
  assert.equal(result.reason_code, "PATCH_BYTES_CHANGED");
});

test("equivalent measured results have one canonical digest", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  await submit(env, grant(1), request("first"), contract, now + 1);
  await submit(env, grant(1), request("second"), contract, now + 2);
  const one = (await claimInternalProof(env, contract, now + 3)).job;
  await attachEvidence(env, one, now + 3);
  const first = await completeInternalProof(env, one.job_id, {
    fence: one.fence, lease_token: one.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NO_GAIN",
    result: { primary_ratio: 1.01, lower95: 1, upper95: 1.02,
      evidence_digest: sha256(evidenceJson) },
  }, now + 4);
  const two = (await claimInternalProof(env, contract, now + 5)).job;
  await attachEvidence(env, two, now + 5);
  const second = await completeInternalProof(env, two.job_id, {
    fence: two.fence, lease_token: two.lease_token,
    state: "VALID_NOT_FASTER", reason_code: "NO_GAIN",
    result: { evidence_digest: sha256(evidenceJson), upper95: 1.02,
      lower95: 1, primary_ratio: 1.01 },
  }, now + 6);
  assert.equal(first.result_digest, second.result_digest);
});

test("a submitter withdraws their own queued job; a claimed one runs on", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request("withdraw-1"), contract, now + 1);
  const second = await submit(env, grant(1), request("withdraw-2"), contract, now + 2);
  // Never another participant's job: it reads as not found, as a read does.
  await assert.rejects(withdrawInternalProof(env, grant(2), first.job_id, {}, now + 3),
    (error) => error.code === "NOT_FOUND");
  await assert.rejects(withdrawInternalProof(env, grant(1), first.job_id, { reason: "x" }, now + 3),
    (error) => error.code === "REQUEST_INVALID");
  const withdrawn = await withdrawInternalProof(env, grant(1), first.job_id, {}, now + 3);
  assert.deepEqual([withdrawn.state, withdrawn.reason_code, withdrawn.state_version],
    ["REJECTED", "WITHDRAWN", 2]);
  assert.deepEqual((await listInternalProofEvents(env, grant(1), first.job_id)).events
    .map((event) => [event.sequence, event.state, event.reason_code]),
  [[1, "QUEUED_FOR_CHECK", "AWAITING_EVALUATOR_CHECK"], [2, "REJECTED", "WITHDRAWN"]]);
  await assert.rejects(withdrawInternalProof(env, grant(1), first.job_id, {}, now + 4),
    (error) => error.code === "JOB_NOT_QUEUED");
  // The evaluator skips the withdrawn job, and a job it has claimed cannot be withdrawn.
  const claimed = (await claimInternalProof(env, contract, now + 5)).job;
  assert.equal(claimed.job_id, second.job_id);
  await assert.rejects(withdrawInternalProof(env, grant(1), second.job_id, {}, now + 6),
    (error) => error.code === "JOB_NOT_QUEUED");
  assert.equal((await getInternalProof(env, grant(1), second.job_id)).state, "RUNNING");
  // Through the route, with the submitter's own bearer grant.
  const third = await submit(env, grant(1), request("withdraw-3"), contract, now + 7);
  const response = await worker.fetch(new Request(
    `${origin}/api/participation/internal/submissions/${third.job_id}/withdraw`, {
      method: "POST", body: "{}",
      headers: { Origin: origin, Authorization: "Bearer pfast1_token-1",
        "Content-Type": "application/json" } }), env);
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal((await response.json()).reason_code, "WITHDRAWN");
});

test("a job the evaluator lost can be withdrawn or replaced, and its lost attempt reports nothing", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await submit(env, grant(1), request("lost-1"), contract, now + 1);
  const lost = (await claimInternalProof(env, contract, now + 2)).job;
  assert.equal(lost.job_id, first.job_id);
  // Under a live lease the job runs on.
  await assert.rejects(withdrawInternalProof(env, grant(1), first.job_id, {}, now + 3),
    (error) => error.code === "JOB_NOT_QUEUED");
  // Past its lease (the evaluator stopped, or a window took the host) the job only waits for the
  // next claim to retry it, and its owner may end it instead.
  const expired = now + 2 + INTERNAL_PROOF.leaseMs + 1;
  await assert.rejects(withdrawInternalProof(env, grant(2), first.job_id, {}, expired),
    (error) => error.code === "NOT_FOUND");
  const withdrawn = await withdrawInternalProof(env, grant(1), first.job_id, {}, expired);
  assert.deepEqual([withdrawn.state, withdrawn.reason_code, withdrawn.state_version],
    ["REJECTED", "WITHDRAWN", 4]);
  // The lost lease stays on the record, where the autopilot's health check finds it.
  assert.deepEqual((await listInternalProofEvents(env, grant(1), first.job_id)).events.slice(-2)
    .map((event) => [event.sequence, event.state, event.reason_code, event.recorded_at]),
  [[3, "QUEUED_FOR_CHECK", "LEASE_EXPIRED_RETRY", expired], [4, "REJECTED", "WITHDRAWN", expired]]);
  const row = await env.DB.prepare(
    "SELECT lease_owner_digest, lease_expires_at FROM internal_proof_job WHERE id = ?",
  ).bind(first.job_id).first();
  assert.deepEqual([row.lease_owner_digest, row.lease_expires_at], [null, null]);
  // The lost attempt can no longer report, and the next claim does not bring the job back.
  await assert.rejects(heartbeatInternalProof(env, first.job_id, {
    fence: lost.fence, lease_token: lost.lease_token, phase: "BUILD" }, expired + 1),
  (error) => error.code === "LEASE_STALE");
  await registerInternalReadiness(env, readiness(), contract, expired + 2);
  const second = await submit(env, grant(1), request("lost-2"), contract, expired + 3);
  assert.equal((await claimInternalProof(env, contract, expired + 4)).job.job_id, second.job_id);
  assert.equal((await getInternalProof(env, grant(1), first.job_id)).state, "REJECTED");
  // A replacing submission ends a lost job the same way.
  const later = expired + 4 + INTERNAL_PROOF.leaseMs + 1;
  const fresh = await submit(env, grant(1), request("lost-3", { replaces: second.job_id }), contract, later);
  assert.deepEqual([fresh.state, fresh.replaced], ["QUEUED_FOR_CHECK", second.job_id]);
  const replaced = await getInternalProof(env, grant(1), second.job_id);
  assert.deepEqual([replaced.state, replaced.reason_code], ["REJECTED", "REPLACED"]);
  assert.deepEqual((await listInternalProofEvents(env, grant(1), second.job_id)).events.slice(-2)
    .map((event) => event.reason_code), ["LEASE_EXPIRED_RETRY", "REPLACED"]);
});

test("a replacing submission ends the queued job it names; a started one keeps running", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const old = await submit(env, grant(1), request("replace-old"), contract, now + 1);
  const replacing = request("replace-new", { replaces: old.job_id });
  const fresh = await submit(env, grant(1), replacing, contract, now + 2);
  assert.deepEqual([fresh.state, fresh.replaced], ["QUEUED_FOR_CHECK", old.job_id]);
  const ended = await getInternalProof(env, grant(1), old.job_id);
  assert.deepEqual([ended.state, ended.reason_code, ended.state_version], ["REJECTED", "REPLACED", 2]);
  assert.deepEqual((await listInternalProofEvents(env, grant(1), old.job_id)).events.at(-1)
    .reason_code, "REPLACED");
  // A retry of the same request replays and ends nothing twice.
  const replay = await submit(env, grant(1), replacing, contract, now + 3);
  assert.deepEqual([replay.job_id, replay.idempotent_replay], [fresh.job_id, true]);
  assert.equal((await listInternalProofEvents(env, grant(1), old.job_id)).events.length, 2);
  // Once the evaluator claimed the job it names, both stay: the new one queues, the old one
  // runs to its result.
  const running = (await claimInternalProof(env, contract, now + 4)).job;
  assert.equal(running.job_id, fresh.job_id);
  const later = await submit(env, grant(1), request("replace-later", { replaces: fresh.job_id }),
    contract, now + 5);
  assert.deepEqual([later.state, later.replaced], ["QUEUED_FOR_CHECK", null]);
  assert.equal((await getInternalProof(env, grant(1), fresh.job_id)).state, "RUNNING");
  // Another participant's job is refused before anything is stored.
  const before = await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first("n");
  await assert.rejects(submit(env, grant(2), request("replace-foreign", { replaces: later.job_id }),
    contract, now + 6), (error) => error.code === "NOT_FOUND");
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first("n"), before);
  await assert.rejects(submit(env, grant(1), request("replace-bad", { replaces: "../x" }), contract,
    now + 7), (error) => error.code === "REQUEST_INVALID");
});

test("expired work retries once, then fails honestly; old fence stays invalid", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  const first = (await claimInternalProof(env, contract, now + 2)).job;
  await registerInternalReadiness(env, readiness(), contract,
    now + INTERNAL_PROOF.leaseMs + 4);
  const second = (await claimInternalProof(env, contract,
    now + INTERNAL_PROOF.leaseMs + 5)).job;
  assert.equal(second.job_id, submitted.job_id);
  assert.equal(second.fence, first.fence + 1);
  await assert.rejects(heartbeatInternalProof(env, first.job_id, {
    fence: first.fence, lease_token: first.lease_token, phase: "PROOF",
  }, now + INTERNAL_PROOF.leaseMs + 6), (error) => error.code === "LEASE_STALE");
  await registerInternalReadiness(env, readiness(), contract,
    now + 2 * INTERNAL_PROOF.leaseMs + 7);
  assert.equal((await claimInternalProof(env, contract,
    now + 2 * INTERNAL_PROOF.leaseMs + 8)).job, null);
  const final = await getInternalProof(env, grant(1), submitted.job_id);
  assert.equal(final.state, "INFRASTRUCTURE_FAILED");
  assert.equal(final.reason_code, "LEASE_EXPIRED");
  assert.equal(final.attempt_number, 2);
  // The frontier autopilot puts a job that failed on our side back in the queue (REQUEUE_SQL);
  // migration 0038 writes its event in the same statement, so the next claim follows on.
  const later = now + 2 * INTERNAL_PROOF.leaseMs + 9;
  await env.DB.prepare(
    "UPDATE internal_proof_job SET state = 'QUEUED_FOR_CHECK', phase = NULL, reason_code = NULL, " +
    "attempt_number = 0, state_version = state_version + 1, updated_at = ? WHERE id = ?",
  ).bind(later, submitted.job_id).run();
  const requeued = await listInternalProofEvents(env, grant(1), submitted.job_id);
  assert.deepEqual(requeued.events.at(-1).reason_code, "INFRASTRUCTURE_REQUEUED");
  assert.equal(requeued.events.at(-1).state, "QUEUED_FOR_CHECK");
  await registerInternalReadiness(env, readiness(), contract, later + 1);
  const third = (await claimInternalProof(env, contract, later + 2)).job;
  assert.equal(third.job_id, submitted.job_id);
  assert.equal(third.attempt_number, 1);
  assert.equal(third.fence, second.fence + 1);
});

test("a retry keeps the first attempt's evidence and can store its own", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const submitted = await submit(env, grant(1), request(), contract, now + 1);
  const first = (await claimInternalProof(env, contract, now + 2)).job;
  await attachEvidence(env, first, now + 3);
  await registerInternalReadiness(env, readiness(), contract,
    now + INTERNAL_PROOF.leaseMs + 4);
  const second = (await claimInternalProof(env, contract,
    now + INTERNAL_PROOF.leaseMs + 5)).job;
  assert.equal(second.fence, first.fence + 1);
  await assert.rejects(storeInternalProofEvidence(env, first.job_id, {
    fence: first.fence, lease_token: first.lease_token,
    evidence_json: evidenceJson, evidence_sha256: sha256(evidenceJson),
  }, now + INTERNAL_PROOF.leaseMs + 6), (error) => error.code === "LEASE_STALE");
  const newEvidence = '{"attempt":2}';
  await storeInternalProofEvidence(env, second.job_id, {
    fence: second.fence, lease_token: second.lease_token,
    evidence_json: newEvidence, evidence_sha256: sha256(newEvidence),
  }, now + INTERNAL_PROOF.leaseMs + 6);
  const old = await env.DB.prepare(
    "SELECT evidence_json FROM internal_proof_evidence WHERE job_id = ? AND fence = ?",
  ).bind(submitted.job_id, first.fence).first();
  assert.equal(old.evidence_json, evidenceJson);
  assert.equal((await getInternalProofEvidence(env, grant(1), submitted.job_id)).evidence_digest,
    sha256(newEvidence));
});

// A finished Falcon job the agent submitted, as falcon.ts stores one.
async function falconJob(env, agent, id) {
  await env.DB.prepare(
    "INSERT INTO falcon_job (id, kind, campaign_id, user_id, subject, grant_id, agent_instance_id, idempotency_key, " +
    "request_digest, patch_digest, patch_bytes, state, created_at, updated_at) " +
    "VALUES (?, 'SCORE', 'falcon-512-gas-v1', ?, ?, ?, 'agent', ?, ?, ?, ?, 'DONE', ?, ?)",
  ).bind(id, agent.userId, agent.subject, agent.grantId, `key-${id}`, sha256(id), sha256(`patch-${id}`),
    new Uint8Array([1]), now, now).run();
}
const falconOwner = (env, id) => env.DB.prepare("SELECT user_id, grant_id FROM falcon_job WHERE id = ?").bind(id).first();

async function anonymousAgent(env) {
  const issued = await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null });
  const agent = await bearerGrant(env, new Request(`${origin}/x`, {
    headers: { Authorization: `Bearer ${issued.access_token}` },
  }), "patches:submit", { allowAnonymous: true });
  return { token: issued.access_token, issued, agent };
}

test("approving an agent's sign-in link alone puts its unnamed results under the approver", async () => {
  const env = await setup(1);
  await env.DB.prepare("INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, 1, 0)")
    .bind("user-1").run();
  await registerInternalReadiness(env, readiness(), contract, now);
  const anon = await anonymousAgent(env);
  const job = await submitInternalProof(env, anon.agent, request("anon-claim"), contract, now + 1);
  // Its Falcon results move with it (2026-10-21: five stayed anonymous after their owner signed in).
  await falconJob(env, anon.agent, "fj_anon_claim");
  // The agent starts its sign-in carrying its anonymous grant.
  await assert.rejects(createDeviceAuthorization(env, "pvfast-cli", "pfast1_not-a-grant", UNKNOWN_CLIENT),
    (error) => error.code === "ANONYMOUS_UNKNOWN");
  const started = await createDeviceAuthorization(env, "pvfast-cli", anon.token, UNKNOWN_CLIENT);
  assert.equal(started.claims_on_approval, true);
  const plain = await createDeviceAuthorization(env, "pvfast-cli", undefined, UNKNOWN_CLIENT);
  assert.equal(plain.claims_on_approval, false);
  // The approval page says what approving will name.
  const preview = await previewDeviceAuthorization(env, "user-1", started.user_code);
  assert.equal(preview.request.unclaimed_jobs, 2);
  assert.equal((await previewDeviceAuthorization(env, "user-1", plain.user_code)).request.unclaimed_jobs, 0);
  // Approving moves the job: the person reads it, the anonymous agent no longer does, and the
  // leaderboard names it under the person's consented login.
  const decision = await decideDeviceAuthorization(env, "user-1", "1", 1, started.user_code, true);
  assert.deepEqual(decision, { schema_version: 1, decision: "APPROVED", claimed_jobs: 2 });
  assert.equal((await falconOwner(env, "fj_anon_claim")).user_id, "user-1");
  assert.equal((await getInternalProof(env, grant(1), job.job_id)).job_id, job.job_id);
  await assert.rejects(getInternalProof(env, anon.agent, job.job_id), (error) => error.code === "NOT_FOUND");
  const claim = (await claimInternalProof(env, contract, now + 2)).job;
  await attachEvidence(env, claim, now + 3);
  await completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
    state: "MEASURED_IMPROVEMENT", reason_code: "FASTER_IN_EVERY_SESSION",
    result: { primary_ratio: 0.95, lower95: 0.94, upper95: 0.96, evidence_digest: sha256(evidenceJson) } }, now + 4);
  const board = await publicInternalResults(env, contract);
  assert.deepEqual(board.results.map((row) => [row.status, row.github_login]), [["MEASURED_IMPROVEMENT", "owner1"]]);
  // The anchor that holds the job is never a usable terminal: it is not listed as active.
  const anchors = await env.DB.prepare(
    "SELECT state FROM participation_grant WHERE id = (SELECT claimed_grant_id FROM device_authorization WHERE user_code = ?)",
  ).bind(started.user_code.replace("-", "")).first();
  assert.equal(anchors.state, "REVOKED");
  // The agent, if still alive, redeems as before and learns what the approval already named;
  // its anonymous grant still works for anything it submits meanwhile, and the client's own
  // claim call moves that too.
  const later = await submitInternalProof(env, anon.agent, request("anon-later"), contract, now + 5);
  const redeemed = await redeemDeviceCode(env, "pvfast-cli", started.device_code);
  assert.equal(redeemed.claimed_jobs, 2);
  const userGrant = await bearerGrant(env, new Request(`${origin}/x`, {
    headers: { Authorization: `Bearer ${redeemed.access_token}` } }), "patches:submit");
  assert.deepEqual(await claimAnonymousWork(env, userGrant, { anonymous_token: anon.token }),
    { schema_version: 1, claimed_jobs: 1 });
  assert.equal((await getInternalProof(env, userGrant, later.job_id)).job_id, later.job_id);
});

test("an agent nobody signed in yet submits and follows only its own whole-proof jobs", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const first = await anonymousAgent(env);
  const second = await anonymousAgent(env);
  assert.equal(first.issued.anonymous, true);
  assert.equal(first.issued.scope, "patches:submit submissions:read bulletin:write");
  assert.equal(first.agent.userId, ANONYMOUS_USER_ID);
  const job = await submit(env, first.agent, request("anon-1"), contract, now + 1);
  assert.equal(job.state, "QUEUED_FOR_CHECK");
  assert.equal((await getInternalProof(env, first.agent, job.job_id)).job_id, job.job_id);
  assert.equal((await listInternalProofs(env, first.agent)).jobs.length, 1);
  // Another anonymous agent shares the account but not the jobs.
  await assert.rejects(getInternalProof(env, second.agent, job.job_id),
    (error) => error.code === "NOT_FOUND");
  await assert.rejects(listInternalProofEvents(env, second.agent, job.job_id),
    (error) => error.code === "NOT_FOUND");
  assert.equal((await listInternalProofs(env, second.agent)).jobs.length, 0);
  // Every route that has not opted in refuses an anonymous grant.
  await assert.rejects(bearerGrant(env, new Request(`${origin}/x`, {
    headers: { Authorization: `Bearer ${first.token}` },
  }), "patches:submit"), (error) => error.code === "SIGN_IN_REQUIRED" && error.status === 403);
  // A route that opts in still checks the scope: anonymous grants post, but cannot claim.
  await assert.rejects(bearerGrant(env, new Request(`${origin}/x`, {
    headers: { Authorization: `Bearer ${first.token}` },
  }), "claims:write", { allowAnonymous: true }), (error) => error.code === "SCOPE_MISSING");
});

test("signing in claims an anonymous agent's jobs and retires its grant", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const anonymous = await anonymousAgent(env);
  const other = await anonymousAgent(env);
  const job = await submit(env, anonymous.agent, request("anon-claim"), contract, now + 1);
  const kept = await submit(env, other.agent, request("anon-other"), contract, now + 2);
  await falconJob(env, anonymous.agent, "fj_claimed");
  await falconJob(env, other.agent, "fj_kept");
  await assert.rejects(claimAnonymousWork(env, other.agent, { anonymous_token: anonymous.token }),
    (error) => error.code === "SIGN_IN_REQUIRED");
  await assert.rejects(claimAnonymousWork(env, grant(1), { anonymous_token: "pfast1_unknown" }),
    (error) => error.code === "NOT_FOUND");
  for (const body of [{}, { anonymous_token: 1 }, { anonymous_token: anonymous.token, x: 1 },
    { anonymous_token: "token" }]) {
    await assert.rejects(claimAnonymousWork(env, grant(1), body),
      (error) => error.code === "REQUEST_INVALID");
  }
  assert.deepEqual(await claimAnonymousWork(env, grant(1), { anonymous_token: anonymous.token }),
    { schema_version: 1, claimed_jobs: 2 });
  assert.deepEqual({ ...(await falconOwner(env, "fj_claimed")) }, { user_id: "user-1", grant_id: "grant-1" });
  assert.equal((await falconOwner(env, "fj_kept")).user_id, ANONYMOUS_USER_ID);
  const claimed = await getInternalProof(env, grant(1), job.job_id);
  assert.equal(claimed.job_id, job.job_id);
  const row = await env.DB.prepare(
    "SELECT user_id, subject, grant_id FROM internal_proof_job WHERE id = ?",
  ).bind(job.job_id).first();
  assert.deepEqual({ ...row }, { user_id: "user-1", subject: "1", grant_id: "grant-1" });
  // The other anonymous agent's job stays anonymous and the claimed grant is retired.
  assert.equal((await env.DB.prepare("SELECT user_id FROM internal_proof_job WHERE id = ?")
    .bind(kept.job_id).first("user_id")), ANONYMOUS_USER_ID);
  await assert.rejects(bearerGrant(env, new Request(`${origin}/x`, {
    headers: { Authorization: `Bearer ${anonymous.token}` },
  }), "submissions:read", { allowAnonymous: true }), (error) => error.code === "GRANT_REVOKED");
  assert.deepEqual(await claimAnonymousWork(env, grant(2), { anonymous_token: anonymous.token }),
    { schema_version: 1, claimed_jobs: 0 });
});

test("an owner's daily limit is the one cap left on intake", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  for (let index = 0; index < 20; index += 1) {
    await submit(env, grant(1), request(`day-${index}`), contract, now + 1 + index);
  }
  await assert.rejects(submit(env, grant(1), request("day-20"), contract, now + 30),
    (error) => error.code === "QUEUE_FULL" && error.status === 429);
});

test("anonymous agents queue past the old four slots and grant issuance stays bounded", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  for (let index = 0; index < 5; index += 1) {
    const { agent } = await anonymousAgent(env);
    await submit(env, agent, request(`slot-${index}`), contract, now + 1 + index);
  }
  await submit(env, grant(1), request("own-1"), contract, now + 11);
  const issued = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM participation_grant WHERE user_id = ?",
  ).bind(ANONYMOUS_USER_ID).first("n");
  for (let index = issued; index < 60; index += 1) await issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null });
  await assert.rejects(issueAnonymousGrant(env, "pvfast-cli", undefined, { client: UNKNOWN_CLIENT, network: null }),
    (error) => error.code === "RATE_LIMITED" && error.status === 429);
  await assert.rejects(issueAnonymousGrant(env, "other-client", undefined, { client: UNKNOWN_CLIENT, network: null }),
    (error) => error.code === "CLIENT_UNKNOWN");
});

test("every pinned contract times against a frontier the published history names", async () => {
  // Each season's history (site/data/frontier-history*.json) is generated from the fork; a
  // contract that names a frontier commit, ratio or campaign digest no history holds would
  // publish results measured against a frontier nobody can trace.
  const frontiers = SEASONS.flatMap((season) => season.frontiers);
  for (const contract of [...EARLIER_INTERNAL_CONTRACTS, ACTIVE_INTERNAL_CONTRACT, INTAKE_INTERNAL_CONTRACT]) {
    const entry = frontiers.find((frontier) => frontier.commit === contract.frontier.commit
      && frontier.campaign_digest === contract.campaignDigest);
    assert.ok(entry, `contract frontier ${contract.frontier.commit.slice(0, 8)} is in a history`);
    assert.equal(entry.ratio, contract.frontier.ratio);
  }
  // New jobs are timed against the newest frontier of the season they enter. A closed season's
  // history can end past its last contract: 66670df7 was promoted as the memory season closed.
  const intake = SEASONS.find((season) => season.campaignId === INTAKE_INTERNAL_CONTRACT.campaignId);
  assert.equal(intake.frontiers.at(-1).commit, INTAKE_INTERNAL_CONTRACT.frontier.commit);
});

test("a signed-in whole-proof submission names its owner's own LEAD from the lead campaign", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const refused = async (body, code, owner = grant(1)) => assert.rejects(
    submitInternalProof(env, owner, body, contract, now + 1), (error) => error.code === code);
  await refused(request("no-lead"), "LEAD_REQUIRED");
  await refused({ ...request("null-lead"), proposal_id: null }, "LEAD_REQUIRED");
  // Another account's lead, admitted or not, and an unknown one are refused alike.
  await refused({ ...request("other"), proposal_id: leads.get(grant(2).userId) }, "PROPOSAL_PENDING");
  await refused({ ...request("other-pending"),
    proposal_id: await proposedLead(env.DB, grant(2), graphCampaign) }, "PROPOSAL_PENDING");
  await refused({ ...request("unknown"), proposal_id: "lead-unknown" }, "PROPOSAL_PENDING");
  // The owner's own: a SOURCE or a lead from another campaign, admitted or not, is no lead
  // here, and a rejected lead is final. Its own pending lead queues (tests below).
  await refused({ ...request("source"),
    proposal_id: await admittedLead(env.DB, grant(1), graphCampaign, { recordType: "SOURCE" }) },
  "LEAD_REQUIRED");
  await refused({ ...request("pending-source"),
    proposal_id: await proposedLead(env.DB, grant(1), graphCampaign, { recordType: "SOURCE" }) },
  "LEAD_REQUIRED");
  await refused({ ...request("pending-elsewhere"),
    proposal_id: await proposedLead(env.DB, grant(1), "e".repeat(64)) }, "LEAD_REQUIRED");
  const rejected = await proposedLead(env.DB, grant(1), graphCampaign);
  await env.DB.prepare("UPDATE participation_proposal SET state = 'REJECTED', decided_at = ? WHERE id = ?")
    .bind(now, rejected).run();
  await refused({ ...request("rejected"), proposal_id: rejected }, "PROPOSAL_REJECTED");
  for (const proposal of [7, "", "a b", "x".repeat(129)]) {
    await refused({ ...request("bad"), proposal_id: proposal }, "REQUEST_INVALID");
  }
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job").first("n"), 0);

  const job = await submit(env, grant(1), request("with-lead"), contract, now + 2);
  assert.equal(job.proposal_id, leads.get(grant(1).userId));
  assert.equal(job.record_id, null);
  assert.equal((await getInternalProof(env, grant(1), job.job_id)).proposal_id, job.proposal_id);
  // The lead is part of the request: the same key with another lead is a conflict.
  const second = await admittedLead(env.DB, grant(1), graphCampaign);
  await refused({ ...request("with-lead"), proposal_id: second }, "IDEMPOTENCY_CONFLICT");
  assert.equal((await submit(env, grant(1), request("with-lead"), contract, now + 3))
    .idempotent_replay, true);

  // The database never rewrites a job's lead; the Worker owns whether one is required (0033).
  await assert.rejects(env.DB.prepare("UPDATE internal_proof_job SET proposal_id = ? WHERE id = ?")
    .bind(second, job.job_id).run(), /internal proof lead immutable/);
  await assert.rejects(env.DB.prepare(
    "UPDATE internal_proof_job SET record_id = ? WHERE id = ?",
  ).bind(`rgr1_${"a".repeat(64)}`, job.job_id).run(), /internal proof record immutable/);
  await env.DB.prepare(
    "INSERT INTO internal_proof_job (id, user_id, subject, grant_id, agent_instance_id, " +
    "idempotency_key, request_digest, campaign_digest, policy_digest, source_map_digest, " +
    "scorer_digest, patch_digest, patch_bytes, changed_paths, state, state_version, " +
    "attempt_number, fence, created_at, updated_at) SELECT 'direct', user_id, subject, " +
    "grant_id, agent_instance_id, 'direct', request_digest, campaign_digest, policy_digest, " +
    "source_map_digest, scorer_digest, patch_digest, patch_bytes, changed_paths, " +
    "'QUEUED_FOR_CHECK', 1, 0, 0, created_at, updated_at FROM internal_proof_job WHERE id = ?",
  ).bind(job.job_id).run();
  assert.equal((await env.DB.prepare("SELECT proposal_id FROM internal_proof_job WHERE id = 'direct'")
    .first()).proposal_id, null);
});

test("until the contract names a lead campaign, a signed-in job names no lead", async () => {
  const env = await setup(1);
  const closed = { ...contract, leadCampaign: null };
  await registerInternalReadiness(env, readiness(), closed, now);
  assert.equal((await internalAvailability(env, closed)).leads_open, false);
  assert.equal((await internalAvailability(env, contract)).leads_open, true);
  // A lead admitted in the graph cannot be named while leads are closed.
  await assert.rejects(submitInternalProof(env, grant(1),
    { ...request("closed-lead"), proposal_id: leads.get(grant(1).userId) }, closed, now + 2),
  (error) => error.code === "LEADS_NOT_OPEN");
  const job = await submitInternalProof(env, grant(1), request("closed"), closed, now + 3);
  assert.equal(job.proposal_id, null);
  assert.equal((await submitInternalProof(env, grant(1), request("closed"), closed, now + 4))
    .idempotent_replay, true);
});

test("a whole-proof lead must come from the contract's lead campaign", async () => {
  const env = await setup(1);
  const elsewhere = { ...contract, leadCampaign: "e".repeat(64) };
  await registerInternalReadiness(env, readiness(), elsewhere, now);
  // The fixture lead is admitted and published in graph campaign d, not e.
  await assert.rejects(submitInternalProof(env, grant(1),
    { ...request("wrong-campaign"), proposal_id: leads.get(grant(1).userId) }, elsewhere, now + 1),
  (error) => error.code === "LEAD_REQUIRED");
  await assert.rejects(submitInternalProof(env, grant(1), request("no-lead"), elsewhere, now + 2),
    (error) => error.code === "LEAD_REQUIRED");
});

test("an anonymous whole-proof submission names no lead and stays off the graph", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const anonymous = await anonymousAgent(env);
  await assert.rejects(submitInternalProof(env, anonymous.agent,
    { ...request("anon-lead"), proposal_id: leads.get(grant(1).userId) }, contract, now + 1),
  (error) => error.code === "SIGN_IN_REQUIRED");
  const job = await submit(env, anonymous.agent, request("anon"), contract, now + 2);
  assert.equal(job.proposal_id, null);
});

// A job ends with a result the evaluator reports no evidence for, freeing the lane.
async function finish(env, claim, at) {
  return completeInternalProof(env, claim.job_id, { fence: claim.fence, lease_token: claim.lease_token,
    state: "REJECTED", reason_code: "BUILD_FAILED", result: null }, at);
}

test("a job may name its own lead before admission: it waits, and the claim passes it over", async () => {
  const env = await setup(2);
  await registerInternalReadiness(env, readiness(), contract, now);
  const pending = await proposedLead(env.DB, grant(1), graphCampaign);
  const waiting = await submit(env, grant(1), { ...request("waiting"), proposal_id: pending },
    contract, now + 1);
  assert.equal(waiting.state, "QUEUED_FOR_CHECK");
  assert.equal(waiting.proposal_id, pending);
  assert.deepEqual((await listInternalProofEvents(env, grant(1), waiting.job_id)).events
    .map((event) => [event.state, event.reason_code]),
  [["QUEUED_FOR_CHECK", "AWAITING_LEAD_ADMISSION"]]);
  assert.equal((await submit(env, grant(1), { ...request("waiting"), proposal_id: pending },
    contract, now + 2)).idempotent_replay, true);
  // It holds no place in the queue, and nobody counts it ahead of them.
  const other = await submit(env, grant(2), request("other"), contract, now + 2);
  assert.equal("queue" in await getInternalProof(env, grant(1), waiting.job_id, now + 3), false);
  assert.deepEqual((await getInternalProof(env, grant(2), other.job_id, now + 3)).queue,
    { position: 1, ahead: 0, median_job_seconds: null, eta_seconds: null, evaluator_running: true });
  // Older, and its owner never served, it is still passed over, as it is for its own
  // owner's next job, whose lead is admitted.
  const first = (await claimInternalProof(env, contract, now + 4)).job;
  assert.equal(first.job_id, other.job_id);
  await finish(env, first, now + 5);
  const own = await submit(env, grant(1), request("own"), contract, now + 6);
  const second = (await claimInternalProof(env, contract, now + 7)).job;
  assert.equal(second.job_id, own.job_id);
  await finish(env, second, now + 8);
  assert.equal((await claimInternalProof(env, contract, now + 9)).job, null);
  // Admitted but not yet published, the lead still waits.
  await env.DB.prepare("UPDATE participation_proposal SET state = 'ADMITTED', decided_at = ? WHERE id = ?")
    .bind(now + 10, pending).run();
  assert.equal((await claimInternalProof(env, contract, now + 11)).job, null);
  // Published: the job runs at the first claim strictly after the admission.
  await admitLead(env.DB, pending, now + 12);
  assert.equal((await claimInternalProof(env, contract, now + 12)).job, null);
  const claimed = (await claimInternalProof(env, contract, now + 13)).job;
  assert.equal(claimed.job_id, waiting.job_id);
  assert.deepEqual((await listInternalProofEvents(env, grant(1), waiting.job_id)).events
    .map((event) => [event.sequence, event.state, event.reason_code]),
  [[1, "QUEUED_FOR_CHECK", "AWAITING_LEAD_ADMISSION"], [2, "RUNNING", "EVALUATOR_CLAIMED"]]);
});

test("the jobs waiting for a lead the admitter rejects end REJECTED with LEAD_REJECTED", async () => {
  const env = { ...await setup(1), PARTICIPATION_PUBLISH_SECRET: "fixture-maintainer-secret-0000000000000000" };
  await registerInternalReadiness(env, readiness(), contract, now);
  const lead = await proposedLead(env.DB, grant(1), graphCampaign);
  const waiting = [];
  for (const key of ["wait-1", "wait-2"]) {
    waiting.push(await submit(env, grant(1), { ...request(key), proposal_id: lead }, contract,
      now + 1 + waiting.length));
  }
  const decide = (body) => worker.fetch(new Request(`${origin}/api/participation/admin/decision`, {
    method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json",
      "X-Maintainer-Token": env.PARTICIPATION_PUBLISH_SECRET } }), env);
  const decided = await decide({ kind: "proposal", id: lead, admit: false, reason: "not a lead" });
  assert.equal(decided.status, 200, await decided.clone().text());
  for (const job of waiting) {
    const ended = await getInternalProof(env, grant(1), job.job_id);
    assert.deepEqual([ended.state, ended.reason_code, ended.state_version],
      ["REJECTED", "LEAD_REJECTED", 2]);
    assert.deepEqual((await listInternalProofEvents(env, grant(1), job.job_id)).events
      .map((event) => [event.sequence, event.state, event.reason_code]),
    [[1, "QUEUED_FOR_CHECK", "AWAITING_LEAD_ADMISSION"], [2, "REJECTED", "LEAD_REJECTED"]]);
  }
  assert.equal((await claimInternalProof(env, contract, now + 4)).job, null);
  // The rejected lead takes no new job; a job naming no lead still queues.
  assert.equal((await submit(env, grant(1), request("third"), contract, now + 5)).state,
    "QUEUED_FOR_CHECK");
  await assert.rejects(submit(env, grant(1), { ...request("after"), proposal_id: lead }, contract,
    now + 6), (error) => error.code === "PROPOSAL_REJECTED");
  // A second decision finds nothing to decide and moves nothing.
  assert.equal((await decide({ kind: "proposal", id: lead, admit: false, reason: "again" })).status, 404);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_event WHERE reason_code = "
    + "'LEAD_REJECTED'").first("n"), 2);

  // A rejection landing between intake's check and its insert takes no job either.
  const raced = await proposedLead(env.DB, grant(1), graphCampaign);
  const racing = { ...env, DB: { prepare: env.DB.prepare.bind(env.DB), batch: async (statements) => {
    await env.DB.prepare("UPDATE participation_proposal SET state = 'REJECTED' WHERE id = ?").bind(raced).run();
    return env.DB.batch(statements);
  } } };
  await assert.rejects(submitInternalProof(racing, grant(1), { ...request("raced"), proposal_id: raced },
    contract, now + 7), (error) => error.code === "PROPOSAL_REJECTED");
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_job WHERE proposal_id = ?")
    .bind(raced).first("n"), 0);
  assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_event e WHERE NOT EXISTS "
    + "(SELECT 1 FROM internal_proof_job j WHERE j.id = e.job_id)").first("n"), 0);
});

// The memory season's last pinned contract, active or retired: the memory-rule cases below are
// measured under it, so they keep their meaning when another season's contract is active.
function memoryContract() {
  const active = { campaignDigest: ACTIVE_INTERNAL_CONTRACT.campaignDigest,
    policyDigest: ACTIVE_INTERNAL_CONTRACT.policyDigest,
    sourceMapDigest: mapDigest(ACTIVE_INTERNAL_CONTRACT.baseBlobs),
    scorerDigest: ACTIVE_INTERNAL_CONTRACT.scorerDigest, frontier: ACTIVE_INTERNAL_CONTRACT.frontier };
  return [...EARLIER_INTERNAL_CONTRACTS, active]
    .filter((pinned) => contractObjective(pinned.campaignDigest) === "memory").at(-1);
}

// A measured whole-proof job of owner 1 under the memory season's last contract, its lead a v2 LEAD.
async function measuredWholeProof(env, key, state, result, at) {
  const lead = leads.get(grant(1).userId);
  const recordId = (await env.DB.prepare("SELECT record_id FROM participation_proposal WHERE id = ?")
    .bind(lead).first()).record_id;
  await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE record_id = ?")
    .bind(JSON.stringify({ schema_version: 2, record_id: recordId, record_type: "LEAD",
      title: "Fixture lead", campaign_id: "fixture-campaign", campaign_digest: graphCampaign,
      biomes: [] }), recordId).run();
  const job = await submit(env, grant(1), request(key), contract, at);
  const claim = (await claimInternalProof(env, contract, at + 1)).job;
  await attachEvidence(env, claim, at + 1);
  const done = await completeInternalProof(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token, state,
    reason_code: state === "MEASURED_IMPROVEMENT" ? "FASTER_IN_EVERY_SESSION" : "STOPPED_NOT_FASTER",
    result: { ...result, evidence_digest: sha256(evidenceJson) },
  }, at + 2);
  // Measured under the test contract; the graph admits only a pinned one, all four digests.
  const pinned = memoryContract();
  await env.DB.prepare("UPDATE internal_proof_job SET campaign_digest = ?, policy_digest = ?, "
    + "source_map_digest = ?, scorer_digest = ? WHERE id = ?")
    .bind(pinned.campaignDigest, pinned.policyDigest, pinned.sourceMapDigest, pinned.scorerDigest,
      job.job_id).run();
  // The fixture leads are published; the graph head is their last sequence.
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
    + "SELECT ?, ?, MAX(sequence), ? FROM published_graph_record WHERE true "
    + "ON CONFLICT(campaign_digest) DO NOTHING",
  ).bind(graphCampaign, "f".repeat(64), now).run();
  return { job, done, leadRecord: recordId };
}
async function head(env) {
  return (await env.DB.prepare("SELECT snapshot_id FROM publication_state").first()).snapshot_id;
}

test("a measured whole-proof job that tests a lead becomes one EXPERIMENT", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const faster = await measuredWholeProof(env, "faster", "MEASURED_IMPROVEMENT",
    { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98 }, now + 1);
  const exported = await wholeProofCandidates(env, graphCampaign);
  assert.deepEqual(exported.rows.map((row) => row.job_id), [faster.job.job_id]);
  assert.equal(exported.rows[0].proposal_record_id, faster.leadRecord);
  assert.equal("patch_bytes" in exported.rows[0], false);

  const body = { campaign_digest: graphCampaign, expected_snapshot_id: await head(env),
    job_id: faster.job.job_id, result_digest: faster.done.result_digest };
  for (const bad of [{ ...body, extra: 1 }, { ...body, job_id: "x" }, { ...body, result_digest: "0" }]) {
    await assert.rejects(admitWholeProofExperiment(env, bad), (error) => error.code === "REQUEST_INVALID");
  }
  await assert.rejects(admitWholeProofExperiment(env, { ...body, result_digest: "0".repeat(64) }),
    (error) => error.code === "EXPERIMENT_SOURCE_CONFLICT");
  const admitted = await admitWholeProofExperiment(env, body);
  const stored = await env.DB.prepare("SELECT record_json FROM published_graph_record WHERE record_id = ?")
    .bind(admitted.record_id).first();
  const record = JSON.parse(stored.record_json);
  assert.equal(record.campaign_digest, graphCampaign);
  assert.equal(record.campaign_id, "fixture-campaign");
  assert.deepEqual(record.parents.map((edge) => edge.edge_type), ["TESTS", "SUPPORTS"]);
  assert.equal(record.payload.attempt_record_digest, faster.done.result_digest);
  assert.equal(record.author.contributor, "github-1");
  assert.match(record.payload.finding,
    new RegExp(`frontier ${memoryContract().frontier.commit.slice(0, 8)}'s time`));
  assert.equal((await getInternalProof(env, grant(1), faster.job.job_id)).record_id, admitted.record_id);
  // Admitted once: the job leaves the export and a replay conflicts.
  assert.equal((await wholeProofCandidates(env, graphCampaign)).rows.length, 0);
  await assert.rejects(admitWholeProofExperiment(env, { ...body, expected_snapshot_id: admitted.snapshot_id }),
    (error) => error.code === "EXPERIMENT_SOURCE_CONFLICT");
  // A stale snapshot or another campaign is refused before any write.
  await assert.rejects(admitWholeProofExperiment(env, { ...body, expected_snapshot_id: null }),
    (error) => error.code === "SNAPSHOT_STALE");
  await assert.rejects(admitWholeProofExperiment(env, { ...body, campaign_digest: "e".repeat(64) }),
    (error) => error.code === "CAMPAIGN_UNKNOWN");

  // The public feed serves the exact result bytes the record binds.
  const feed = await wholeProofGraphResults(env, graphCampaign, 0);
  assert.equal(feed.rows.length, 1);
  assert.equal(sha256(`provably.fast/internal-result/v1\0${feed.rows[0].result_json}`),
    record.payload.attempt_record_digest);
  assert.deepEqual(Object.keys(feed.rows[0]).sort(), ["campaign_digest", "created_at", "job_id",
    "model_label", "patch_digest", "reason_code", "result_digest", "result_json", "state"]);
  // A job sent after its lead's admission keeps its intake time as its attempt's.
  assert.equal(feed.rows[0].created_at, faster.job.created_at);
});

test("a job sent before its lead's admission enters the graph from its first claim", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const lead = await proposedLead(env.DB, grant(1), graphCampaign);
  const job = await submit(env, grant(1), { ...request("early"), proposal_id: lead }, contract, now + 1);
  await admitLead(env.DB, lead, now + 2);
  const recordId = (await env.DB.prepare("SELECT record_id FROM participation_proposal WHERE id = ?")
    .bind(lead).first()).record_id;
  await env.DB.prepare("UPDATE published_graph_record SET record_json = ? WHERE record_id = ?")
    .bind(JSON.stringify({ schema_version: 2, record_id: recordId, record_type: "LEAD",
      title: "Fixture lead", campaign_id: "fixture-campaign", campaign_digest: graphCampaign,
      biomes: [] }), recordId).run();
  const claim = (await claimInternalProof(env, contract, now + 3)).job;
  assert.equal(claim.job_id, job.job_id);
  await attachEvidence(env, claim, now + 3);
  const done = await completeInternalProof(env, claim.job_id, {
    fence: claim.fence, lease_token: claim.lease_token, state: "MEASURED_IMPROVEMENT",
    reason_code: "FASTER_IN_EVERY_SESSION",
    result: { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98, evidence_digest: sha256(evidenceJson) },
  }, now + 4);
  await env.DB.prepare("UPDATE internal_proof_job SET campaign_digest = ?, policy_digest = ?, "
    + "source_map_digest = ?, scorer_digest = ? WHERE id = ?")
    .bind(ACTIVE_INTERNAL_CONTRACT.campaignDigest, ACTIVE_INTERNAL_CONTRACT.policyDigest,
      mapDigest(ACTIVE_INTERNAL_CONTRACT.baseBlobs), ACTIVE_INTERNAL_CONTRACT.scorerDigest,
      job.job_id).run();
  await env.DB.prepare(
    "INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at) "
    + "SELECT ?, ?, MAX(sequence), ? FROM published_graph_record WHERE true",
  ).bind(graphCampaign, "f".repeat(64), now).run();
  // Its attempt began at the claim, after the admission; intake came before it.
  const [row] = (await wholeProofCandidates(env, graphCampaign)).rows;
  assert.deepEqual([row.job_id, row.created_at, row.proposal_admitted_at], [job.job_id, now + 3, now + 2]);
  const admitted = await admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
    expected_snapshot_id: await head(env), job_id: job.job_id, result_digest: done.result_digest });
  const feed = await wholeProofGraphResults(env, graphCampaign, 0);
  assert.deepEqual(feed.rows.map((item) => [item.job_id, item.created_at]), [[job.job_id, now + 3]]);
  assert.equal((await getInternalProof(env, grant(1), job.job_id)).record_id, admitted.record_id);
});

test("a not-faster whole-proof job refutes its lead; other outcomes never publish", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const slower = await measuredWholeProof(env, "slower", "VALID_NOT_FASTER",
    { primary_ratio: 1.0, lower95: 0.99, upper95: 1.01 }, now + 1);
  const admitted = await admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
    expected_snapshot_id: await head(env), job_id: slower.job.job_id,
    result_digest: slower.done.result_digest });
  const record = JSON.parse((await env.DB.prepare(
    "SELECT record_json FROM published_graph_record WHERE record_id = ?",
  ).bind(admitted.record_id).first()).record_json);
  assert.equal(record.parents[1].edge_type, "REFUTES");
  assert.match(record.payload.finding, /says nothing about other frontiers/);
  const inconclusive = await measuredWholeProof(env, "unclear", "INCONCLUSIVE", {}, now + 10);
  assert.equal((await wholeProofCandidates(env, graphCampaign)).rows.length, 0);
  assert.equal(inconclusive.done.state, "INCONCLUSIVE");
});

test("a job whose patch is already in its frontier publishes nothing and leaves its lead without a verdict", async () => {
  // Job 0a5943be resubmitted the patch promoted as 55720f34 and was timed against 55720f34 itself.
  const history = JSON.parse(await readFile(
    new URL("../../../research/discovery/site/data/frontier-history.json", import.meta.url)));
  const lineage = history.frontiers.slice(0, history.frontiers.findIndex(
    (entry) => entry.commit === memoryContract().frontier.commit) + 1);
  for (const [key, patch] of [["promoted-here", lineage.at(-1).patch_sha256],
    ["promoted-earlier", lineage.at(-3).patch_sha256]]) {
    const env = await setup(1);
    await registerInternalReadiness(env, readiness(), contract, now);
    const job = await measuredWholeProof(env, key, "VALID_NOT_FASTER",
      { primary_ratio: 1.0, lower95: 0.99, upper95: 1.01 }, now + 1);
    await env.DB.prepare("UPDATE internal_proof_job SET patch_digest = ? WHERE id = ?")
      .bind(patch, job.job.job_id).run();
    assert.deepEqual((await wholeProofCandidates(env, graphCampaign)).rows, [], key);
    await assert.rejects(admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
      expected_snapshot_id: await head(env), job_id: job.job.job_id,
      result_digest: job.done.result_digest }), (error) => error.code === "PATCH_IN_FRONTIER", key);
    assert.equal(await env.DB.prepare("SELECT COUNT(*) AS n FROM published_graph_record "
      + "WHERE record_json LIKE '%\"EXPERIMENT\"%'").first("n"), 0, key);
  }
});

test("a job that needs less memory supports its lead; one slower than the unmodified prover refutes it", async () => {
  const gib = 2 ** 30;
  // A job may take up to 1 / (the pinned frontier's time against the unmodified prover) of the
  // frontier's time. The cases sit on either side of that limit, so a rotation that repins the
  // frontier never changes which way they fall: on 2026-10-09 a fixed 1.85 broke the pinning
  // step when 0e80cbf9 (0.94 of the unmodified prover's time) replaced 754321f3 (0.5143).
  const limit = 1 / memoryContract().frontier.ratio;
  const around = (upper95) => ({ primary_ratio: upper95 - 0.01, lower95: upper95 - 0.02, upper95 });
  for (const [key, score, edge] of [
    ["lean", around(Math.min(1.01, limit * 0.98)), "SUPPORTS"],
    ["lean-slower", around(limit * 0.99), "SUPPORTS"],
    ["lean-too-slow", around(limit * 1.02), "REFUTES"],
  ]) {
    const env = await setup(1);
    await registerInternalReadiness(env, readiness(), contract, now);
    const job = await measuredWholeProof(env, key, "VALID_NOT_FASTER", { ...score,
      peak_memory_bytes: 9 * gib, frontier_peak_memory_bytes: 10 * gib }, now + 1);
    const admitted = await admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
      expected_snapshot_id: await head(env), job_id: job.job.job_id, result_digest: job.done.result_digest });
    const record = JSON.parse((await env.DB.prepare(
      "SELECT record_json FROM published_graph_record WHERE record_id = ?",
    ).bind(admitted.record_id).first()).record_json);
    assert.equal(record.parents[1].edge_type, edge, key);
    assert.match(record.payload.finding, /a peak of 9\.00 GiB against its 10\.00 GiB/);
  }
});

test("only a job measured under a pinned contract can enter the graph", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const faster = await measuredWholeProof(env, "faster", "MEASURED_IMPROVEMENT",
    { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98 }, now + 1);
  await env.DB.prepare("UPDATE internal_proof_job SET campaign_digest = ? WHERE id = ?")
    .bind("a".repeat(64), faster.job.job_id).run();
  await assert.rejects(admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
    expected_snapshot_id: await head(env), job_id: faster.job.job_id,
    result_digest: faster.done.result_digest }),
  (error) => error.code === "CONTRACT_UNKNOWN");
  // Result bytes that no longer match their digest are corrupt intake, never published.
  await env.DB.prepare("UPDATE internal_proof_job SET campaign_digest = ?, result_json = ? WHERE id = ?")
    .bind(memoryContract().campaignDigest,
      '{"primary_ratio":0.5,"lower95":0.4,"upper95":0.6,"evidence_digest":"x"}', faster.job.job_id).run();
  await assert.rejects(admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
    expected_snapshot_id: await head(env), job_id: faster.job.job_id,
    result_digest: faster.done.result_digest }),
  (error) => error.code === "INTAKE_CORRUPT");
  assert.equal((await wholeProofGraphResults(env, graphCampaign, 0)).rows.length, 0);
});

test("the Worker writes the admitter's whole-proof experiment text", async () => {
  const { wholeProofExperimentText } = await import("../src/whole-proof-graph.ts");
  const cases = JSON.parse(await readFile(new URL(
    "../../../research/discovery/tests/fixtures/whole-proof-experiment-text.json", import.meta.url)));
  for (const item of cases) {
    assert.deepEqual(wholeProofExperimentText(item.state, item.score, item.frontier, item.frontier_ratio,
      item.objective ?? "memory"), { summary: item.summary, finding: item.finding });
  }
});

test("a contract's season decides its rule: memory with a time guard, or time with a memory ceiling", async () => {
  const { wholeProofBetterScore, wholeProofSupports } = await import("../src/whole-proof-graph.ts");
  const { contractObjective } = await import("../src/seasons.ts");
  assert.equal(contractObjective(memoryContract().campaignDigest), "memory");
  assert.equal(contractObjective(INTAKE_INTERNAL_CONTRACT.campaignDigest), "time");
  assert.equal(contractObjective("0".repeat(64)), null);
  const gib = 2 ** 30;
  const faster = { primary_ratio: 0.97, lower95: 0.965, upper95: 0.98,
    peak_memory_bytes: 4 * gib, frontier_peak_memory_bytes: 4 * gib };
  assert.equal(wholeProofBetterScore(faster, 1, "time"), true);
  assert.equal(wholeProofBetterScore({ ...faster, peak_memory_bytes: 4.1 * gib }, 1, "time"), false);
  assert.equal(wholeProofBetterScore({ ...faster, upper95: 0.995, peak_memory_bytes: 2 * gib }, 1, "time"), false);
  // Faster in more memory supports nothing in the time season, and still does in the memory one.
  assert.equal(wholeProofSupports("MEASURED_IMPROVEMENT", { ...faster, peak_memory_bytes: 4.1 * gib }, 1, "time"), false);
  assert.equal(wholeProofSupports("MEASURED_IMPROVEMENT", { ...faster, peak_memory_bytes: 4.1 * gib }, 1, "memory"), true);
});

test("a signed-in submission's model label must fit the graph, and its lead the current campaign", async () => {
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  await assert.rejects(submit(env, grant(1), request("at", { model: "opus@4" }), contract, now + 1),
    (error) => error.code === "MODEL_LABEL_INVALID");
  const anonymous = await anonymousAgent(env);
  await submit(env, anonymous.agent, request("anon-at", { model: "opus@4" }), contract, now + 2);
  // The default graph now publishes another campaign. A whole-proof lead follows the
  // contract's lead campaign, not the default graph (internal #461), so it is still testable;
  // one from the default graph is not.
  await defaultGraphCampaign(env.DB, "e".repeat(64));
  await env.DB.prepare("INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, "
    + "published_at) VALUES (?, ?, 0, ?)").bind("e".repeat(64), "f".repeat(64), now).run();
  assert.equal((await submit(env, grant(1), request("lead-campaign"), contract, now + 3))
    .proposal_id, leads.get(grant(1).userId));
  const defaultLead = await admittedLead(env.DB, grant(1), "e".repeat(64));
  await assert.rejects(submit(env, grant(1), { ...request("default-graph"), proposal_id: defaultLead },
    contract, now + 4), (error) => error.code === "LEAD_REQUIRED");
});

test("admission re-checks the lead binding and publishes a job once under a race", async () => {
  const conflict = (error) => error.code === "EXPERIMENT_SOURCE_CONFLICT";
  const tamperings = {
    "lead decided after the job": (env, job) => env.DB.prepare(
      "UPDATE participation_proposal SET decided_at = ? WHERE id = ?")
      .bind(now + 1000, leads.get(grant(1).userId)).run(),
    "lead owned by another account": (env) => env.DB.prepare(
      "UPDATE participation_proposal SET user_id = ? WHERE id = ?")
      .bind(grant(2).userId, leads.get(grant(1).userId)).run(),
    "lead record from another source": (env) => env.DB.prepare(
      "UPDATE published_graph_record SET source_id = 'other' WHERE source_id = ?")
      .bind(leads.get(grant(1).userId)).run(),
  };
  for (const [name, tamper] of Object.entries(tamperings)) {
    const env = await setup(2);
    await registerInternalReadiness(env, readiness(), contract, now);
    const faster = await measuredWholeProof(env, "faster", "MEASURED_IMPROVEMENT",
      { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98 }, now + 1);
    await tamper(env, faster.job);
    await assert.rejects(admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
      expected_snapshot_id: await head(env), job_id: faster.job.job_id,
      result_digest: faster.done.result_digest }), conflict, name);
  }
  const env = await setup(1);
  await registerInternalReadiness(env, readiness(), contract, now);
  const faster = await measuredWholeProof(env, "faster", "MEASURED_IMPROVEMENT",
    { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98 }, now + 1);
  const body = { campaign_digest: graphCampaign, expected_snapshot_id: await head(env),
    job_id: faster.job.job_id, result_digest: faster.done.result_digest };
  const outcomes = await Promise.allSettled([admitWholeProofExperiment(env, body),
    admitWholeProofExperiment(env, body)]);
  assert.deepEqual(outcomes.map((outcome) => outcome.status).sort(), ["fulfilled", "rejected"]);
  assert.ok(conflict(outcomes.find((outcome) => outcome.status === "rejected").reason));
  assert.equal((await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM published_graph_record WHERE json_extract(record_json, '$.payload.attempt_id') = ?",
  ).bind(faster.job.job_id).first()).n, 1);
});

test("admission refuses a partial contract, a non-LEAD lead, an impossible improvement and another campaign", async () => {
  const cases = {
    // A queued job re-keyed to the new campaign but not its source map is not that contract.
    "partial re-key": [async (env, job) => env.DB.prepare(
      "UPDATE internal_proof_job SET source_map_digest = ? WHERE id = ?").bind("0".repeat(64), job.job_id).run(),
    "CONTRACT_UNKNOWN"],
    "lead is not a LEAD": [async (env) => env.DB.prepare(
      "UPDATE published_graph_record SET record_json = json_set(record_json, '$.record_type', 'SOURCE') "
      + "WHERE source_id = ?").bind(leads.get(grant(1).userId)).run(), "INTAKE_CORRUPT"],
    "improvement whose upper bound reaches 1": [async (env, job) => {
      const json = '{"primary_ratio":0.99,"lower95":0.98,"upper95":1.0,"evidence_digest":"' + "e".repeat(64) + '"}';
      const digest = sha256(`provably.fast/internal-result/v1\0${json}`);
      await env.DB.prepare("UPDATE internal_proof_job SET result_json = ?, result_digest = ? WHERE id = ?")
        .bind(json, digest, job.job_id).run();
      return digest;
    }, "INTAKE_CORRUPT"],
    // A lead admitted in a campaign the graph no longer publishes: proposal and record both.
    "lead from another campaign": [async (env) => {
      const lead = leads.get(grant(1).userId);
      await env.DB.prepare("UPDATE published_graph_record SET campaign_digest = ? WHERE source_id = ?")
        .bind("c".repeat(64), lead).run();
      await env.DB.prepare("UPDATE participation_proposal SET campaign_digest = ? WHERE id = ?")
        .bind("c".repeat(64), lead).run();
    }, "EXPERIMENT_SOURCE_CONFLICT"],
  };
  for (const [name, [tamper, code]] of Object.entries(cases)) {
    const env = await setup(1);
    await registerInternalReadiness(env, readiness(), contract, now);
    const faster = await measuredWholeProof(env, "faster", "MEASURED_IMPROVEMENT",
      { primary_ratio: 0.975, lower95: 0.97, upper95: 0.98 }, now + 1);
    const changed = await tamper(env, faster.job);
    await assert.rejects(admitWholeProofExperiment(env, { campaign_digest: graphCampaign,
      expected_snapshot_id: await head(env), job_id: faster.job.job_id,
      result_digest: typeof changed === "string" ? changed : faster.done.result_digest }),
    (error) => error.code === code, name);
  }
});
