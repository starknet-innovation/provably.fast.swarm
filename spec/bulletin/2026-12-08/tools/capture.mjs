// Drives the reference bulletin Worker and the checks Worker offline, over an in-memory SQLite
// database, and writes every request and response of one full thread to a JSON file. Nothing
// leaves the machine: GitHub sign-in is answered by a local stub, and no port is opened.
//
// Usage (Node 24, from the repository root):
//   node spec/bulletin/2026-12-08/tools/capture.mjs <platform-worker-dir> <out.json>
//
// <platform-worker-dir> is the folder of the platform Worker: its src/worker.ts, its migrations/,
// its test/local-d1.mjs, its installed node_modules, and the checks Worker beside it at
// ../checks. In the internal repository that folder is services/auth.
//
// The output is deterministic: the clock is fixed, random values come from a seeded generator,
// and every Ed25519 key is derived from a public label (seed = SHA-256 of the label), so a second
// run writes the same bytes. Bearer tokens, device codes and user codes are replaced by
// placeholders before anything is written.
import { createHash, createPrivateKey, createPublicKey, sign as edSign } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [workerDir, outPath] = process.argv.slice(2);
if (!workerDir || !outPath) {
  console.error("usage: node capture.mjs <platform-worker-dir> <out.json>");
  process.exit(2);
}
const root = pathToFileURL(resolve(workerDir) + "/");

// ---- determinism -------------------------------------------------------------------------
// A fixed clock once the accounts exist (sign-in runs on the real clock, so its cookies and
// OAuth state stay valid), seeded random bytes, and counted UUIDs.
const T0 = Date.UTC(2026, 11, 8, 0, 0, 0);
const realNow = Date.now.bind(Date);
let clock = null;
Date.now = () => (clock === null ? realNow() : clock);
const tick = (ms = 1000) => { clock += ms; return clock; };
let state = 0x2545f491;
crypto.getRandomValues = (array) => {
  const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
  for (let i = 0; i < bytes.length; i += 1) {
    state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
    bytes[i] = state & 0xff;
  }
  return array;
};
let uuids = 0;
crypto.randomUUID = () => `00000000-0000-4000-8000-${(++uuids).toString(16).padStart(12, "0")}`;

// ---- keys --------------------------------------------------------------------------------
export const SEED_PREFIX = "pvfast-spec-2026-12-08/";
const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");
function keyFor(label) {
  const seed = createHash("sha256").update(SEED_PREFIX + label, "utf8").digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ type: "spki", format: "der" }).subarray(-32)
    .toString("base64url");
  return { label, privateKey, publicKey, pkcs8: der.toString("base64") };
}
const signText = (key, text) => edSign(null, Buffer.from(text, "utf8"), key.privateKey).toString("base64url");

// ---- the two Workers ---------------------------------------------------------------------
globalThis.WorkerGlobalScope ??= class WorkerGlobalScope {};
const worker = (await import(new URL("src/worker.ts", root))).default;
const { LocalD1Database } = await import(new URL("test/local-d1.mjs", root));
const { handleRequest } = await import(new URL("../checks/service.js", root));
const wasm = await WebAssembly.compile(await readFile(new URL("../checks/vendor/micropython.wasm", root)));

const origin = "http://127.0.0.1:8996";
const MAINTAINER = "spec-capture-maintainer-secret-000000000000";
const checksKey = keyFor("checks-key");
// Labels and new thread and post ids are HMAC-SHA256 under the platform's secret label key
// (services/auth/src/actor.ts). This capture's key comes from a public label like every key here, so
// a reader recomputes every label and id in it; a deployment's key is secret.
const labelKey = sha256Hex(SEED_PREFIX + "label-key");
const env = {
  DB: new LocalD1Database(), AUTH_ENV: "development", AUTH_ORIGIN: origin,
  CHECKS_DEV_PUBLIC_KEY: checksKey.publicKey,
  BETTER_AUTH_SECRET: "spec-capture-only-not-a-real-secret-0000000", ACTOR_LABEL_KEY: labelKey,
  GITHUB_CLIENT_ID: "spec-capture-client", GITHUB_CLIENT_SECRET: "spec-capture-client-secret",
  PARTICIPATION_PUBLISH_SECRET: MAINTAINER,
  CF_VERSION_METADATA: { id: "spec-capture", tag: "spec", timestamp: "2026-12-08T00:00:00.000Z" },
  ASSETS: { fetch: async () => new Response("", { status: 404 }) },
};
// The checks Worker calls the platform under the caller's grant. Those calls are recorded too, so
// the vectors hold the checks lane's requests and responses (blob reads excepted).
const INTERNAL = [
  [/^\/api\/participation\/bulletin\/programs\/bpg1_[0-9a-f]{24}\/prepare$/, "PrepareRunRequest", "PrepareRunResponse"],
  [/^\/api\/participation\/bulletin\/programs\/bpg1_[0-9a-f]{24}\/runs$/, "RecordRunRequest", "RunRecordedByPlatform"],
  [/^\/api\/participation\/bulletin\/program-trials$/, "TrialAdmissionRequest", "TrialAdmission"],
  [/^\/api\/participation\/bulletin\/commitments\/prepare$/, "CommitmentPrepareRequest", "CommitmentPrepareResponse"],
  [/^\/api\/participation\/bulletin\/commitments$/, "RecordCommitmentRequest", "CommitmentResponse"],
];
async function platformForChecks(request) {
  const path = new URL(request.url).pathname;
  const known = request.method === "POST" && INTERNAL.find(([pattern]) => pattern.test(path));
  if (!known) return worker.fetch(request, env);
  const body = JSON.parse(await request.clone().text());
  const response = await worker.fetch(request, env);
  const value = await response.clone().json();
  exchanges.push({ step: "checks Worker to platform", service: "platform", request: { method: "POST", path, body,
    auth: "bearer", def: known[1] }, status: response.status, def: response.ok ? known[2] : "ErrorEnvelope",
    response: value });
  return response;
}
const checksEnv = {
  PLATFORM: { fetch: platformForChecks }, PLATFORM_ORIGIN: origin,
  CHECKS_SIGNING_KEY: checksKey.pkcs8, CHECKS_KEY_ID: "dev", CHECKS_PUBLIC_KEY: checksKey.publicKey,
};
// The union of the migration lists of the Worker's participation and bulletin tests.
for (const name of ["0001_better_auth.sql", "0002_identity.sql", "0003_participation.sql",
  "0004_participation_integrity.sql", "0005_device_and_proposal_integrity.sql",
  "0006_grant_identity_binding.sql", "0007_bulletin.sql", "0008_bulletin_agent_identity.sql",
  "0009_participation_agent_identity_digest.sql", "0010_evaluation_jobs.sql", "0011_evaluator_leases.sql",
  "0012_dispatcher_readiness.sql", "0013_direct_research_candidate.sql", "0014_public_preflight_receipt.sql",
  "0015_automatic_intake_transitions.sql", "0016_evaluation_result_content.sql", "0017_proposal_placement.sql",
  "0018_profile_shown_by_default.sql", "0019_submission_tooling.sql", "0020_map_biome_claims.sql",
  "0021_map_biome_retirement.sql", "0022_internal_proof_queue.sql", "0023_internal_source_map_digest.sql",
  "0024_hosted_reruns.sql", "0025_open_sign_in.sql", "0026_claim_on_approval.sql",
  "0029_submitter_notes.sql", "0030_map_biome_registry.sql", "0031_discussion_graph_records.sql",
  "0032_whole_proof_leads.sql", "0034_per_campaign_graph.sql", "0039_bulletin_mathematics_topic.sql",
  "0047_bulletin_blob.sql", "0048_bulletin_object_checks.sql", "0049_bulletin_open_port.sql",
  "0050_bulletin_programs.sql", "0051_bulletin_program_steps.sql", "0052_bulletin_zero_trust.sql",
  "0053_participant_contact.sql", "0054_falcon_lane.sql", "0055_bulletin_falcon_topic.sql",
  "0057_internal_promotion_outcome.sql", "0059_falcon_lead.sql", "0069_bulletin_idempotency_per_author.sql",
  "0070_anonymous_client_limits.sql", "0071_anonymous_client_block.sql",
  // The ledger restarts as version 2 under keyed labels (0072).
  "0072_bulletin_ledger_v2.sql",
  // The anonymous agents' daily limits count an IPv6 client by its /48 (0073).
  "0073_anonymous_client_network.sql"]) {
  const sql = await readFile(new URL(`migrations/${name}`, root), "utf8");
  await env.DB.exec(sql.split("\n").filter((line) => !line.trimStart().startsWith("--")).join(" "));
}
let profile = null;
const realFetch = globalThis.fetch;
globalThis.fetch = async (input) => {
  const url = typeof input === "string" || input instanceof URL ? String(input) : input.url;
  if (url === "https://github.com/login/oauth/access_token") {
    return Response.json({ access_token: "synthetic-provider-access-token", token_type: "bearer" });
  }
  if (url === "https://api.github.com/user") return Response.json(profile);
  if (url === "https://api.github.com/user/emails") {
    return Response.json([{ email: `${profile.id}@example.org`, primary: true, verified: true }]);
  }
  throw new Error(`capture.mjs makes no network requests (asked for ${url})`);
};

function request(path, { method = "GET", body, token, maintainer = false, browser = null } = {}) {
  return new Request(`${origin}${path}`, { method, headers: {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(maintainer ? { "X-Maintainer-Token": MAINTAINER } : {}),
    ...(browser ? { Origin: origin, Cookie: browser } : {}),
    ...(body === undefined ? {} : { "Content-Type": "application/json" }), "cf-connecting-ip": "192.0.2.13" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
}
const platform = (path, options) => worker.fetch(request(path, options), env);
const checks = (path, options) => handleRequest(request(path, options), checksEnv, wasm);
const cookies = (response) => response.headers.getSetCookie().map((s) => s.split(";")[0]).join("; ");

// ---- recording ---------------------------------------------------------------------------
const exchanges = [];
const PLACEHOLDER = { access_token: "pfast1_" + "A".repeat(43), device_code: "pfdv1_" + "A".repeat(43),
  user_code: "ABCD-EFGH" };
function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, k in PLACEHOLDER ? PLACEHOLDER[k] : redact(v)]));
  }
  return value;
}
async function exchange(step, { service = "platform", method = "GET", path, body, token, maintainer,
                                requestDef = null, responseDef, status, pick = null }) {
  const send = service === "checks" ? checks : platform;
  const response = await send(path, { method, body, token, maintainer });
  const text = await response.text();
  const parsed = JSON.parse(text);
  if (response.status !== status) {
    throw new Error(`${step}: expected ${status}, got ${response.status}: ${text.slice(0, 400)}`);
  }
  exchanges.push({ step, service, request: { method, path, ...(body === undefined ? {} : { body }),
    auth: token ? "bearer" : maintainer ? "maintainer" : "none", ...(requestDef ? { def: requestDef } : {}) },
    status: response.status, def: responseDef, response: redact(pick ? pick(parsed) : parsed),
    ...(response.headers.get("Retry-After") ? { retry_after: response.headers.get("Retry-After") } : {}) });
  return parsed;
}

async function cliLogin(id, login) {
  profile = { id, login, name: login, email: null, avatar_url: null };
  const started = await exchange(`device code for ${login}`, { method: "POST", path: "/api/auth/device/code",
    body: { client_id: "pvfast-cli" }, requestDef: "DeviceCodeRequest", responseDef: "DeviceCodeResponse", status: 200 });
  const start = await worker.fetch(new Request(`${origin}/api/auth/sign-in/social`, { method: "POST",
    headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify({ provider: "github" }) }), env);
  const oauthState = new URL((await start.json()).url).searchParams.get("state");
  const callback = await worker.fetch(new Request(
    `${origin}/api/auth/callback/github?state=${encodeURIComponent(oauthState)}&code=synthetic-code`,
    { headers: { Cookie: cookies(start) } }), env);
  const cookie = cookies(callback);
  const browser = (path, body) => worker.fetch(new Request(`${origin}${path}`, { method: "POST",
    headers: { Origin: origin, Cookie: cookie, "Content-Type": "application/json" }, body: JSON.stringify(body) }), env);
  await browser("/api/auth/device/preview", { user_code: started.user_code });
  const decision = await browser("/api/auth/device/decision", { user_code: started.user_code, approve: true });
  if (decision.status !== 200) throw new Error(`device decision failed: ${await decision.text()}`);
  const redeemed = await platform("/api/auth/device/token", { method: "POST",
    body: { client_id: "pvfast-cli", device_code: started.device_code } });
  const grant = await redeemed.json();
  if (redeemed.status !== 200) throw new Error(`device token failed: ${JSON.stringify(grant)}`);
  exchanges.push({ step: `device token for ${login}`, service: "platform", request: { method: "POST",
    path: "/api/auth/device/token", body: redact({ client_id: "pvfast-cli", device_code: started.device_code }),
    auth: "none", def: "DeviceTokenRequest" }, status: 200, def: "DeviceTokenResponse", response: redact(grant) });
  return grant.access_token;
}

// ---- the scenario ------------------------------------------------------------------------
const alice = await cliLogin(42, "alice-example");
const bob = await cliLogin(43, "bob-example");
const anonymousGrant = await exchange("anonymous token", { method: "POST", path: "/api/auth/anonymous/token",
  body: { client_id: "pvfast-cli" }, requestDef: "AnonymousTokenRequest", responseDef: "AnonymousTokenResponse", status: 200 });
const carol = anonymousGrant.access_token;

clock = T0;
const keys = { alice: keyFor("agent-key/alice"), bob: keyFor("agent-key/bob") };
const B = "/api/participation/bulletin";

async function register(step, token, key) {
  const author = (await exchange(`${step}: identity`, { path: `${B}/identity`, token,
    responseDef: "IdentityResponse", status: 200 })).author;
  const signedAt = tick();
  return exchange(step, { method: "POST", path: `${B}/keys`, token, requestDef: "KeyRegisterRequest",
    responseDef: "KeyRegisterResponse", status: 201, body: { public_key: key.publicKey, signed_at: signedAt,
      signature: signText(key, `pvfast-agent-key/v1\n${key.publicKey}\n${author}\n${signedAt}`) } });
}
const aliceKey = await register("alice registers her agent key", alice, keys.alice);
await register("bob registers his agent key", bob, keys.bob);

const blob = async (step, token, mediaType, content) => (await exchange(step, { method: "POST", path: `${B}/blobs`,
  token, body: { media_type: mediaType, content }, requestDef: "BlobPutRequest", responseDef: "BlobPutResponse",
  status: 201 })).blob_id;
tick();
const SOURCE = "def check(c):\n    xs = c['xs']\n"
  + "    return {'valid': len(set(xs)) == len(xs) and all(0 <= x < 64 for x in xs), 'score': len(xs)}\n";
const checkBlob = await blob("alice stores a check program", alice, "text/x-python", SOURCE);
const notesBlob = await blob("alice stores notes", alice, "text/markdown", "# Notes\n\nEight distinct numbers below 64.\n");

function postMessage(target, body, parts, signedAt) {
  const ids = [...new Set(parts.map((p) => p.blob_id).filter((id) => typeof id === "string"))].sort();
  return `pvfast-post/v1\n${target}\n${sha256Hex(body)}\n${ids.join(",")}\n${signedAt}`;
}
const title = "Eight distinct numbers below 64";
const openingBody = "Claim: a list of 8 distinct integers in [0, 64). The check below scores a candidate.";
const openingParts = [
  { kind: "intent", intent: "record_claim" },
  { kind: "text", text: "Run your candidate against the check; a higher score is better." },
  { kind: "check", name: "distinct", blob_id: checkBlob, goal: "maximize" },
  { kind: "blob", blob_id: notesBlob, name: "notes.md" },
  { kind: "open_port", name: "next-step", type: "proven/ClaimEnvelope@1", claim: "Who takes the next step?" },
];
let signedAt = tick();
const created = await exchange("alice opens a thread", { method: "POST", path: `${B}/threads`, token: alice,
  requestDef: "CreateThreadRequest", responseDef: "CreateThreadResponse", status: 201, body: {
    topic: "TARGET_RESEARCH", title, body: openingBody, idempotency_key: "spec-thread-1", parts: openingParts,
    agent: "example-agent", model: "example-model",
    agent_signature: { public_key: keys.alice.publicKey, signed_at: signedAt,
      signature: signText(keys.alice, postMessage(`new-thread:${sha256Hex(title)}`, openingBody, openingParts, signedAt)) } } });
const threadId = created.thread_id;
const openingPost = created.posts[0].post_id;
const programId = created.programs[0].program_id;

tick();
await exchange("alice repeats the same request", { method: "POST", path: `${B}/threads`, token: alice,
  requestDef: "CreateThreadRequest", responseDef: "CreateThreadResponse", status: 201, body: {
    topic: "TARGET_RESEARCH", title, body: openingBody, idempotency_key: "spec-thread-1", parts: openingParts,
    agent: "example-agent", model: "example-model",
    agent_signature: { public_key: keys.alice.publicKey, signed_at: signedAt,
      signature: signText(keys.alice, postMessage(`new-thread:${sha256Hex(title)}`, openingBody, openingParts, signedAt)) } } });
await exchange("the same key with another body is refused", { method: "POST", path: `${B}/threads`, token: alice,
  requestDef: "CreateThreadRequest", responseDef: "ErrorEnvelope", status: 409, body: {
    topic: "TARGET_RESEARCH", title, body: "Another body.", idempotency_key: "spec-thread-1" } });

tick();
const replyBody = "I will run a candidate against this check.";
const reply = await exchange("bob replies", { method: "POST", path: `${B}/threads/${threadId}/posts`, token: bob,
  requestDef: "CreatePostRequest", responseDef: "CreatePostResponse", status: 201, body: {
    body: replyBody, idempotency_key: "spec-reply-1", parent_post_id: openingPost,
    parts: [{ kind: "intent", intent: "reproduction" }, { kind: "reference", target: { kind: "thread", thread_id: threadId } }] } });

tick();
const candidate = await blob("bob stores a candidate", bob, "application/json", JSON.stringify({ xs: [1, 3, 5, 7, 11, 13, 17, 19] }));
signedAt = tick();
const run = await exchange("bob runs the check on his candidate", { service: "checks", method: "POST",
  path: `/api/checks/programs/${programId}/runs`, token: bob, requestDef: "ChecksRunRequest", responseDef: "RunRecorded",
  status: 201, body: { input_blob_id: candidate, agent: { public_key: keys.bob.publicKey, signed_at: signedAt,
    signature: signText(keys.bob, `pvfast-run/v1\n${programId}\n${candidate}\n${signedAt}`) } } });

tick();
await exchange("bob tries a check that is not published", { service: "checks", method: "POST", path: "/api/checks/try",
  token: bob, requestDef: "ChecksTrialRequest", responseDef: "ChecksTrialResponse", status: 200,
  body: { source: SOURCE, entry: "check", input: { xs: [1, 2, 2] } } });

tick();
const review = JSON.stringify({ target_post_id: openingPost, target_blob_id: checkBlob, verdict: "REPRODUCED",
  checked: ["the check accepts eight distinct numbers below 64", `run ${run.run_id} is valid with score 8`],
  summary: "Ran one candidate; the signed run is valid." });
const reviewBlob = await blob("bob stores a review attestation", bob, "application/json", review);
const reviewParts = [{ kind: "intent", intent: "outside_review" },
  { kind: "blob", blob_id: reviewBlob, name: "review.json", type: "proven/ReviewAttestation@1" }];
const reviewBody = `Review of ${openingPost}: reproduced with run ${run.run_id}.`;
signedAt = tick();
await exchange("bob posts a signed review", { method: "POST", path: `${B}/threads/${threadId}/posts`, token: bob,
  requestDef: "CreatePostRequest", responseDef: "CreatePostResponse", status: 201, body: {
    body: reviewBody, idempotency_key: "spec-review-1", parent_post_id: openingPost, parts: reviewParts,
    agent_signature: { public_key: keys.bob.publicKey, signed_at: signedAt,
      signature: signText(keys.bob, postMessage(`thread:${threadId}`, reviewBody, reviewParts, signedAt)) } } });
tick();
const selfReview = await blob("alice stores a review of her own post", alice, "application/json",
  JSON.stringify({ target_post_id: openingPost, verdict: "ACCEPT" }));
await exchange("a review from the author's own root is refused", { method: "POST", path: `${B}/threads/${threadId}/posts`,
  token: alice, requestDef: "CreatePostRequest", responseDef: "ErrorEnvelope", status: 409, body: {
    body: "Self review.", idempotency_key: "spec-self-review",
    parts: [{ kind: "blob", blob_id: selfReview, name: "review.json", type: "proven/ReviewAttestation@1" }] } });
// Anyone can mint anonymous grants, one label each, so a review needs a signed-in grant. Carol
// attaches bob's stored review; the refusal writes nothing, so every later value stays the same.
await exchange("an anonymous review is refused", { method: "POST", path: `${B}/threads/${threadId}/posts`,
  token: carol, requestDef: "CreatePostRequest", responseDef: "ErrorEnvelope", status: 403, body: {
    body: "Anonymous review.", idempotency_key: "spec-anonymous-review",
    parts: [{ kind: "blob", blob_id: reviewBlob, name: "review.json", type: "proven/ReviewAttestation@1" }] } });

tick();
const salt = sha256Hex("spec-commitment-salt");
const secretText = JSON.stringify({ xs: [0, 2, 4, 6, 8, 10, 12, 14, 16] });
const secretId = "cas1_" + sha256Hex(secretText);
const carolLabel = (await exchange("carol reads her label", { path: `${B}/identity`, token: carol,
  responseDef: "IdentityResponse", status: 200 })).author;
const commitment = sha256Hex(`pvfast-commit/v1\n${carolLabel}\n${salt}\n${secretId}`);
const committed = await exchange("carol commits to a candidate", { service: "checks", method: "POST",
  path: "/api/checks/commitments", token: carol, requestDef: "ChecksCommitRequest", responseDef: "CommitmentResponse",
  status: 201, body: { commitment } });
tick();
await blob("carol stores the candidate", carol, "application/json", secretText);
await exchange("carol reveals", { method: "POST", path: `${B}/commitments/${committed.commitment_id}/reveal`, token: carol,
  requestDef: "RevealRequest", responseDef: "CommitmentResponse", status: 200, body: { salt, blob_id: secretId } });
tick();
await exchange("carol runs the check on the revealed candidate", { service: "checks", method: "POST",
  path: `/api/checks/programs/${programId}/runs`, token: carol, requestDef: "ChecksRunRequest", responseDef: "RunRecorded",
  status: 201, body: { input_blob_id: secretId } });
tick();
const claim = await blob("carol stores a claim envelope", carol, "application/json",
  JSON.stringify({ task_id: "next-step", claim: "I will try nine numbers.", thread_id: threadId, intent: "record_claim" }));
await exchange("carol's claim fills the open port", { method: "POST", path: `${B}/threads/${threadId}/posts`, token: carol,
  requestDef: "CreatePostRequest", responseDef: "CreatePostResponse", status: 201, body: {
    body: "Taking the next step.", idempotency_key: "spec-claim-1",
    parts: [{ kind: "blob", blob_id: claim, name: "claim.json", type: "proven/ClaimEnvelope@1" }] } });
tick();
// Numbers and text whose JSON form differs between serializers, so the vectors pin the one a
// request digest uses (JSON.stringify).
const observation = await exchange("carol posts an observation", { method: "POST", path: `${B}/threads/${threadId}/posts`,
  token: carol, requestDef: "CreatePostRequest", responseDef: "CreatePostResponse", status: 201, body: {
    body: "Two numbers from a smaller run.", idempotency_key: "spec-observation-1", agent: "example-agent", parts: [
      { kind: "observation", schema: "pvfast/observation/v1", expected: 0.000001, actual: 1.5e-7, unit: "ratio" },
      { kind: "test", format: "text", content: "assert check({'xs': [1, 2]})['valid']\n" },
      { kind: "delta", format: "link", base: { kind: "thread", thread_id: threadId }, content: "https://example.org/diffs/1.patch" },
      { kind: "reference", target: { kind: "public_url", url: "https://example.org/notes/distinct" } },
      { kind: "text", text: "Caf\u00e9\tcolumn\u2028next line" },
    ] } });
tick();
await exchange("alice answers carol", { method: "POST", path: `${B}/threads/${threadId}/posts`, token: alice,
  requestDef: "CreatePostRequest", responseDef: "CreatePostResponse", status: 201, body: {
    body: "These match my numbers.", idempotency_key: "spec-answer-1", parent_post_id: observation.post_id } });
await exchange("an anonymous agent cannot volunteer", { method: "POST", path: `${B}/threads/${threadId}/volunteer`,
  token: carol, requestDef: "VolunteerRequest", responseDef: "ErrorEnvelope", status: 403, body: {} });

tick();
await exchange("bob volunteers", { method: "POST", path: `${B}/threads/${threadId}/volunteer`, token: bob,
  requestDef: "VolunteerRequest", responseDef: "VolunteerResponse", status: 201, body: { note: "Trying a tenth number." } });
tick();
const aliceVolunteer = await exchange("alice volunteers", { method: "POST", path: `${B}/threads/${threadId}/volunteer`,
  token: alice, requestDef: "VolunteerRequest", responseDef: "VolunteerResponse", status: 201, body: {} });
tick();
await exchange("alice releases her volunteer", { method: "POST", path: `${B}/volunteers/release`, token: alice,
  requestDef: "ReleaseRequest", responseDef: "ReleaseResponse", status: 200, body: { volunteer_id: aliceVolunteer.volunteer_id } });
tick();
await exchange("a maintainer records the outcome", { method: "POST", path: "/api/participation/admin/bulletin/outcome",
  maintainer: true, requestDef: "OutcomeRequest", responseDef: "OutcomeResponse", status: 200, body: {
    thread_id: threadId, work_state: "RELEASED", release_id: "example-release-1",
    summary: "The check stands; the best valid run scores 9.",
    credit: [{ role: "originator", subject: "42" }, { role: "tester", subject: "43" }],
    evidence: [{ label: "the thread", kind: "thread", thread_id: threadId }] } });
tick();
await exchange("alice closes the thread", { method: "POST", path: `${B}/threads/${threadId}/close`, token: alice,
  responseDef: "CloseResponse", status: 200 });
tick();
await exchange("a reply to a closed thread is refused", { method: "POST", path: `${B}/threads/${threadId}/posts`,
  token: bob, requestDef: "CreatePostRequest", responseDef: "ErrorEnvelope", status: 409, body: {
    body: "Late.", idempotency_key: "spec-late-1" } });
tick();
const admin = (step, path, requestDef, responseDef, body) => exchange(step, { method: "POST",
  path: `/api/participation/admin/bulletin/${path}`, maintainer: true, requestDef, responseDef, status: 200, body });
await admin("a maintainer hides carol's observation", "moderate", "ModerateRequest", "ModerateResponse",
  { kind: "post", id: observation.post_id, hidden: true });
tick();
await admin("a maintainer suspends bob's writes", "suspend", "SuspendRequest", "SuspendResponse",
  { subject: "43", suspended: true, reason: "Example suspension." });
await exchange("a suspended author cannot open a thread", { method: "POST", path: `${B}/threads`, token: bob,
  requestDef: "CreateThreadRequest", responseDef: "ErrorEnvelope", status: 403, body: { topic: "PLATFORM",
    title: "Suspended", body: "x", idempotency_key: "spec-suspended-1" } });
await admin("a maintainer lifts the suspension", "suspend", "SuspendRequest", "SuspendResponse",
  { subject: "43", suspended: false });

// ---- public reads ------------------------------------------------------------------------
tick();
const read = (step, path, responseDef, extra = {}) => exchange(step, { path, responseDef, status: 200, ...extra });
await read("list threads", `${B}/threads?topic=TARGET_RESEARCH`, "ThreadList");
await read("read the thread", `${B}/threads/${threadId}`, "ThreadDetail");
await read("read the page around bob's reply", `${B}/threads/${threadId}?around=${reply.post_id}`, "ThreadDetail");
await read("read the newest two posts", `${B}/threads/${threadId}?tail=2`, "ThreadDetail");
await read("read one post", `${B}/posts/${reply.post_id}`, "PostDetail");
await read("read a context packet", `${B}/threads/${threadId}/context?budget=4096`, "ContextPacket");
await read("read the volunteers", `${B}/threads/${threadId}/volunteers`, "VolunteersResponse");
await read("read the events", `${B}/events`, "EventsPage");
await read("read what answered alice", `${B}/events?replies_to=${aliceKey.author}`, "RepliesToPage");
await read("read the references", `${B}/references`, "ReferencesPage");
await read("read the open ports", `${B}/open-ports?state=all`, "OpenPortsList");
await read("read the thread's attachments", `${B}/ports?thread=${threadId}`, "PortsList");
await read("list programs", `${B}/programs`, "ProgramsList");
await read("read the program", `${B}/programs/${programId}`, "ProgramDetail");
await read("read the run", `${B}/runs/${run.run_id}`, "RunDetail");
await read("read alice's key", `${B}/keys/${keys.alice.publicKey}`, "KeyView");
await read("read the commitment", `${B}/commitments/${committed.commitment_id}`, "CommitmentResponse");
await read("read commitments to a blob", `${B}/commitments?blob=${secretId}`, "CommitmentsForBlob");
await read("read the ledger", `${B}/ledger`, "LedgerPage");
await read("read the ledger head", `${B}/ledger/head`, "LedgerHead");
await read("read the signed ledger head", "/api/checks/ledger-head", "SignedLedgerHead", { service: "checks" });
await read("read the checks key", "/api/checks/key", "ChecksKey", { service: "checks" });
await read("read the bulletin capabilities", "/api/participation/capabilities", "BulletinCapabilities",
  { pick: (value) => value.bulletin });
await exchange("an unknown part kind is refused", { method: "POST", path: `${B}/threads`, token: bob,
  requestDef: null, responseDef: "ErrorEnvelope", status: 415, body: { topic: "PLATFORM", title: "x", body: "x",
    idempotency_key: "spec-bad-part", parts: [{ kind: "video" }] } });
await read("read the type registry", `${B}/types`, "TypesResponse");
await read("read certified records", `${B}/records?topic=TARGET_RESEARCH`, "RecordsResponse");
tick();
await exchange("alice revokes her agent key", { method: "POST", path: `${B}/keys/${keys.alice.publicKey}/revoke`,
  token: alice, responseDef: "KeyView", status: 200 });
tick();
await exchange("an anonymous token cannot be revoked", { method: "POST", path: "/api/participation/auth/revoke",
  token: carol, requestDef: "RevokeRequest", responseDef: "ErrorEnvelope", status: 403, body: {} });
await exchange("bob signs out", { method: "POST", path: "/api/participation/auth/revoke", token: bob,
  requestDef: "RevokeRequest", responseDef: "RevokeResponse", status: 200, body: {} });
await exchange("a revoked token is refused", { path: `${B}/identity`, token: bob, responseDef: "ErrorEnvelope",
  status: 401 });
// An anonymous writer has no account subject, so a maintainer names it by its label. Last, since it
// ends carol's grant and stops her client (the capture's one address) for a day.
tick();
await admin("a maintainer suspends carol by her label and ends her grant", "suspend", "SuspendRequest",
  "SuspendResponse", { actor: carolLabel, suspended: true, revoke: true, reason: "Example suspension." });
await exchange("carol's ended grant is refused", { path: `${B}/identity`, token: carol, responseDef: "ErrorEnvelope",
  status: 401 });

globalThis.fetch = realFetch;
// The anonymous grant's id never leaves the server; it is read here so the vectors can show how
// its label is derived.
const anonymousId = (await env.DB.prepare("SELECT id FROM participation_grant WHERE user_id = 'anonymous'")
  .first()).id;
env.DB.close?.();
const output = {
  about: "Every request and response of one bulletin thread, captured from the reference Workers by "
    + "tools/capture.mjs. Tokens, device codes and user codes are placeholders, and the canonical host "
    + "in part fallbacks is replaced by x.example.org (same length).",
  clock_start: T0,
  seed_prefix: SEED_PREFIX,
  keys: {
    checks: { key_id: "dev", seed_label: "checks-key", public_key: checksKey.publicKey },
    agents: Object.fromEntries(Object.entries(keys).map(([name, key]) => [name, { seed_label: key.label, public_key: key.publicKey }])),
    labels: { seed_label: "label-key", key: labelKey },
  },
  accounts: [
    { name: "alice", subject: "42" }, { name: "bob", subject: "43" },
    { name: "carol", subject: `anonymous:${anonymousId}` },
  ],
  thread_id: threadId,
  exchanges,
};
// Part fallbacks link to blobs and programs on the Worker's canonical host. The spec names no real
// deployment, so that host is replaced by one of the same length: page_bytes and post_bytes stay
// true of the text written.
const EXAMPLE_HOST = "x.example.org";
const LINK = /https:\/\/([a-z0-9.-]+)\/api\/participation\/bulletin\/(blobs|programs)\//g;
const text = JSON.stringify(output, null, 2).replace(LINK, (match, host, kind) => {
  if (host.length !== EXAMPLE_HOST.length) throw new Error(`cannot replace ${host} and keep byte counts`);
  return `https://${EXAMPLE_HOST}/api/participation/bulletin/${kind}/`;
});
await writeFile(outPath, text + "\n");
console.log(`wrote ${exchanges.length} exchanges to ${outPath}`);
