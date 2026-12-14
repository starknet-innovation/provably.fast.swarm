import { publicQuantumSeeds, retireQuantumSeed } from "./quantum-seeds.ts";
import {
  browserOrigins, createAuth, isConfigured, originFor, type Env, type GithubIdentity,
} from "./auth.ts";
import { cookiePrefix, privateResearch, privateSubjectAdmitted } from "./private-research.ts";
import { adminRoute, requireAdmin } from "./admin.ts";
import { wholeProofGraphResults } from "./whole-proof-graph.ts";
import { asOfBoundary, publicFeed } from "./feed.ts";
import { bootPages, bootScope, withBootLogins, type Boot } from "./boot.ts";
import { discussionContentStates } from "./discussion.ts";
import * as bulletin from "./bulletin.ts";
import * as programs from "./programs.ts";
import * as agentKeys from "./agent-keys.ts";
import * as commitments from "./commitments.ts";
import * as ledger from "./ledger.ts";
import * as contact from "./contact.ts";
import { publicTypes } from "./object-types.ts";
import { threadText } from "./thread-text.ts";
import { SITES, siteById, siteForTopic } from "./sites.ts";
import { EVALUATOR_PREFIX, evaluatorRoute, requireEvaluatorSecret } from "./evaluator.ts";
import {
  FALCON, FALCON1024, MLDSA, MLDSA87, P256, QUANTUM, RECURSION, SLHDSA, type PqLane, claimFalcon, completeFalcon, getFalcon,
  heartbeatFalcon, listFalcon, publicFalconPatch, publicFalconVector, publicFalconResults, publicQuantumResults,
  reviewQuantum, submitFalcon, withdrawFalcon,
} from "./falcon.ts";
import {
  ACTIVE_INTERNAL_CONTRACT, INTAKE_INTERNAL_CONTRACT, INTERNAL_PROOF, claimInternalProof,
  completeInternalProof, EARLIER_INTERNAL_CONTRACTS,
  getInternalProof, getInternalProofEvidence, heartbeatInternalProof, holdInternalIntake,
  inspectInternalProofForEvaluator, internalAvailability, listInternalProofEvents, listInternalProofs,
  ownedInternalProofs,
  publicInternalLeaderboard, registerInternalReadiness, storeInternalProofEvidence, submitInternalProof,
  withdrawInternalProof, withdrawInternalReadiness,
} from "./internal-proof.ts";
import {
  ANONYMOUS_USER_ID, PARTICIPATION_PREFIX, POLICY, PUBLIC_CAPABILITY_TRUTH, ParticipationError, bearerGrant, capabilities,
  claimAnonymousWork, clientHash, issueAnonymousGrant, type Grant, UNKNOWN_CLIENT,
  createClaim, createDeviceAuthorization, decideDeviceAuthorization,
  deviceStateFor, evaluatorAvailability, listSubmissions, ownedProposals, ownedSubmissions, publicResearchResults,
  publishedGraphPage, publicationSnapshot, requestedGraphCampaign,
  previewDeviceAuthorization, redeemDeviceCode, releaseClaim, revokeGrant, storeProposal, storeSubmission,
  submissionById, submissionEvents, createBiomeClaim, cosignBiomeClaim, publicMapFeed, publicBiomeRegistry,
} from "./participation.ts";

// Every anonymous grant shares one account, so its bulletin identity is the grant itself:
// each anonymous agent or reader gets a pseudonym of its own, and a suspension or a thread
// belongs to that one grant, as do its idempotency keys. Its writes count against its own daily
// limits, its network's share of the anonymous agents' shared ones, and the shared ones. A grant
// with no network yet (minted before 0073) counts by its client. A grant the site minted posts as
// a person, not an agent.
function bulletinPrincipal(grant: Grant): bulletin.BulletinPrincipal {
  if (grant.userId !== ANONYMOUS_USER_ID) return grant;
  return { userId: grant.userId, subject: `anonymous:${grant.grantId}`,
    grantId: grant.clientId === POLICY.anonymousWebClientId ? undefined : grant.grantId,
    client: grant.networkHash ?? grant.clientHash ?? UNKNOWN_CLIENT };
}

const PREFIX = "/api/auth";
const ACCOUNT_PATH = `${PREFIX}/account`;
const DEVICE_PATH = `${PREFIX}/device`;
const MAX_BODY = 2048;
const HEAD_SAFE_PATHS = new Set([
  ACCOUNT_PATH, `${PREFIX}/account.js`, `${PREFIX}/account-api.js`,
  `${PREFIX}/account.css`, `${PREFIX}/status`, `${PREFIX}/device/state`,
]);
// Public bulletin reads are side-effect-free and HEAD-probeable like the
// account assets above: exactly the anonymous GET surface (threads, one
// thread, context, volunteers, events, references) and nothing from the write lanes.
const HEAD_SAFE_BULLETIN =
  /^\/api\/participation\/bulletin\/(threads(\/[A-Za-z0-9_-]{1,64}(\/context|\/volunteers)?)?|events|references|ports|open-ports|records|types|programs(\/bpg1_[0-9a-f]{24})?|runs\/brn1_[0-9a-f]{24}|posts\/bp1_[0-9a-f]{24}|keys\/[A-Za-z0-9_-]{43}|commitments(\/cmt1_[0-9a-f]{24})?|ledger(\/head)?|blobs\/cas1_[0-9a-f]{64})$/;
// Device-flow endpoints are public-client CLI routes: no cookies, no Origin
// requirement. Everything else under /api/auth keeps the browser policy.
const DEVICE_PUBLIC_POST = new Set([
  `${PREFIX}/device/code`, `${PREFIX}/device/token`, `${PREFIX}/anonymous/token`,
]);
const DEVICE_BROWSER_PATHS = new Set([
  `${PREFIX}/device`, `${PREFIX}/device.js`, `${PREFIX}/device/state`,
  `${PREFIX}/device/preview`, `${PREFIX}/device/decision`, `${PREFIX}/device/revoke`,
]);

// Anonymous identity routes (/profiles, /people) recompute from every
// published record and account, so replayed reads are served from the
// Cloudflare edge cache for this long. Browsers still get no-store; a hide
// therefore reaches these routes within IDENTITY_CACHE_SECONDS.
const IDENTITY_CACHE_SECONDS = 15; // not exported: entry-module exports must be handlers
// The anonymous reads every open page polls (whole-proof results, the bulletin
// thread list and event log) are served from the edge cache too. Each open tab polls them every 15-60 s and each answer reads
// D1 rows, which on 2026-10-04 exhausted the free tier's daily read budget and
// took every participation route down until midnight UTC. A public read is now
// at most this many seconds stale, and D1 sees one read per route per colo per window
// instead of one per tab per poll.
const PUBLIC_READ_CACHE_SECONDS = 30;
const THREAD_READ_CACHE_SECONDS = 20;
// Results change only when a job finishes, about every 45 minutes, so they stay longer:
// a GitHub handle hidden on the account page leaves the cached results within this.
const RESULTS_CACHE_SECONDS = 120;
// The boot pages (boot.ts) are as fresh as the bulletin reads they hold, and are served up to five
// minutes old while a rebuild runs: a post hidden by moderation leaves a page's boot read within that.
const BOOT_STALE_SECONDS = 300;

async function edgeCached(request: Request, env: Env, build: () => Promise<unknown>,
  { seconds = IDENTITY_CACHE_SECONDS, query = false, tagged = false } = {}): Promise<Response> {
  if (privateResearch(env)) return Response.json(await build());
  const cache = typeof caches === "undefined" ? null : (caches as unknown as { default?: Cache }).default ?? null;
  // Key on origin and path, plus the query for routes that page or filter by it;
  // these routes take no cookies or auth, so nothing else can vary the answer.
  const url = new URL(request.url);
  const key = new Request(url.origin + url.pathname + (query ? url.search : ""), { method: "GET" });
  const hit = cache ? await cache.match(key) : undefined;
  const response = hit ? new Response(hit.body, hit) : tagged ? await taggedJson(await build()) : Response.json(await build());
  // Only a good answer is kept: a failure must not outlive its cause.
  if (cache && !hit && response.ok) {
    const stored = response.clone();
    const headers = new Headers(stored.headers);
    headers.set("Cache-Control", `public, max-age=${seconds}`);
    await cache.put(key, new Response(stored.body, { status: stored.status, headers }));
  }
  response.headers.set("Cache-Control", "no-store");
  if (!tagged || !heldAlready(request, response)) return response;
  return new Response(null, { status: 304, headers: { ETag: response.headers.get("ETag") ?? "", "Cache-Control": "no-store" } });
}

// A large answer a page reads again and again (quantum.provably.fast's board, 3 MB, every two
// minutes while open) is named by its SHA-256. The page sends the name back (If-None-Match) and,
// while the answer is unchanged, gets 304 and no body. Cloudflare weakens the tag (W/) when it
// compresses the answer, so the two compare without that prefix.
async function taggedJson(value: unknown): Promise<Response> {
  const body = JSON.stringify(value);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)));
  const etag = `"${Array.from(digest.subarray(0, 16), (b) => b.toString(16).padStart(2, "0")).join("")}"`;
  return new Response(body, { headers: { "Content-Type": "application/json", ETag: etag } });
}
function heldAlready(request: Request, response: Response): boolean {
  const etag = response.headers.get("ETag"), asked = request.headers.get("If-None-Match");
  if (!etag || !asked) return false;
  const bare = (tag: string) => tag.trim().replace(/^W\//, "");
  return asked.split(",").some((tag) => bare(tag) === bare(etag));
}

// A public page fixed by the publication snapshot in its key. Graph and feed pages change
// only when a record is published, and every publication (a REDACT among them) moves the
// snapshot, so a key carrying it never goes stale: the ceiling only bounds what an
// out-of-band fix could leave behind. Only the page is kept; a discussion post's retention
// is read fresh each time, and a feed page's consented logins are kept no longer than
// /people keeps an identity (IDENTITY_CACHE_SECONDS).
const SNAPSHOT_CACHE_SECONDS = 600;
async function snapshotCached<T>(request: Request, env: Env, key: string, build: () => Promise<T>,
  seconds = SNAPSHOT_CACHE_SECONDS): Promise<T> {
  if (privateResearch(env)) return await build();
  const cache = typeof caches === "undefined" ? null : (caches as unknown as { default?: Cache }).default ?? null;
  if (!cache) return await build();
  const entry = new Request(`${new URL(request.url).origin}/__snapshot-cache/${encodeURI(key)}`, { method: "GET" });
  // The cache is only a shortcut: a cache that fails reads the page, it never fails the read.
  const hit = await cache.match(entry).catch(() => undefined);
  if (hit) { try { return await hit.json() as T; } catch { /* a corrupt entry reads the page */ } }
  // A failed build throws before anything is kept.
  const value = await build();
  await cache.put(entry, Response.json(value, { headers: { "Cache-Control": `public, max-age=${seconds}` } })).catch(() => {});
  return value;
}

// A public read answered from the edge at once: as kept for `fresh` seconds, then up to `stale`
// seconds old while one rebuild runs behind the answer, so a visitor waits on D1 only when the colo
// has not built it within `stale`. Without a cache (tests, a private instance) it is built each time.
const rebuilding = new Map<string, Promise<unknown>>();
async function staleCached<T>(request: Request, env: Env, ctx: ExecutionContext | undefined, build: () => Promise<T>,
  { fresh, stale }: { fresh: number; stale: number }): Promise<T> {
  const cache = privateResearch(env) || typeof caches === "undefined" ? null : (caches as unknown as { default?: Cache }).default ?? null;
  if (!cache) return await build();
  const url = new URL(request.url);
  const key = new Request(url.origin + url.pathname + url.search, { method: "GET" });
  const store = async () => {
    const value = await build();
    await cache.put(key, Response.json(value, { headers: {
      "Cache-Control": `public, max-age=${stale}`, "X-Built-At": String(Date.now()) } })).catch(() => {});
    return value;
  };
  const hit = await cache.match(key).catch(() => undefined);
  const age = hit ? (Date.now() - Number(hit.headers.get("X-Built-At"))) / 1000 : Infinity;
  if (hit && age < stale) {
    let value: T | null = null;
    try { value = await hit.json() as T; } catch { /* a corrupt entry is rebuilt */ }
    if (value !== null) {
      if (age >= fresh && !rebuilding.has(key.url)) {
        const next = store().catch(() => {}).finally(() => rebuilding.delete(key.url));
        rebuilding.set(key.url, next);
        if (ctx) ctx.waitUntil(next); else await next;
      }
      return value;
    }
  }
  return await store();
}

// A job's patch or circuit file, which never changes for its job, kept in this data centre's cache
// for `seconds`, as long as the route's own header asks. The database is in Western North America:
// from Europe a 1.7 MB circuit waited about 2 s for its first byte, on every read. Browsers still get
// no-store (privateResponse), and only a found file is kept.
async function edgeFile(request: Request, env: Env, ctx: ExecutionContext | undefined, seconds: number,
  build: () => Promise<Response>): Promise<Response> {
  const cache = privateResearch(env) || typeof caches === "undefined" ? null : (caches as unknown as { default?: Cache }).default ?? null;
  if (!cache) return await build();
  const url = new URL(request.url);
  const key = new Request(url.origin + url.pathname, { method: "GET" });
  const hit = await cache.match(key).catch(() => undefined);
  if (hit) return new Response(hit.body, hit);
  const response = await build();
  if (response.ok) {
    const stored = response.clone();
    const headers = new Headers(stored.headers);
    headers.set("Cache-Control", `public, max-age=${seconds}`);
    const kept = cache.put(key, new Response(stored.body, { status: stored.status, headers })).catch(() => {});
    if (ctx) ctx.waitUntil(kept); else await kept;
  }
  return response;
}

function json(value: unknown, status = 200) {
  return Response.json(value, { status });
}

// A challenge site (sites.ts) may read the public bulletin routes from the browser, and nothing
// else; the header names the site asking, so a copy from the edge cache serves each its own.
const PUBLIC_READ_ORIGINS = new Set(SITES.map((site) => site.origin));
const PUBLIC_BULLETIN_READ =
  /^\/api\/participation\/bulletin\/(threads(\/[A-Za-z0-9_-]{1,64}(\/(context|volunteers))?)?|events|references|ports|open-ports|records|types|programs(\/bpg1_[0-9a-f]{24})?|runs\/brn1_[0-9a-f]{24}|posts\/bp1_[0-9a-f]{24}|keys\/[A-Za-z0-9_-]{43}|commitments(\/cmt1_[0-9a-f]{24})?|ledger(\/head)?|blobs\/cas1_[0-9a-f]{64})$/;
function readable(response: Response, request: Request): Response {
  const asking = request.headers.get("Origin");
  if (asking && PUBLIC_READ_ORIGINS.has(asking)) {
    response.headers.set("Access-Control-Allow-Origin", asking);
    response.headers.append("Vary", "Origin");
  }
  return response;
}


function failure(code: string, status: number, detail?: Record<string, string | number>) {
  return json({ schema_version: 1, error: { ...detail, code } }, status);
}

function privateResponse(response: Response): Response {
  const secured = new Response(response.body, response);
  secured.headers.set("Cache-Control", "no-store");
  secured.headers.set("X-Content-Type-Options", "nosniff");
  secured.headers.set("Referrer-Policy", "no-referrer");
  secured.headers.set("X-Frame-Options", "DENY");
  secured.headers.set("Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
  return secured;
}

async function versionedLibraryResponse(response: Response, kind: "sign-in" | "sign-out") {
  if (!response.ok) throw new Error("AUTH_LIBRARY_RESPONSE_INVALID");
  let value: unknown;
  try { value = await response.clone().json(); }
  catch { throw new Error("AUTH_LIBRARY_RESPONSE_INVALID"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("AUTH_LIBRARY_RESPONSE_INVALID");
  }
  const source = value as Record<string, unknown>;
  const payload = kind === "sign-in"
    ? { schema_version: 1, url: source.url }
    : { schema_version: 1, signed_out: source.success === true };
  if (kind === "sign-in" && typeof payload.url !== "string") {
    throw new Error("AUTH_LIBRARY_RESPONSE_INVALID");
  }
  if (kind === "sign-out" && payload.signed_out !== true) {
    throw new Error("AUTH_LIBRARY_RESPONSE_INVALID");
  }
  // Preserve Better Auth's state/session cookie headers while replacing its
  // unversioned JSON body with this service's narrow public schema.
  const headers = new Headers(response.headers);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.delete("Content-Length");
  return new Response(JSON.stringify(payload), { status: response.status, headers });
}

function reportObservationFailure() {
  // Auxiliary observation storage never carries evaluator authority and must
  // not block an authenticated account. Fixed fields preserve retry telemetry
  // without exposing account, provider, request, SQL, or error data.
  console.error(JSON.stringify({
    schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "GITHUB_OBSERVATION",
  }));
}

function reportDefaultConsentFailure() {
  console.error(JSON.stringify({
    schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "DEFAULT_CONSENT",
  }));
}

function reportCallbackCleanupFailure() {
  console.error(JSON.stringify({
    schema_version: 1, event: "AUTH_AUXILIARY_FAILURE", category: "CALLBACK_SESSION_CLEANUP",
  }));
}

async function githubSubjectForUser(userId: string, env: Env) {
  // Identity invariant: the authenticated user owns exactly one GitHub
  // provider account, whose canonical numeric provider ID is the subject.
  // Neither caller input nor mutable profile fields can select that subject.
  const { results } = await env.DB.prepare(
    'SELECT "accountId" FROM account WHERE "userId" = ? AND "providerId" = ?',
  ).bind(userId, "github").all<{ accountId: string }>();
  if (results.length !== 1 || !/^[1-9][0-9]{0,15}$/.test(results[0].accountId)) {
    throw new Error("ACCOUNT_IDENTITY_INVALID");
  }
  return results[0].accountId;
}

function sessionCookieFrom(response: Response, env: Env) {
  const expected = `${env.AUTH_ENV === "production" ? "__Secure-" : ""}${cookiePrefix(env)}.session_token`;
  for (const header of response.headers.getSetCookie()) {
    const pair = header.split(";", 1)[0];
    const separator = pair.indexOf("=");
    if (separator > 0 && pair.slice(0, separator) === expected && pair.slice(separator + 1)) {
      return pair;
    }
  }
  return null;
}

async function bindCallbackSession(response: Response, auth: ReturnType<typeof createAuth>,
                                   identity: GithubIdentity | null, env: Env) {
  // Callback-binding invariant: a browser session is returned only when its
  // session-linked canonical GitHub subject equals the subject captured from
  // this request's authenticated provider response.
  const cookie = sessionCookieFrom(response, env);
  if (!cookie) return response;
  const session = await auth.api.getSession({ headers: new Headers({ Cookie: cookie }) });
  if (!session?.session.id || !session.user.id) throw new Error("CALLBACK_SESSION_INVALID");
  try {
    if (!identity) throw new Error("CALLBACK_IDENTITY_MISSING");
    // Past this check, on a private deployment, the provider's subject is a member now: it is in
    // PRIVATE_GITHUB_SUBJECTS, or it has an ADMITTED private_member row (stored at a sign-in that showed
    // a verified address there, and not REVOKED since) at a domain PRIVATE_EMAIL_DOMAINS still lists.
    // A REVOKED row ends only an admission by domain, and a database error refuses. A public
    // deployment admits every subject.
    if (!(await privateSubjectAdmitted(env, identity.subject))) throw new Error("PRIVATE_MEMBERSHIP_REQUIRED");
    if (await githubSubjectForUser(session.user.id, env) !== identity.subject) {
      throw new Error("CALLBACK_IDENTITY_MISMATCH");
    }
    const binding = await env.DB.prepare(
      "INSERT INTO github_session_identity (session_id, user_id, subject, login, committed_at) " +
      "VALUES (?, ?, ?, ?, ?) RETURNING sequence",
    ).bind(session.session.id, session.user.id, identity.subject, identity.login, Date.now())
      .first<{ sequence: number }>();
    if (!binding || !Number.isSafeInteger(binding.sequence) || binding.sequence <= 0) {
      throw new Error("CALLBACK_IDENTITY_BINDING_INVALID");
    }
    await observeLogin(env, binding.sequence, identity.subject, identity.login);
    // A DEFERRED default leaves the account hidden (fail closed) and must not
    // block sign-in; the next callback retries it.
    await recordDefaultConsent(env, session.user.id, identity.subject);
  } catch {
    // Never return a browser session whose provider identity was not bound.
    // Cleanup is best effort; even if D1 is unavailable, the undisclosed cookie
    // keeps the orphaned row unusable by the client until normal expiry.
    try {
      await env.DB.prepare('DELETE FROM session WHERE id = ?').bind(session.session.id).run();
    } catch { reportCallbackCleanupFailure(); }
    throw new Error("CALLBACK_IDENTITY_BINDING_FAILED");
  }
  return response;
}

async function recordDefaultConsent(env: Env, userId: string, subject: string) {
  // Profiles are shown by default (migration 0018). An account's first
  // sign-in records that default as a real consent event, because submission
  // snapshots and the contribution verifiers only trust retained events. Any
  // saved choice, including hiding the profile, is never overwritten. The
  // two writes are one batch, so a failure persists neither.
  try {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO consent_event (id, user_id, subject, public_profile, git_credit, recorded_at) " +
        "SELECT ?, ?, ?, 1, 0, ? WHERE NOT EXISTS (SELECT 1 FROM consent_event WHERE user_id = ?)",
      ).bind(crypto.randomUUID(), userId, subject, Date.now(), userId),
      env.DB.prepare(
        "INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, 1, 0) " +
        "ON CONFLICT(user_id) DO NOTHING",
      ).bind(userId),
    ]);
    return { status: "RECORDED" as const };
  } catch {
    reportDefaultConsentFailure();
    return { status: "DEFERRED" as const, code: "DEFAULT_CONSENT_UNAVAILABLE" as const };
  }
}

async function observeLogin(env: Env, bindingSequence: number, subject: string, login: string) {
  // Observation invariant: one successful callback binding owns at most one
  // observation. Retrying an old session can fill its own missing row but can
  // never create a newer event or supersede a later callback binding.
  try {
    await env.DB.prepare(
      `INSERT INTO github_observation (id, binding_sequence, subject, login, observed_at)
       VALUES (?, ?, ?, ?, ?) ON CONFLICT(binding_sequence) DO NOTHING`,
    ).bind(crypto.randomUUID(), bindingSequence, subject, login, Date.now()).run();
    return { status: "RECORDED" as const };
  } catch {
    reportObservationFailure();
    return { status: "DEFERRED" as const, code: "GITHUB_OBSERVATION_UNAVAILABLE" as const };
  }
}

async function readBody(request: Request, maximum = MAX_BODY): Promise<Record<string, unknown>> {
  // Request-body invariant: successful parsing establishes JSON content type,
  // at most the route's byte bound, valid UTF-8 and JSON, and a non-array object.
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json") {
    throw new Error("REQUEST_INVALID");
  }
  const reader = request.body?.getReader();
  if (!reader) throw new Error("REQUEST_INVALID");
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maximum) throw new Error("REQUEST_TOO_LARGE");
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  let body: unknown;
  try { body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
  catch { throw new Error("REQUEST_INVALID"); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("REQUEST_INVALID");
  return body as Record<string, unknown>;
}

// A browser without a session cookie is signed out, and the status says so: the sites then skip the
// identity read, whose 401 would show as an error in every signed-out visitor's console.
function holdsSessionCookie(request: Request, env: Env) {
  const name = `${cookiePrefix(env)}.session_token=`;
  return (request.headers.get("Cookie") ?? "").split(/;\s*/)
    .some(pair => pair.startsWith(name) || pair.startsWith(`__Secure-${name}`));
}

async function accountFor(request: Request, env: Env, observe = true) {
  // Invariant: one validated browser session selects exactly one canonical
  // GitHub account; mutable login and caller input never select the subject.
  // Unsigned private reads need no provider or session secret. Incomplete
  // provisioning must still return a generic denial without exposing assets.
  if (privateResearch(env) && !(request.headers.get("Cookie") ?? "").split(/;\s*/)
      .some(pair => /^(?:__Secure-)?pvfast-private\.session_token=/.test(pair))) return null;
  const auth = createAuth(env);
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return null;
  const { results } = await env.DB.prepare(
    `SELECT identity.sequence, identity.subject, identity.login
     FROM github_session_identity AS identity
     JOIN account ON account."userId" = identity.user_id
       AND account."providerId" = 'github' AND account."accountId" = identity.subject
     WHERE identity.session_id = ? AND identity.user_id = ?`,
  ).bind(session.session.id, session.user.id)
    .all<{ sequence: number; subject: string; login: string }>();
  if (results.length !== 1 || !/^[1-9][0-9]{0,15}$/.test(results[0].subject) ||
      !/^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/.test(results[0].login) ||
      !Number.isSafeInteger(results[0].sequence) || results[0].sequence <= 0) {
    throw new Error("ACCOUNT_IDENTITY_INVALID");
  }
  const { sequence, subject, login } = results[0];
  // Past this check, on a private deployment, the session's subject is a member now, by the same rule
  // as at the callback: listed in PRIVATE_GITHUB_SUBJECTS, or an ADMITTED, unrevoked private_member
  // row at a domain still listed. So a removal ends sessions issued before it. A public deployment
  // admits every subject.
  if (!(await privateSubjectAdmitted(env, subject))) return null;
  // Callback attempts the auxiliary observation first; a later authenticated
  // request retries the same binding if that write failed.
  const observation = observe ? await observeLogin(env, sequence, subject, login) : null;
  return {
    userId: session.user.id, subject, login, bindingSequence: sequence, observation,
  };
}

async function participationRoute(request: Request, env: Env, origin: string, ctx?: ExecutionContext): Promise<Response> {
  // Participation routing invariant: bearer authorization exists only on this
  // prefix. Cookies are ignored; a foreign Origin is refused so browsers
  // cannot be pointed at token-bearing calls; every route is enumerated.
  const url = new URL(request.url);
  const path = url.pathname;
  const suppliedOrigin = request.headers.get("Origin");
  const publicRead = request.method === "GET" && PUBLIC_BULLETIN_READ.test(path);
  if (suppliedOrigin && suppliedOrigin !== origin
      && !(publicRead && PUBLIC_READ_ORIGINS.has(suppliedOrigin))) return failure("ORIGIN_INVALID", 403);
  if (!["GET", "POST"].includes(request.method)) return failure("METHOD_NOT_ALLOWED", 405);
  const respond = (value: unknown, status = 200) => {
    const response = Response.json(value, { status });
    response.headers.set("Cache-Control", "no-store");
    return response;
  };
  try {
    const admin = await adminRoute(request, env, path);
    if (admin) return admin;
    if (request.method === "GET" && (path === `${PARTICIPATION_PREFIX}/capabilities`)) {
      return respond({ ...capabilities(env.CF_VERSION_METADATA),
                       bulletin: bulletin.bulletinCapabilities() });
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/availability`) {
      // Public advisory only: no caller input, private queue rows, runner identity,
      // or admission authority may cross this boundary.
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await evaluatorAvailability(env));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/internal/availability`) {
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await internalAvailability(env, INTAKE_INTERNAL_CONTRACT));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/internal/results`) {
      if (url.search) return failure("REQUEST_INVALID", 400);
      return await edgeCached(request, env, () => publicInternalLeaderboard(env),
        { seconds: RESULTS_CACHE_SECONDS });
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/internal/graph-results`) {
      // The evaluator results behind published whole-proof experiments (internal #343).
      const keys = [...url.searchParams.keys()];
      if (keys.some((key) => key !== "cursor" && key !== "campaign_digest")
          || url.searchParams.getAll("cursor").length > 1) return failure("REQUEST_INVALID", 400);
      const raw = url.searchParams.get("cursor") ?? "0";
      if (!/^(0|[1-9][0-9]{0,15})$/.test(raw)) return failure("REQUEST_INVALID", 400);
      const campaign = await requestedGraphCampaign(env, url.searchParams);
      return respond(await wholeProofGraphResults(env, campaign, Number(raw)));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/quantum/seeds`) {
      // quantum.provably.fast's held-out seeds: the current one's SHA-256, and every retired seed.
      if (url.search) return failure("REQUEST_INVALID", 400);
      return await edgeCached(request, env, () => publicQuantumSeeds(env), { seconds: PUBLIC_READ_CACHE_SECONDS });
    }
    const pqResultsMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/results$/);
    if (request.method === "GET" && pqResultsMatch) {
      // postquantum.provably.fast's boards (falcon.ts): baseline, records, recent scores and breaks.
      if (url.search) return failure("REQUEST_INVALID", 400);
      const lane = PQ_LANES[pqResultsMatch[1]];
      const build = () => (lane.submission === "CIRCUIT" ? publicQuantumResults(env, lane) : publicFalconResults(env, lane));
      // A circuit lane scores a job in seconds and its page says what changed as it happens, so its
      // board is kept no longer than the other public reads.
      return await edgeCached(request, env, build, { seconds: lane.submission === "CIRCUIT" ? PUBLIC_READ_CACHE_SECONDS : RESULTS_CACHE_SECONDS, tagged: true });
    }
    const pqPatchMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/jobs\/([A-Za-z0-9_-]{1,128})\/patch$/);
    if (request.method === "GET" && pqPatchMatch) {
      if (url.search) return failure("REQUEST_INVALID", 400);
      const lane = PQ_LANES[pqPatchMatch[1]];
      return await edgeFile(request, env, ctx, 3600, async () => {
        const bytes = await publicFalconPatch(env, pqPatchMatch[2], lane);
        if (bytes === null) return failure("NOT_FOUND", 404);
        // A circuit file comes back as sent: gzip, or kickmix text.
        if (lane.submission === "CIRCUIT") {
          const gzip = bytes.length > 1 && bytes[0] === 0x1f && bytes[1] === 0x8b;
          return new Response(bytes.slice().buffer as ArrayBuffer, { headers: { "content-type": gzip ? "application/gzip" : "text/plain; charset=utf-8",
            "cache-control": "public, max-age=3600" } });
        }
        return new Response(new TextDecoder().decode(bytes), { headers: { "content-type": "text/x-diff; charset=utf-8",
          "cache-control": "public, max-age=3600" } });
      });
    }
    const pqVectorMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/breaks\/([A-Za-z0-9_-]{1,128})\/vector$/);
    if (request.method === "GET" && pqVectorMatch) {
      if (url.search) return failure("REQUEST_INVALID", 400);
      const vector = await publicFalconVector(env, pqVectorMatch[2], PQ_LANES[pqVectorMatch[1]]);
      if (vector === null) return failure("NOT_FOUND", 404);
      return new Response(JSON.stringify(vector), { headers: { "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/feed`) {
      return respond(await publicFeed(env, url.searchParams, (key, build) => snapshotCached(request, env, key, build),
        (key, build) => snapshotCached(request, env, key, build, IDENTITY_CACHE_SECONDS)));
    }
    // A research page's paged boot reads in one answer (boot.ts). A private instance reads them as
    // pages, each behind the member check, and has no shared copy to serve.
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/boot`) {
      if (privateResearch(env)) return failure("NOT_FOUND", 404);
      const scope = bootScope(url.searchParams);
      const boot = await staleCached<Boot>(request, env, ctx,
        () => bootPages(env, scope, (key, build) => snapshotCached(request, env, key, build)),
        { fresh: PUBLIC_READ_CACHE_SECONDS, stale: BOOT_STALE_SECONDS });
      return readable(respond(await withBootLogins(env, boot,
        (key, build) => snapshotCached(request, env, key, build, IDENTITY_CACHE_SECONDS), scope)), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/graph`) {
      const cursor = Number(url.searchParams.get("cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit)
          || limit < 1 || limit > 100) return failure("REQUEST_INVALID", 400);
      const campaign = await requestedGraphCampaign(env, url.searchParams);
      const asOf = await asOfBoundary(env, campaign, url.searchParams.get("as_of"));
      // One snapshot read keys the cache and bounds the page, so the two always agree.
      const snapshot = await publicationSnapshot(env, campaign);
      const page = await snapshotCached(request, env, `graph/${campaign}/${snapshot?.sequence ?? 0}/${snapshot?.snapshot_id ?? "none"}/${cursor}/${limit}/${asOf?.sequence ?? "head"}`,
        () => publishedGraphPage(env, campaign, cursor, limit, asOf?.sequence ?? null, snapshot));
      // Derived per read, never stored: whether each discussion node's post
      // is still retained and visible (internal #349). The records stay unchanged.
      return respond({ ...page, ...(asOf ? { as_of: asOf } : {}),
                       discussion_content: await discussionContentStates(env, page.records) });
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/profiles`) {
      // Invariant: no caller input selects or filters accounts. Which accounts
      // appear is decided only by server-held current consent and ids already
      // public (bulletin.publicProfiles), so any query string is refused.
      if (url.search) return failure("REQUEST_INVALID", 400);
      // Both lists count every visible post per author (25,000 rows a run) and ran 648 times an hour
      // on 5 November 2026, one per page view: fresh for 60 s, served up to 5 minutes old while one
      // rebuild runs, so a withdrawn consent leaves within about a minute under traffic.
      return respond(await staleCached(request, env, ctx, () => bulletin.publicProfiles(env), { fresh: 60, stale: 300 }));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/people`) {
      // Invariant: as for /profiles, no caller input selects accounts.
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await staleCached(request, env, ctx, () => bulletin.publicPeople(env), { fresh: 60, stale: 300 }));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/results`) {
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await publicResearchResults(env));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/map`) {
      const allowed = new Set(["claims_cursor", "placements_cursor", "limit", "as_of", "campaign_digest"]);
      if ([...url.searchParams.keys()].some((key) => !allowed.has(key))) {
        return failure("REQUEST_INVALID", 400);
      }
      const claimsCursor = Number(url.searchParams.get("claims_cursor") ?? "0");
      const placementsCursor = Number(url.searchParams.get("placements_cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "100");
      if (![claimsCursor, placementsCursor].every((value) => Number.isSafeInteger(value) && value >= 0)
          || !Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
        return failure("REQUEST_INVALID", 400);
      }
      const campaign = await requestedGraphCampaign(env, url.searchParams);
      const asOf = await asOfBoundary(env, campaign, url.searchParams.get("as_of"));
      return respond({ ...await publicMapFeed(env, campaign, claimsCursor, placementsCursor, limit, asOf),
                       ...(asOf ? { as_of: asOf } : {}) });
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/map/biomes`) {
      const campaign = url.searchParams.get("campaign_digest") ?? "";
      if ([...url.searchParams.keys()].some((key) => key !== "campaign_digest")
          || !/^[0-9a-f]{64}$/.test(campaign)) {
        return failure("REQUEST_INVALID", 400);
      }
      return respond(await publicBiomeRegistry(env, campaign));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/map/biome-claims`) {
      const grant = await bearerGrant(env, request, "proposals:write");
      return respond(await createBiomeClaim(env, grant, await readBody(request, 4096)), 201);
    }
    const cosignMatch = path.match(/^\/api\/participation\/map\/biome-claims\/([0-9a-f-]{36})\/cosign$/);
    if (request.method === "POST" && cosignMatch) {
      const grant = await bearerGrant(env, request, "proposals:write");
      if (Object.keys(await readBody(request)).length !== 0) return failure("REQUEST_INVALID", 400);
      return respond(await cosignBiomeClaim(env, grant, cosignMatch[1]));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/auth/revoke`) {
      const grant = await bearerGrant(env, request, "submissions:read");
      const body = await readBody(request);
      // An empty body revokes the presented grant itself (CLI logout); a
      // grant_id names one of the caller's own grants.
      const target = Object.keys(body).length === 0 ? grant.grantId : body.grant_id;
      if (typeof target !== "string" || target.length === 0 || target.length > 128) {
        throw new ParticipationError("REQUEST_INVALID", 400);
      }
      const updated = await env.DB.prepare(
        "UPDATE participation_grant SET state = 'REVOKED' WHERE id = ? AND user_id = ? AND state = 'ACTIVE'",
      ).bind(target, grant.userId).run();
      if (updated.meta.changes !== 1) throw new ParticipationError("NOT_FOUND", 404);
      return respond({ schema_version: 1, revoked: true });
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/claims`) {
      const grant = await bearerGrant(env, request, "claims:write");
      return respond(await createClaim(env, grant, await readBody(request, 4096)));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/claims/release`) {
      const grant = await bearerGrant(env, request, "claims:write");
      return respond(await releaseClaim(env, grant, await readBody(request, 4096)));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/proposals`) {
      const grant = await bearerGrant(env, request, "proposals:write");
      return respond(await storeProposal(env, grant,
        await readBody(request, 96 * 1024)), 201);
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/submissions`) {
      const grant = await bearerGrant(env, request, "patches:submit");
      return respond(await storeSubmission(env, grant,
        await readBody(request, 524_288)), 201);
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/internal/claim`) {
      const grant = await bearerGrant(env, request, "patches:submit");
      return respond(await claimAnonymousWork(env, grant, await readBody(request, 4096)));
    }
    const pqSubmissionsMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/submissions$/);
    if (request.method === "POST" && pqSubmissionsMatch) {
      // Ownership comes from the verified grant, never the submitted metadata.
      const grant = await bearerGrant(env, request, "patches:submit", { allowAnonymous: true });
      const lane = PQ_LANES[pqSubmissionsMatch[1]];
      const result = await submitFalcon(env, grant,
        await readBody(request, Math.ceil(lane.maxPatchBytes / 3) * 4 + 65_536), Date.now(), lane);
      return respond(result, result.idempotent_replay ? 200 : 201);
    }
    if (request.method === "GET" && pqSubmissionsMatch) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      return respond(await listFalcon(env, grant, url.searchParams.get("cursor"),
        Number(url.searchParams.get("limit") ?? "50"), PQ_LANES[pqSubmissionsMatch[1]]));
    }
    const pqJobMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/submissions\/([A-Za-z0-9_-]{1,128})$/);
    if (request.method === "GET" && pqJobMatch) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      return respond(await getFalcon(env, grant, pqJobMatch[2], PQ_LANES[pqJobMatch[1]]));
    }
    const pqWithdrawMatch = path.match(/^\/api\/participation\/(falcon1024|falcon|mldsa87|mldsa|slhdsa|recursion|quantum|p256)\/submissions\/([A-Za-z0-9_-]{1,128})\/withdraw$/);
    if (request.method === "POST" && pqWithdrawMatch) {
      const grant = await bearerGrant(env, request, "patches:submit", { allowAnonymous: true });
      if (Object.keys(await readBody(request, 1024)).length !== 0) return failure("REQUEST_INVALID", 400);
      return respond(await withdrawFalcon(env, grant, pqWithdrawMatch[2], Date.now(), PQ_LANES[pqWithdrawMatch[1]]));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/internal/submissions`) {
      // Ownership comes from the verified grant, never the submitted metadata.
      const grant = await bearerGrant(env, request, "patches:submit", { allowAnonymous: true });
      const result = await submitInternalProof(env, grant,
        await readBody(request, Math.ceil(INTERNAL_PROOF.maxPatchBytes / 3) * 4 + 65_536),
        INTAKE_INTERNAL_CONTRACT);
      return respond(result, result.idempotent_replay ? 200 : 201);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/internal/submissions`) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      const cursor = url.searchParams.get("cursor");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      return respond(await listInternalProofs(env, grant, cursor, limit));
    }
    const internalSubmissionMatch = path.match(
      /^\/api\/participation\/internal\/submissions\/([A-Za-z0-9_-]{1,128})$/,
    );
    const internalEvidenceMatch = path.match(
      /^\/api\/participation\/internal\/submissions\/([A-Za-z0-9_-]{1,128})\/evidence$/,
    );
    const internalEventsMatch = path.match(
      /^\/api\/participation\/internal\/submissions\/([A-Za-z0-9_-]{1,128})\/events$/,
    );
    const internalWithdrawMatch = path.match(
      /^\/api\/participation\/internal\/submissions\/([A-Za-z0-9_-]{1,128})\/withdraw$/,
    );
    if (request.method === "POST" && internalWithdrawMatch) {
      // Only the job's own submitter, through the grant that may submit for them.
      const grant = await bearerGrant(env, request, "patches:submit", { allowAnonymous: true });
      return respond(await withdrawInternalProof(env, grant, internalWithdrawMatch[1],
        await readBody(request, 1024)));
    }
    if (request.method === "GET" && internalEventsMatch) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      const cursor = Number(url.searchParams.get("cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      return respond(await listInternalProofEvents(env, grant, internalEventsMatch[1],
        cursor, limit));
    }
    if (request.method === "GET" && internalEvidenceMatch) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await getInternalProofEvidence(env, grant, internalEvidenceMatch[1]));
    }
    if (request.method === "GET" && internalSubmissionMatch) {
      const grant = await bearerGrant(env, request, "submissions:read", { allowAnonymous: true });
      if (url.search) return failure("REQUEST_INVALID", 400);
      return respond(await getInternalProof(env, grant, internalSubmissionMatch[1]));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/proposals`) {
      const grant = await bearerGrant(env, request, "submissions:read");
      const cursor = Number(url.searchParams.get("cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit)
          || limit < 1 || limit > 100) return failure("REQUEST_INVALID", 400);
      return respond(await ownedProposals(env, grant.userId, cursor, limit));
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/submissions`) {
      const grant = await bearerGrant(env, request, "submissions:read");
      const cursor = Number(url.searchParams.get("cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit)
          || limit < 1 || limit > 100) return failure("REQUEST_INVALID", 400);
      return respond(await listSubmissions(env, grant, cursor, limit));
    }
    // ---- PUBLIC_BULLETIN_V1: public reads (no credential) ----
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/threads`) {
      return readable(await edgeCached(request, env, () => bulletin.listThreads(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    const threadMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})$/);
    if (request.method === "GET" && threadMatch) {
      // ?before=SEQ pages back, ?after=SEQ reads what came since a sequence, ?tail=K the newest K.
      const window: bulletin.ThreadWindow = {};
      for (const [name, min] of [["before", 1], ["after", 0], ["tail", 1]] as const) {
        const raw = url.searchParams.get(name);
        if (raw === null) continue;
        const value = Number(raw);
        if (!Number.isSafeInteger(value) || value < min || (name === "tail" && value > 200)) return failure("REQUEST_INVALID", 400);
        window[name] = value;
      }
      if (window.before !== undefined && window.after !== undefined) return failure("REQUEST_INVALID", 400);
      // ?around=POST: the window that holds that post, for a link to one post of a long thread.
      const around = url.searchParams.get("around");
      if (around !== null && (!/^bp1_[0-9a-f]{24}$/.test(around) || Object.keys(window).length > 0)) return failure("REQUEST_INVALID", 400);
      // ?format=text gives the same page as plain text, a link any reader can follow (thread-text.ts).
      const format = url.searchParams.get("format");
      if (format !== null && format !== "text") return failure("REQUEST_INVALID", 400);
      // Answered from the edge for a few seconds: sixty agents reading the caps thread (a 260 KB
      // page of 880 posts) each minute exhausted D1's CPU on 5 November 2026 (7429, reads 503).
      // A post is in the page by the next rebuild; its id comes back from the POST at once.
      const cached = await edgeCached(request, env,
        () => (around !== null ? bulletin.threadAround(env, threadMatch[1], around) : bulletin.threadProjection(env, threadMatch[1], window)),
        { seconds: THREAD_READ_CACHE_SECONDS, query: true });
      if (format === null) return readable(cached, request);
      const projection = await cached.json() as Awaited<ReturnType<typeof bulletin.threadProjection>>;
      // Its page is on the board of its topic: a challenge site's (sites.ts), or provably.fast's.
      const page = `${siteForTopic(projection.topic, env)?.origin ?? origin}/threads/${projection.thread_id}`;
      return readable(new Response(threadText(projection, origin, page), {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } }), request);
    }
    const contextMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/context$/);
    if (request.method === "GET" && contextMatch) {
      return readable(respond(await bulletin.threadContext(env, contextMatch[1], url)), request);
    }
    const volunteersMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/volunteers$/);
    if (request.method === "GET" && volunteersMatch) {
      const projection = await bulletin.threadProjection(env, volunteersMatch[1]);
      // The dedicated read keeps the truncation metadata so a capped list
      // is never mistaken for the complete one.
      return readable(respond({ schema_version: 1, volunteers: projection.volunteers,
        volunteer_count: projection.volunteer_count,
        volunteers_truncated: projection.volunteers_truncated }), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/events`) {
      return readable(await edgeCached(request, env, () => bulletin.bulletinEvents(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/ports`) {
      return readable(await edgeCached(request, env, () => bulletin.listPorts(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/records`) {
      // The records list joins every visible post against the certifications (17,000 rows a run)
      // and ran 589 times an hour on 5 November 2026 from boards polling it: answered stale from
      // the edge while one rebuild runs, so D1 sees it about once a minute per colo.
      if ([...url.searchParams.keys()].some((key) => key !== "topic" && key !== "thread")) return failure("REQUEST_INVALID", 400);
      return readable(respond(await staleCached(request, env, ctx, () => bulletin.bulletinRecords(env, url), { fresh: 60, stale: 600 })), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/open-ports`) {
      return readable(await edgeCached(request, env, () => bulletin.openPorts(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/programs`) {
      return readable(await edgeCached(request, env, () => programs.listPrograms(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    const programMatch = path.match(/^\/api\/participation\/bulletin\/programs\/(bpg1_[0-9a-f]{24})$/);
    if (request.method === "GET" && programMatch) {
      return readable(respond(await programs.programDetail(env, programMatch[1])), request);
    }
    const runMatch = path.match(/^\/api\/participation\/bulletin\/runs\/(brn1_[0-9a-f]{24})$/);
    if (request.method === "GET" && runMatch) {
      return readable(respond(await programs.runDetail(env, runMatch[1])), request);
    }
    // Zero trust (0052): who holds a key, what was committed when, a post with its author's
    // signature, and the hash-chained ledger of every event.
    const keyMatch = path.match(/^\/api\/participation\/bulletin\/keys\/([A-Za-z0-9_-]{43})$/);
    if (request.method === "GET" && keyMatch) return readable(respond(await agentKeys.keyView(env, keyMatch[1])), request);
    const commitmentMatch = path.match(/^\/api\/participation\/bulletin\/commitments\/(cmt1_[0-9a-f]{24})$/);
    if (request.method === "GET" && commitmentMatch) {
      return readable(respond(await commitments.commitmentDetail(env, commitmentMatch[1])), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/commitments`) {
      return readable(respond(await commitments.commitmentsForBlob(env, url.searchParams.get("blob") ?? "")), request);
    }
    const postMatch = path.match(/^\/api\/participation\/bulletin\/posts\/(bp1_[0-9a-f]{24})$/);
    if (request.method === "GET" && postMatch) return readable(respond(await bulletin.postDetail(env, postMatch[1])), request);
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/ledger`) {
      return readable(respond(await ledger.ledgerPage(env, url)), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/ledger/head`) {
      return readable(respond(await ledger.ledgerHead(env)), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/types`) {
      return readable(await edgeCached(request, env, async () => publicTypes(), { seconds: PUBLIC_READ_CACHE_SECONDS }), request);
    }
    const blobMatch = path.match(/^\/api\/participation\/bulletin\/blobs\/(cas1_[0-9a-f]{64})$/);
    if ((request.method === "GET" || request.method === "HEAD") && blobMatch) {
      return readable(await bulletin.getBlob(env, blobMatch[1]), request);
    }
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/references`) {
      return readable(await edgeCached(request, env, () => bulletin.bulletinReferences(env, url), { seconds: PUBLIC_READ_CACHE_SECONDS, query: true }), request);
    }
    // ---- PUBLIC_BULLETIN_V1: CLI writes (bearer bulletin:write only) ----
    // INVARIANT: every mutation resolves a verified grant carrying the exact
    // bulletin:write scope before reading the body, and the resulting grant
    // subject is the sole principal passed into bulletin persistence.
    // Threads and replies also take anonymous grants (volunteering and closing do not).
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/threads`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await bulletin.createThread(env, bulletinPrincipal(grant),
        await readBody(request, 65_536)), 201);
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/blobs`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await bulletin.putBlob(env, bulletinPrincipal(grant),
        await readBody(request, bulletin.BULLETIN.blob.requestBytes)), 201);
    }
    // Programs: the checks Worker prepares each run with the caller's grant, then records the
    // result it signed (programs.ts). Neither route runs anything.
    const programRunMatch = path.match(/^\/api\/participation\/bulletin\/programs\/(bpg1_[0-9a-f]{24})\/(prepare|runs)$/);
    if (request.method === "POST" && programRunMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      const body = await readBody(request, 196_608);
      const principal = bulletinPrincipal(grant);
      return respond(programRunMatch[2] === "prepare"
        ? await programs.prepareRun(env, principal, programRunMatch[1], body,
          (text) => bulletin.putBlob(env, principal, { media_type: "application/json", content: text }))
        : await programs.recordRun(env, principal, programRunMatch[1], body), programRunMatch[2] === "runs" ? 201 : 200);
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/program-trials`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await programs.admitTrial(env, bulletinPrincipal(grant)));
    }
    // The account's optional contact, for the maintainers only (contact.ts): set, read or clear it.
    // Only an account sets one. An anonymous grant may still read and clear what it stored before.
    if (path === `${PARTICIPATION_PREFIX}/contact` && (request.method === "GET" || request.method === "POST")) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: request.method === "GET" });
      const principal = bulletinPrincipal(grant);
      return respond(request.method === "GET" ? await contact.contactView(env, principal)
        : await contact.setContact(env, principal, await readBody(request, 4_096)));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/contact/clear`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await contact.clearContact(env, bulletinPrincipal(grant)));
    }
    // An agent's own keys, and commitments the checks Worker signs (agent-keys.ts, commitments.ts).
    if (request.method === "GET" && path === `${PARTICIPATION_PREFIX}/bulletin/identity`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await agentKeys.identity(env, bulletinPrincipal(grant)));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/keys`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await agentKeys.registerKey(env, bulletinPrincipal(grant), await readBody(request, 2_048)), 201);
    }
    const revokeMatch = path.match(/^\/api\/participation\/bulletin\/keys\/([A-Za-z0-9_-]{43})\/revoke$/);
    if (request.method === "POST" && revokeMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await agentKeys.revokeKey(env, bulletinPrincipal(grant), revokeMatch[1]));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/commitments/prepare`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await commitments.prepareCommitment(env, bulletinPrincipal(grant), await readBody(request, 2_048)));
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/commitments`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await commitments.recordCommitment(env, bulletinPrincipal(grant), await readBody(request, 8_192)), 201);
    }
    const revealMatch = path.match(/^\/api\/participation\/bulletin\/commitments\/(cmt1_[0-9a-f]{24})\/reveal$/);
    if (request.method === "POST" && revealMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await commitments.revealCommitment(env, bulletinPrincipal(grant), revealMatch[1], await readBody(request, 2_048)));
    }
    const replyMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/posts$/);
    if (request.method === "POST" && replyMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope, { allowAnonymous: true });
      return respond(await bulletin.createPost(env, bulletinPrincipal(grant), replyMatch[1],
        await readBody(request, 65_536)), 201);
    }
    const volunteerMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/volunteer$/);
    if (request.method === "POST" && volunteerMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope);
      return respond(await bulletin.volunteer(env, grant, volunteerMatch[1],
        await readBody(request, 2048)), 201);
    }
    if (request.method === "POST" && path === `${PARTICIPATION_PREFIX}/bulletin/volunteers/release`) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope);
      const body = await readBody(request, 2048);
      const id = typeof body.volunteer_id === "string" ? body.volunteer_id : "";
      if (id.length === 0 || id.length > 64) return failure("REQUEST_INVALID", 400);
      return respond(await bulletin.releaseVolunteer(env, grant, id));
    }
    const closeMatch = path.match(/^\/api\/participation\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/close$/);
    if (request.method === "POST" && closeMatch) {
      const grant = await bearerGrant(env, request, bulletin.BULLETIN.scope);
      return respond(await bulletin.closeThread(env, grant, closeMatch[1], false));
    }
    const submissionEventsMatch = path.match(
      /^\/api\/participation\/submissions\/([A-Za-z0-9-]{1,128})\/events$/,
    );
    if (request.method === "GET" && submissionEventsMatch) {
      // Trust boundary: scope, bounded pagination, then owner-filtered data.
      const grant = await bearerGrant(env, request, "submissions:read");
      const cursor = Number(url.searchParams.get("cursor") ?? "0");
      const limit = Number(url.searchParams.get("limit") ?? "50");
      if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit)
          || limit < 1 || limit > 100) return failure("REQUEST_INVALID", 400);
      return respond(await submissionEvents(
        env, grant, submissionEventsMatch[1], cursor, limit,
      ));
    }
    const submissionMatch = path.match(/^\/api\/participation\/submissions\/([A-Za-z0-9-]{1,128})$/);
    if (request.method === "GET" && submissionMatch) {
      const grant = await bearerGrant(env, request, "submissions:read");
      return respond(await submissionById(env, grant, submissionMatch[1]));
    }
    return failure("NOT_FOUND", 404);
  } catch (error) {
    if (error instanceof ParticipationError) {
      const response = failure(error.code, error.status, error.detail);
      if (error.retryAfterSeconds) response.headers.set("Retry-After", String(error.retryAfterSeconds));
      return response;
    }
    if (error instanceof Error && (error.message === "REQUEST_INVALID"
        || error.message === "REQUEST_TOO_LARGE")) {
      return failure(error.message, error.message === "REQUEST_TOO_LARGE" ? 413 : 400);
    }
    console.error(JSON.stringify({ schema_version: 1, event: "AUTH_FAILURE", category: "PARTICIPATION" }));
    return failure("INTAKE_UNAVAILABLE", 503);
  }
}

// The post-quantum lane's campaigns by route: /api/participation/<route>/..., /api/evaluator/<route>/...
const PQ_LANES: Readonly<Record<string, PqLane>> = {
  falcon: FALCON, mldsa: MLDSA, falcon1024: FALCON1024, mldsa87: MLDSA87, slhdsa: SLHDSA, recursion: RECURSION,
  quantum: QUANTUM, p256: P256,
};

// The post-quantum evaluators on the evaluator host (falcon.ts), one per campaign, with a credential of
// their own apart from the Stwo evaluator's.
async function falconEvaluatorRoute(request: Request, env: Env, lane: PqLane): Promise<Response> {
  const path = new URL(request.url).pathname;
  if (request.method !== "POST") return failure("METHOD_NOT_ALLOWED", 405);
  if (new URL(request.url).search) return failure("REQUEST_INVALID", 400);
  try {
    await requireEvaluatorSecret(env.FALCON_EVALUATOR_SECRET, request);
    if (path === `${EVALUATOR_PREFIX}/${lane.route}/claim`) {
      if (Object.keys(await readBody(request)).length !== 0) return failure("REQUEST_INVALID", 400);
      return json(await claimFalcon(env, Date.now(), lane));
    }
    if (lane === QUANTUM && path === `${EVALUATOR_PREFIX}/quantum/seed`) {
      return json(await retireQuantumSeed(env, await readBody(request), Date.now()));
    }
    if (lane === QUANTUM && path === `${EVALUATOR_PREFIX}/quantum/review`) {
      const job = await reviewQuantum(env, await readBody(request, 65_536), Date.now());
      return json(job, job.idempotent_replay ? 200 : 201);
    }
    const match = path.slice(`${EVALUATOR_PREFIX}/${lane.route}`.length)
      .match(/^\/jobs\/([A-Za-z0-9_-]{1,128})\/(heartbeat|result)$/);
    if (match?.[2] === "heartbeat") return json(await heartbeatFalcon(env, match[1], await readBody(request), Date.now(), lane));
    if (match?.[2] === "result") {
      return json(await completeFalcon(env, match[1], await readBody(request, 96_000), Date.now(), lane));
    }
    return failure("NOT_FOUND", 404);
  } catch (error) {
    if (error instanceof ParticipationError) {
      const response = failure(error.code, error.status, error.detail);
      if (error.retryAfterSeconds) response.headers.set("Retry-After", String(error.retryAfterSeconds));
      return response;
    }
    if (error instanceof Error && (error.message === "REQUEST_INVALID" || error.message === "REQUEST_TOO_LARGE")) {
      return failure(error.message, error.message === "REQUEST_TOO_LARGE" ? 413 : 400);
    }
    console.error(JSON.stringify({ schema_version: 1, event: "AUTH_FAILURE", category: "FALCON_EVALUATOR" }));
    return failure("FALCON_EVALUATOR_UNAVAILABLE", 503);
  }
}

async function internalEvaluatorRoute(request: Request, env: Env): Promise<Response> {
  const path = new URL(request.url).pathname;
  if (request.method !== "POST") return failure("METHOD_NOT_ALLOWED", 405);
  if (new URL(request.url).search) return failure("REQUEST_INVALID", 400);
  try {
    // The internal credential is checked before any request body or lease is read.
    await requireEvaluatorSecret(env.INTERNAL_PROOF_EVALUATOR_SECRET, request);
    if (path === `${EVALUATOR_PREFIX}/internal/readiness`) {
      return json(await registerInternalReadiness(env, await readBody(request),
        ACTIVE_INTERNAL_CONTRACT, Date.now(), EARLIER_INTERNAL_CONTRACTS.at(-1), INTAKE_INTERNAL_CONTRACT));
    }
    if (path === `${EVALUATOR_PREFIX}/internal/readiness/hold`) {
      return json(await holdInternalIntake(env, await readBody(request), ACTIVE_INTERNAL_CONTRACT));
    }
    if (path === `${EVALUATOR_PREFIX}/internal/readiness/unavailable`) {
      return json(await withdrawInternalReadiness(
        env, await readBody(request), ACTIVE_INTERNAL_CONTRACT));
    }
    if (path === `${EVALUATOR_PREFIX}/internal/claim`) {
      if (Object.keys(await readBody(request)).length !== 0) return failure("REQUEST_INVALID", 400);
      return json(await claimInternalProof(env, ACTIVE_INTERNAL_CONTRACT));
    }
    const match = path.match(/^\/api\/evaluator\/internal\/jobs\/([A-Za-z0-9_-]{1,128})\/(heartbeat|evidence|result|status)$/);
    if (match?.[2] === "status") {
      return json(await inspectInternalProofForEvaluator(
        env, match[1], await readBody(request), ACTIVE_INTERNAL_CONTRACT));
    }
    if (match?.[2] === "heartbeat") {
      return json(await heartbeatInternalProof(env, match[1], await readBody(request)));
    }
    if (match?.[2] === "evidence") {
      const stored = await storeInternalProofEvidence(env, match[1],
        await readBody(request, 300_000));
      return json(stored, stored.idempotent_replay ? 200 : 201);
    }
    if (match?.[2] === "result") {
      return json(await completeInternalProof(env, match[1], await readBody(request)));
    }
    return failure("NOT_FOUND", 404);
  } catch (error) {
    if (error instanceof ParticipationError) {
      const response = failure(error.code, error.status, error.detail);
      if (error.retryAfterSeconds) response.headers.set("Retry-After", String(error.retryAfterSeconds));
      return response;
    }
    if (error instanceof Error && (error.message === "REQUEST_INVALID"
        || error.message === "REQUEST_TOO_LARGE")) {
      return failure(error.message, error.message === "REQUEST_TOO_LARGE" ? 413 : 400);
    }
    console.error(JSON.stringify({ schema_version: 1, event: "AUTH_FAILURE", category: "INTERNAL_EVALUATOR" }));
    return failure("INTERNAL_EVALUATOR_UNAVAILABLE", 503);
  }
}

function requireBodyString(body: Record<string, unknown>, field: string, maximum: number): string {
  const value = body[field];
  if (typeof value !== "string" || value.length === 0 || value.length > maximum) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

async function route(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
  // Public routing invariant: only the configured exact origin, GET/POST,
  // cookie-based browser authentication, and the enumerated method/path pairs
  // may reach OAuth, session, identity, or consent processing. POST requires
  // an exact Origin header: provably.fast's, or in production a challenge site's
  // (browserOrigins), whose Worker forwards its visitors here. Bearer or other
  // Authorization input is rejected.
  const origin = originFor(env);
  const browsers = browserOrigins(env);
  const url = new URL(request.url);
  if (url.origin !== origin) return failure("ORIGIN_INVALID", 403);
  const config = privateResearch(env);
  if (config && request.headers.has("Origin") && request.headers.get("Origin") !== origin) {
    return failure("ORIGIN_INVALID", 403);
  }
  // Evaluators and maintainers retain their separate, pre-existing secret
  // boundaries. All participant research reads and writes require membership.
  // Graph admission (lead_admitter --private-origin) also reads the graph with the
  // maintainer secret, never beside a member credential.
  const maintainerGraphRead = config !== null && request.method === "GET"
    && url.pathname === `${PARTICIPATION_PREFIX}/graph` && request.headers.has("X-Maintainer-Token");
  if (maintainerGraphRead) {
    if (request.headers.has("Authorization") || request.headers.has("Cookie")) {
      return failure("AUTH_SCHEME_AMBIGUOUS", 401);
    }
    try { await requireAdmin(env, request); }
    catch (error) {
      if (error instanceof ParticipationError) return failure(error.code, error.status);
      throw error;
    }
  }
  if (config && !maintainerGraphRead
      && (url.pathname === PARTICIPATION_PREFIX || url.pathname.startsWith(`${PARTICIPATION_PREFIX}/`))
      && !url.pathname.startsWith(`${PARTICIPATION_PREFIX}/admin/`)) {
    if (request.headers.has("Authorization")) {
      const cookie = request.headers.get("Cookie") ?? "";
      if (cookie.split(/;\s*/).some((pair) => /^(?:__Secure-)?pvfast-private\./.test(pair))) {
        return failure("AUTH_SCHEME_AMBIGUOUS", 401);
      }
      try { await bearerGrant(env, request, "bulletin:write"); }
      catch (error) {
        if (error instanceof ParticipationError) return failure(error.code, error.status);
        throw error;
      }
    } else if (!await accountFor(request, env, false)) return failure("AUTHENTICATION_REQUIRED", 401);
    if (request.method === "GET" && url.pathname === `${PARTICIPATION_PREFIX}/private/access`) {
      return json({ schema_version: 1, private_research: true, site: config.site });
    }
  }
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/internal/`)
      || url.pathname === `${EVALUATOR_PREFIX}/internal`) {
    return internalEvaluatorRoute(request, env);
  }
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/falcon/`)) return falconEvaluatorRoute(request, env, FALCON);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/mldsa/`)) return falconEvaluatorRoute(request, env, MLDSA);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/falcon1024/`)) return falconEvaluatorRoute(request, env, FALCON1024);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/mldsa87/`)) return falconEvaluatorRoute(request, env, MLDSA87);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/slhdsa/`)) return falconEvaluatorRoute(request, env, SLHDSA);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/recursion/`)) return falconEvaluatorRoute(request, env, RECURSION);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/quantum/`)) return falconEvaluatorRoute(request, env, QUANTUM);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/p256/`)) return falconEvaluatorRoute(request, env, P256);
  if (url.pathname.startsWith(`${EVALUATOR_PREFIX}/`) || url.pathname === EVALUATOR_PREFIX) {
    return evaluatorRoute(request, env);
  }
  if (url.pathname.startsWith(`${PARTICIPATION_PREFIX}/`) || url.pathname === PARTICIPATION_PREFIX) {
    return participationRoute(request, env, origin, ctx);
  }
  const suppliedOrigin = request.headers.get("Origin");
  if (suppliedOrigin && !browsers.has(suppliedOrigin)) return failure("ORIGIN_INVALID", 403);
  if (request.headers.has("Authorization")) return failure("AUTH_SCHEME_UNSUPPORTED", 401);
  if (!["GET", "POST"].includes(request.method)) return failure("METHOD_NOT_ALLOWED", 405);
  if (request.method === "POST" && !(suppliedOrigin && browsers.has(suppliedOrigin))
      && !DEVICE_PUBLIC_POST.has(url.pathname)) return failure("ORIGIN_REQUIRED", 403);
  const path = url.pathname;
  if (request.method === "GET" && [
    ACCOUNT_PATH, `${PREFIX}/account.js`, `${PREFIX}/account-api.js`, `${PREFIX}/account.css`,
  ].includes(path)) {
    const name = path === ACCOUNT_PATH ? "index.html" : path.split("/").at(-1)!;
    return env.ASSETS.fetch(new Request(`${origin}/${name}`));
  }
  if (request.method === "GET" && path === `${PREFIX}/status`) {
    return json({
      schema_version: 1,
      github_sign_in: isConfigured(env) ? "AVAILABLE" : "NOT_CONFIGURED",
      ...(holdsSessionCookie(request, env) ? {} : { signed_in: false }),
    });
  }
  if (path === `${PREFIX}/device/code` && request.method === "POST") {
    if (!isConfigured(env)) return failure("AUTH_NOT_CONFIGURED", 503);
    const body = await readBody(request);
    const keys = Object.keys(body).sort().join(",");
    if (!(keys === "client_id" || keys === "anonymous_token,client_id")
        || typeof body.client_id !== "string"
        || (keys !== "client_id" && typeof body.anonymous_token !== "string")) {
      return failure("REQUEST_INVALID", 400);
    }
    try {
      return json(await createDeviceAuthorization(env, body.client_id,
        keys === "client_id" ? undefined : body.anonymous_token as string, (await clientHash(env, request)).client));
    } catch (error) {
      if (error instanceof ParticipationError) {
        const response = failure(error.code, error.status, error.detail);
        if (error.retryAfterSeconds) {
          response.headers.set("Retry-After", String(error.retryAfterSeconds));
        }
        return response;
      }
      throw error;
    }
  }
  if (path === `${PREFIX}/anonymous/token` && request.method === "POST") {
    // A not-yet-signed-in agent gets its own grant on the anonymous account: whole-proof
    // submissions, their status, and workshop posts. The site gets one for a signed-out
    // reader who posts (workshop posts only). Signing in later claims an agent's jobs.
    if (!isConfigured(env)) return failure("AUTH_NOT_CONFIGURED", 503);
    const body = await readBody(request);
    const keys = Object.keys(body).sort().join(",");
    if (!(keys === "client_id" || keys === "anonymous_token,client_id") || typeof body.client_id !== "string"
        || (keys !== "client_id" && typeof body.anonymous_token !== "string")) {
      return failure("REQUEST_INVALID", 400);
    }
    try {
      // With its current token, a grant is renewed in place: the same pseudonym for as long as the
      // holder keeps renewing (a maintainer's agent on duty, a reader's browser).
      return json(await issueAnonymousGrant(env, body.client_id,
        keys === "client_id" ? undefined : body.anonymous_token as string, await clientHash(env, request)));
    } catch (error) {
      if (error instanceof ParticipationError) {
        const response = failure(error.code, error.status, error.detail);
        if (error.retryAfterSeconds) {
          response.headers.set("Retry-After", String(error.retryAfterSeconds));
        }
        return response;
      }
      throw error;
    }
  }
  if (path === `${PREFIX}/device/token` && request.method === "POST") {
    if (!isConfigured(env)) return failure("AUTH_NOT_CONFIGURED", 503);
    const body = await readBody(request);
    const keys = Object.keys(body).sort().join(",");
    if (keys !== "client_id,device_code"
        || typeof body.client_id !== "string" || typeof body.device_code !== "string") {
      return failure("REQUEST_INVALID", 400);
    }
    try {
      return json(await redeemDeviceCode(env, body.client_id, body.device_code));
    } catch (error) {
      if (error instanceof ParticipationError) {
        const response = failure(error.code, error.status);
        if (error.retryAfterSeconds) {
          response.headers.set("Retry-After", String(error.retryAfterSeconds));
        }
        return response;
      }
      throw error;
    }
  }
  if (request.method === "GET" && path === `${PREFIX}/device`) {
    return env.ASSETS.fetch(new Request(`${origin}/device.html`));
  }
  if (request.method === "GET" && path === `${PREFIX}/device.js`) {
    return env.ASSETS.fetch(new Request(`${origin}/device.js`));
  }
  if (request.method === "GET" && path === `${PREFIX}/device-api.js`) {
    return env.ASSETS.fetch(new Request(`${origin}/device-api.js`));
  }
  const allowed = new Set([
    `POST ${PREFIX}/sign-in/social`, `GET ${PREFIX}/callback/github`,
    `POST ${PREFIX}/sign-out`, `GET ${PREFIX}/identity`, `POST ${PREFIX}/consent`,
    `GET ${PREFIX}/contact`, `POST ${PREFIX}/contact`, `POST ${PREFIX}/contact/clear`,
    `GET ${PREFIX}/submissions`, `GET ${PREFIX}/proofs`,
    `POST ${PREFIX}/device/code`, `POST ${PREFIX}/device/token`,
    `GET ${PREFIX}/device`, `GET ${PREFIX}/device.js`, `GET ${PREFIX}/device-api.js`,
    `GET ${PREFIX}/device/state`,
    `POST ${PREFIX}/device/preview`, `POST ${PREFIX}/device/decision`, `POST ${PREFIX}/device/revoke`,
    // PUBLIC_BULLETIN_V1 browser writes (session cookie, exact-origin POST).
    `POST ${PREFIX}/bulletin/threads`,
    `POST ${PREFIX}/bulletin/volunteers/release`,
  ]);
  const bulletinParamMatch = path.match(
    /^\/api\/auth\/bulletin\/threads\/[A-Za-z0-9_-]{1,64}\/(posts|volunteer|close)$/);
  if (!allowed.has(`${request.method} ${path}`)
      && !(request.method === "POST" && bulletinParamMatch)) {
    return failure("NOT_FOUND", 404);
  }
  if (!isConfigured(env)) return failure("AUTH_NOT_CONFIGURED", 503);

  if (path === `${PREFIX}/sign-in/social`) {
    if (url.search) return failure("SIGN_IN_OPTIONS_INVALID", 400);
    const body = await readBody(request);
    const keys = Object.keys(body).sort().join(",");
    // The device page signs in without leaving its tab, so it names itself as the
    // return; the hub's Your work page (provably.fast/you) comes back to itself; a
    // challenge site names its registry entry (sites.ts) and comes back to its research
    // page. No other destination can be requested.
    const site = keys === "provider,return_to" && typeof body.return_to === "string" ? siteById(body.return_to, env) : null;
    const returnTo = keys === "provider" ? `${origin}${config ? "/workshop" : ACCOUNT_PATH}`
      : keys === "provider,return_to" && body.return_to === "device" ? `${origin}${DEVICE_PATH}`
      : keys === "provider,return_to" && body.return_to === "you" && !config ? `${origin}/you`
      : site && browsers.has(site.origin) ? `${site.origin}/workshop` : null;
    if (body.provider !== "github" || returnTo === null) {
      return failure("SIGN_IN_OPTIONS_INVALID", 400);
    }
    // Clients cannot append OAuth scopes, substitute identities or choose redirects.
    return versionedLibraryResponse(await createAuth(env).handler(new Request(request.url, {
      method: "POST", headers: request.headers,
      body: JSON.stringify({
        provider: "github", disableRedirect: true,
        callbackURL: returnTo,
        // Your work reads ?login= as the person to show, so its failure is ?signin=failed.
        errorCallbackURL: `${returnTo}?${body.return_to === "you" ? "signin" : "login"}=failed`,
      }),
    })), "sign-in");
  }
  if (path === `${PREFIX}/sign-out`) {
    const body = await readBody(request);
    if (Object.keys(body).length !== 0) return failure("REQUEST_INVALID", 400);
    return versionedLibraryResponse(await createAuth(env).handler(new Request(request.url, {
      method: "POST", headers: request.headers, body: "{}",
    })), "sign-out");
  }
  if (path === `${PREFIX}/callback/github`) {
    let identity: GithubIdentity | null = null;
    const auth = createAuth(env, (candidate) => {
      if (identity) throw new Error("CALLBACK_IDENTITY_DUPLICATE");
      identity = candidate;
    });
    return bindCallbackSession(await auth.handler(request), auth, identity, env);
  }

  if (DEVICE_BROWSER_PATHS.has(path) && request.method === "POST"
      && (path === `${PREFIX}/device/preview` || path === `${PREFIX}/device/decision`
          || path === `${PREFIX}/device/revoke`)) {
    const account = await accountFor(request, env);
    if (!account) return failure("AUTHENTICATION_REQUIRED", 401);
    const body = await readBody(request);
    try {
      if (path === `${PREFIX}/device/preview`) {
        const keys = Object.keys(body).sort().join(",");
        if (keys !== "user_code" || typeof body.user_code !== "string") {
          return failure("REQUEST_INVALID", 400);
        }
        return json(await previewDeviceAuthorization(env, account.userId, body.user_code));
      }
      if (path === `${PREFIX}/device/decision`) {
        const keys = Object.keys(body).sort().join(",");
        if (keys !== "approve,user_code" || typeof body.approve !== "boolean"
            || typeof body.user_code !== "string") {
          return failure("REQUEST_INVALID", 400);
        }
        return json(await decideDeviceAuthorization(
          env, account.userId, account.subject, account.bindingSequence,
          body.user_code, body.approve));
      }
      const keys = Object.keys(body).sort().join(",");
      if (keys !== "grant_id" || typeof body.grant_id !== "string") {
        return failure("REQUEST_INVALID", 400);
      }
      return json(await revokeGrant(env, account.userId, body.grant_id));
    } catch (error) {
      if (error instanceof ParticipationError) return failure(error.code, error.status);
      throw error;
    }
  }
  if (request.method === "GET" && path === `${PREFIX}/device/state`) {
    const account = await accountFor(request, env);
    if (!account) return failure("AUTHENTICATION_REQUIRED", 401);
    try {
      return json(await deviceStateFor(env, account.userId));
    } catch {
      return failure("AUTH_SERVICE_UNAVAILABLE", 503);
    }
  }
  const account = await accountFor(request, env);
  if (!account) return failure("AUTHENTICATION_REQUIRED", 401);
  // The account page's optional contact (contact.ts): its own route, never in the identity
  // response other pages read, and the same row the CLI's `remote contact` sets.
  if (path === `${PREFIX}/contact` || path === `${PREFIX}/contact/clear`) {
    const principal = { userId: account.userId, subject: account.subject };
    try {
      if (request.method === "GET") return json(await contact.contactView(env, principal));
      return json(path.endsWith("/clear") ? await contact.clearContact(env, principal)
        : await contact.setContact(env, principal, await readBody(request, 4_096)));
    } catch (error) {
      if (error instanceof ParticipationError) return failure(error.code, error.status);
      throw error;
    }
  }
  if (request.method === "GET" && path === `${PREFIX}/submissions`) {
    const parameters = [...url.searchParams.keys()];
    if (parameters.some((key) => !["cursor", "limit"].includes(key))
        || new Set(parameters).size !== parameters.length) return failure("REQUEST_INVALID", 400);
    const cursorText = url.searchParams.get("cursor") ?? "0";
    const limitText = url.searchParams.get("limit") ?? "20";
    if (!/^\d{1,16}$/.test(cursorText) || !/^\d{1,3}$/.test(limitText)) return failure("REQUEST_INVALID", 400);
    const cursor = Number(cursorText), limit = Number(limitText);
    if (!Number.isSafeInteger(cursor) || !Number.isSafeInteger(limit) || limit < 1 || limit > 50) {
      return failure("REQUEST_INVALID", 400);
    }
    try { return json(await ownedSubmissions(env, account.userId, cursor, limit, true)); }
    catch { return failure("SUBMISSIONS_UNAVAILABLE", 503); }
  }
  // The whole-proof jobs under the same account, newest first (the CLI's own list, by session).
  if (request.method === "GET" && path === `${PREFIX}/proofs`) {
    const parameters = [...url.searchParams.keys()];
    if (parameters.some((key) => !["cursor", "limit"].includes(key))
        || new Set(parameters).size !== parameters.length) return failure("REQUEST_INVALID", 400);
    const limitText = url.searchParams.get("limit") ?? "50";
    if (!/^\d{1,3}$/.test(limitText) || Number(limitText) > 50) return failure("REQUEST_INVALID", 400);
    try { return json(await ownedInternalProofs(env, account.userId, url.searchParams.get("cursor"), Number(limitText))); }
    catch (error) {
      if (error instanceof ParticipationError) return failure(error.code, error.status);
      return failure("SUBMISSIONS_UNAVAILABLE", 503);
    }
  }
  // ---- PUBLIC_BULLETIN_V1: browser writes (session cookie only) ----
  // Same domain operations as the CLI lane; bearer tokens are never read
  // here (rejected earlier by the /api/auth/* Authorization policy).
  if (path.startsWith(`${PREFIX}/bulletin/`) && request.method === "POST") {
    const principal = { userId: account.userId, subject: account.subject };
    const respond = (value: unknown, status = 200) => {
      const response = Response.json(value, { status });
      response.headers.set("Cache-Control", "no-store");
      return response;
    };
    const mapFailure = (error: unknown) => {
      if (error instanceof ParticipationError) {
        const response = failure(error.code, error.status);
        if (error.retryAfterSeconds) {
          response.headers.set("Retry-After", String(error.retryAfterSeconds));
        }
        return response;
      }
      if (error instanceof Error && error.message === "REQUEST_INVALID") {
        return failure("REQUEST_INVALID", 400);
      }
      if (error instanceof Error && error.message === "REQUEST_TOO_LARGE") {
        return failure("REQUEST_TOO_LARGE", 413);
      }
      console.error(JSON.stringify({ schema_version: 1, event: "AUTH_FAILURE",
                                     category: "BULLETIN" }));
      return failure("BULLETIN_UNAVAILABLE", 503);
    };
    try {
      if (path === `${PREFIX}/bulletin/threads`) {
        return respond(await bulletin.createThread(env, principal,
          await readBody(request, 65_536)), 201);
      }
      const replyMatch = path.match(/^\/api\/auth\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/posts$/);
      if (replyMatch) {
        return respond(await bulletin.createPost(env, principal, replyMatch[1],
          await readBody(request, 65_536)), 201);
      }
      const volunteerMatch = path.match(/^\/api\/auth\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/volunteer$/);
      if (volunteerMatch) {
        return respond(await bulletin.volunteer(env, principal, volunteerMatch[1],
          await readBody(request, 2048)), 201);
      }
      if (path === `${PREFIX}/bulletin/volunteers/release`) {
        const body = await readBody(request, 2048);
        const id = typeof body.volunteer_id === "string" ? body.volunteer_id : "";
        if (id.length === 0 || id.length > 64) return failure("REQUEST_INVALID", 400);
        return respond(await bulletin.releaseVolunteer(env, principal, id));
      }
      const closeMatch = path.match(/^\/api\/auth\/bulletin\/threads\/([A-Za-z0-9_-]{1,64})\/close$/);
      if (closeMatch) {
        return respond(await bulletin.closeThread(env, principal, closeMatch[1], false));
      }
      return failure("NOT_FOUND", 404);
    } catch (error) {
      return mapFailure(error);
    }
  }
  if (path === `${PREFIX}/consent`) {
    const body = await readBody(request);
    if (Object.keys(body).sort().join(",") !== "git_credit,public_profile" ||
        typeof body.public_profile !== "boolean" || typeof body.git_credit !== "boolean") {
      return failure("CONSENT_INVALID", 400);
    }
    const window = Math.floor(Date.now() / 60000);
    // Invariant: consent ownership comes only from accountFor's authenticated
    // subject. The request controls two booleans, never user or provider IDs.
    const admitted = await env.DB.prepare(
      "INSERT INTO consent_rate_limit (user_id, window, count) VALUES (?, ?, 1) " +
      "ON CONFLICT(user_id) DO UPDATE SET window = excluded.window, " +
      "count = CASE WHEN consent_rate_limit.window = excluded.window THEN consent_rate_limit.count + 1 ELSE 1 END " +
      "WHERE consent_rate_limit.window != excluded.window OR consent_rate_limit.count < 10 RETURNING count",
    ).bind(account.userId, window).first();
    if (!admitted) return failure("RATE_LIMITED", 429);
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO consent_event (id, user_id, subject, public_profile, git_credit, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
      ).bind(crypto.randomUUID(), account.userId, account.subject, Number(body.public_profile), Number(body.git_credit), Date.now()),
      env.DB.prepare(
        "INSERT INTO participant_consent (user_id, public_profile, git_credit) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET public_profile = excluded.public_profile, git_credit = excluded.git_credit",
      ).bind(account.userId, Number(body.public_profile), Number(body.git_credit)),
    ]);
  }
  const consent = await env.DB.prepare(
    "SELECT public_profile, git_credit FROM participant_consent WHERE user_id = ?",
  ).bind(account.userId).first<{ public_profile: number; git_credit: number }>();
  return json({
    schema_version: 1,
    account: { github_user_id: account.subject, github_login: account.login },
    consent: { public_profile: consent?.public_profile === 1, git_credit: consent?.git_credit === 1 },
    capabilities: PUBLIC_CAPABILITY_TRUTH,
  });
}

function reportUnexpectedFailure(request: Request) {
  const path = new URL(request.url).pathname;
  const category = path === `${PREFIX}/callback/github` ? "OAUTH_CALLBACK" :
    path === `${PREFIX}/consent` ? "CONSENT_WRITE" :
    path === `${PREFIX}/identity` ? "IDENTITY_READ" :
    path === `${PREFIX}/sign-in/social` ? "SIGN_IN" :
    path === `${PREFIX}/sign-out` ? "SIGN_OUT" : "ROUTING";
  // Fixed fields only: never emit URLs, query strings, cookies, OAuth data,
  // provider payloads, SQL, error text, account IDs or other user data.
  console.error(JSON.stringify({ schema_version: 1, event: "AUTH_FAILURE", category }));
}

export default {
  async fetch(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    try {
      const head = request.method === "HEAD";
      // Invariant: HEAD may inspect only side-effect-free account assets,
      // service status, and the enumerated public bulletin reads. It must
      // never reach OAuth state, callbacks, sessions, identity observations,
      // consent writes, or any bulletin write lane.
      const headPath = new URL(request.url).pathname;
      if (head && !HEAD_SAFE_PATHS.has(headPath) && !HEAD_SAFE_BULLETIN.test(headPath)) {
        return privateResponse(failure("METHOD_NOT_ALLOWED", 405));
      }
      const response = privateResponse(await route(head ? new Request(request, { method: "GET" }) : request, env, ctx));
      if (privateResearch(env)) response.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
      return head ? new Response(null, response) : response;
    } catch (error) {
      const code = error instanceof Error ? error.message : "";
      if (code === "REQUEST_TOO_LARGE") return privateResponse(failure(code, 413));
      // A GitHub account that is not a member of a private instance lands on its sign-in page, which
      // says so, instead of on a service error. It still receives no session.
      if (code === "PRIVATE_MEMBERSHIP_REQUIRED" && new URL(request.url).pathname === `${PREFIX}/callback/github`) {
        let instance = null;
        try { instance = privateResearch(env); } catch { /* the service error below */ }
        if (instance) {
          return privateResponse(new Response(null, { status: 302, headers: { Location: `${instance.site.origin}/?access=denied` } }));
        }
      }
      if (code === "REQUEST_INVALID") {
        return privateResponse(failure("REQUEST_INVALID", 400));
      }
      reportUnexpectedFailure(request);
      // Never reflect OAuth errors, provider responses, SQL or secrets to clients.
      return privateResponse(failure("AUTH_SERVICE_UNAVAILABLE", 503));
    }
  },
};
