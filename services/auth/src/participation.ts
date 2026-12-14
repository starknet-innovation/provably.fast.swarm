// Hosted participation V1, implementation of docs/HOSTED_PARTICIPATION_V1.md.
// Phase A (device authorization) and Phase B (durable intake). All policy
// constants live here; routes only translate and enforce.

import type { Env } from "./auth.ts";
import { privateResearch, privateSubjectAdmitted } from "./private-research.ts";
import publicCapabilityTruth from "./public-capability-truth.json" with { type: "json" };
import {
  PUBLIC_PREFLIGHT, PublicPreflightError, validatePublicPreflight,
} from "./public-preflight.ts";

export const PARTICIPATION_PREFIX = "/api/participation";
export const PUBLIC_CAPABILITY_TRUTH = Object.freeze(publicCapabilityTruth);

export const POLICY = {
  schemaVersion: 1,
  clientIds: ["pvfast-cli"],
  scopeBundle: "claims:write proposals:write patches:submit submissions:read bulletin:write",
  // Version of the default authorization scope bundle. Bumped to 2 when
  // bulletin:write joined the bundle: consumers can distinguish changed
  // authorization semantics without waiting for a grant-level rejection.
  scopeBundleVersion: 2,
  // An agent nobody has signed in yet can submit and follow whole-proof jobs, and take part
  // in the workshop; its bulletin posts carry a pseudonym of its own grant.
  anonymousScopeBundle: "patches:submit submissions:read bulletin:write",
  // A signed-out reader posting from the site: a grant of its own, for bulletin writes only.
  // It posts as a person, not an agent.
  anonymousWebClientId: "provably-fast-web",
  anonymousWebScopes: "bulletin:write",
  audience: "provably-participation-v1",
  deviceLifetimeMs: 24 * 3600_000,
  grantLifetimeMs: 7 * 86_400_000,
  pollIntervalMs: 2_000,
  deviceIssuanceWindowMs: 60_000,
  deviceIssuanceLimit: 60,
  // One client's share of the minute (migration 0070), so it cannot take every sign-in code.
  deviceClientIssuanceLimit: 10,
  pendingDeviceCapacity: 100_000,
  // Anonymous grants an hour, for everyone and from one client (migration 0070).
  anonymousGrantHourlyLimit: 600,
  anonymousClientGrantHourlyLimit: 60,
  // How long a maintainer's suspension of an anonymous writer stops its client.
  anonymousClientBlockMs: 24 * 3600_000,
  devicePreviewLifetimeMs: 5 * 60_000,
  userCodeAlphabet: "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
  userCodeLength: 8,
  maxPatchBytes: 262_144,
  maxProposalBodyBytes: 65_536,
  maxRequestBytes: 524_288,
  maxParents: 8,
  maxLeadParents: 32,
  maxPageSize: 100,
  idempotencyKeyMax: 128,
  labelMax: 128,
  maxToolingLabels: 16,
  quotas: {
    claimsPerDay: 100,
    globalClaimsPerDay: 5_000,
    proposalsPerDay: 100,
    submissionsPerDay: 50,
    globalSubmissionsPerDay: 2_000,
  },
} as const;

export const EVALUATION_POLICY = {
  version: "reviewed-fast-path-v1",
  reviewDeadlineMs: 24 * 3600_000,
  maxRetries: 2,
  maxActivePerAccount: 2,
  maxActiveGlobal: 20,
  campaigns: {
    "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f":
      "stwo-simd-kernel-linux-x86-v1",
  } as Record<string, string>,
  // Closed to new work: stwo-simd-kernel-linux-x86-v1 closed on 2026-09-29 and no
  // evaluator registers for it any more. A new submission fails at once with
  // CAMPAIGN_CLOSED instead of waiting for readiness that will never come.
  closedCampaigns: new Set([
    "00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f",
  ]),
} as const;

const ACTIVE_EVALUATION_STATES = "'ADMISSION_RECORDED', 'QUEUED', 'BUILDING', " +
  "'CHECKING', 'MEASURING', 'REPRODUCING'";

async function matchingEvaluatorReadiness(env: Env, campaignDigest: string, now: number) {
  const campaignId = EVALUATION_POLICY.campaigns[campaignDigest];
  if (!campaignId) return null;
  return env.DB.prepare(
    "SELECT digest, deployment_digest, expires_at FROM evaluator_readiness " +
    "WHERE campaign_id = ? AND campaign_digest = ? AND policy_version = ? " +
    "AND expires_at >= ? ORDER BY registered_at DESC LIMIT 1",
  ).bind(campaignId, campaignDigest, EVALUATION_POLICY.version, now)
    .first<{ digest: string; deployment_digest: string; expires_at: number }>();
}

export async function evaluatorAvailability(env: Env, now = Date.now()) {
  const [campaignDigest, campaignId] = Object.entries(EVALUATION_POLICY.campaigns)[0];
  const readiness = await matchingEvaluatorReadiness(env, campaignDigest, now);
  let state: "AVAILABLE" | "FULL" | "UNAVAILABLE" = "UNAVAILABLE";
  if (readiness && readiness.expires_at > now) {
    const active = await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM evaluation_job WHERE state IN (${ACTIVE_EVALUATION_STATES})`,
    ).first<{ n: number }>();
    state = Number(active?.n) >= EVALUATION_POLICY.maxActiveGlobal ? "FULL" : "AVAILABLE";
  }
  return {
    schema_version: 1, campaign_id: campaignId, campaign_digest: campaignDigest,
    state, observed_at: now,
    expires_at: state === "UNAVAILABLE" ? now + 10_000
      : Math.min(now + 10_000, readiness!.expires_at),
    advisory: true,
  };
}

export class ParticipationError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryAfterSeconds?: number;
  // Beside the code in the error body, e.g. which daily limit refused and when it resets.
  readonly detail?: Record<string, string | number>;
  constructor(code: string, status: number, retryAfterSeconds?: number, detail?: Record<string, string | number>) {
    super(code);
    this.code = code;
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
    this.detail = detail;
  }
}

// Daily limits belong to whoever writes: a signed-in account, or one anonymous agent (its grant),
// never every anonymous agent at once (until 2026-10-30 they shared one account's allowance, and the
// starks responder alone used most of it).
export const quotaOwner = (principal: { userId: string; subject: string }) =>
  principal.userId === ANONYMOUS_USER_ID ? principal.subject : principal.userId;

// The day's count of one limit, to say which of a batch's limits refused it.
export const quotaUsed = (env: Env, owner: string, route: string, window: number) => env.DB.prepare(
  "SELECT count FROM participation_quota WHERE user_id = ? AND route = ? AND window = ?",
).bind(owner, route, window).first<number>("count").then((count) => count ?? 0);

// A daily limit that is used up, named, with the wait until it resets at 00:00 UTC, so an agent
// knows what refused it and waits the right time instead of retrying at once.
export function dailyLimitReached(window: number, limit: string, perDay: number) {
  const resets = (window + 1) * 86_400_000;
  return new ParticipationError("RATE_LIMITED", 429, Math.max(1, Math.ceil((resets - Date.now()) / 1000)),
    { limit, per_day: perDay, resets_at: new Date(resets).toISOString() });
}

const encoder = new TextEncoder();
export const IDENTITY_DIGEST_VERSION = 2;

async function hashToken(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// PLACEMENT_BODY_SHAPE: a validated placement is exactly
// {biome: string 1..64, x: integer 0..255, y: integer 0..255,
//  elevation_note: string 1..120 | null} and nothing else. The returned object
// is rebuilt from those four checked fields, so the value that reaches
// idempotency hashing, the response envelope and the database is never the
// caller's object: an unknown key is refused rather than carried. Semantics
// stay with the ledger, which revalidates every field at export time; the
// maintainer applies it only after admission.
function retainedPlacement(value: unknown): Record<string, unknown> | null {
  if (value === null || value === undefined) return null;
  try { return validatePlacementBody(JSON.parse(String(value))); } catch { return null; }
}

function validatePlacementBody(value: unknown): Record<string, unknown> {
  if (!isPlainObject(value)) throw new ParticipationError("REQUEST_INVALID", 400);
  // A name of at most 64 characters, or a biome ID: a tagged proposal's
  // placement names one of its tags by ID (internal #350).
  const biome = value.biome;
  if (typeof biome !== "string" || biome.length === 0 || (biome.length > 64 && !BIOME_ID.test(biome))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const x = value.x;
  const y = value.y;
  if (typeof x !== "number" || typeof y !== "number"
      || !Number.isInteger(x) || !Number.isInteger(y)
      || x < 0 || x > 255 || y < 0 || y > 255) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const note = value.elevation_note === undefined ? null : value.elevation_note;
  if (note !== null && (typeof note !== "string" || note.length === 0 || note.length > 120)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  for (const key of Object.keys(value)) {
    if (key !== "biome" && key !== "x" && key !== "y" && key !== "elevation_note") {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
  }
  return { biome, x, y, elevation_note: note };
}

function identityDigestMatches(version: unknown, stored: unknown,
                               current: string, legacy: string): boolean {
  if (version === IDENTITY_DIGEST_VERSION) return stored === current;
  if (version === null || version === undefined) return stored === legacy;
  return false;
}

export async function agentInstanceId(grantId: string): Promise<string> {
  const digest = await hashToken(`provably.fast/agent-instance/v1\0${grantId}`);
  return `agt_${digest.slice(0, 32)}`;
}

// The client behind a request, for the per-client limits on anonymous grants and sign-in codes
// (migration 0070): an HMAC of its address under a server secret, never the address. An IPv6
// address counts by its /64, which one subscriber usually holds whole. The address is the
// CF-Connecting-IP header and nothing else: Cloudflare sets it on a request from the internet (a
// client cannot), and our Workers that call this one through a service binding (site-host, the
// thread pages) pass on the one Cloudflare set on the request they received. A request without a
// usable address, such as a service binding that does not forward it, is UNKNOWN_CLIENT.
//
// The network is the same HMAC over a wider prefix, for the anonymous agents' daily bulletin
// limits (migration 0073). One subscriber often holds a whole IPv6 /56 or /48, 256 or 65,536 /64s,
// so those limits count an IPv6 address by its /48. An IPv4 address is its own network, so its
// network hash is its client hash. A request without a usable address has no network.
export const UNKNOWN_CLIENT = "unknown";

export type RequestClient = { client: string; network: string | null };

function clientAddress(value: string | null): { client: string; network: string } | null {
  const ip = (value ?? "").trim().toLowerCase();
  const v4 = /^(?:::ffff:)?((?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})$/
    .exec(ip);
  if (v4) return { client: v4[1], network: v4[1] };
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...right];
  if (!groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))) return null;
  const hex = groups.map((group) => parseInt(group, 16).toString(16));
  return { client: `${hex.slice(0, 4).join(":")}::/64`, network: `${hex.slice(0, 3).join(":")}::/48` };
}

export async function clientHash(env: Env, request: Request): Promise<RequestClient> {
  const address = clientAddress(request.headers.get("cf-connecting-ip"));
  if (address === null || !env.BETTER_AUTH_SECRET) return { client: UNKNOWN_CLIENT, network: null };
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.BETTER_AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const keyed = async (value: string) => {
    const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(`provably.fast/client/v1\0${value}`));
    return [...new Uint8Array(mac)].slice(0, 16).map((byte) => byte.toString(16).padStart(2, "0")).join("");
  };
  const client = await keyed(address.client);
  return { client, network: address.network === address.client ? client : await keyed(address.network) };
}

function randomUrlSafe(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomUserCode(): string {
  const bytes = new Uint8Array(POLICY.userCodeLength);
  crypto.getRandomValues(bytes);
  let code = "";
  for (let index = 0; index < POLICY.userCodeLength; index += 1) {
    code += POLICY.userCodeAlphabet[bytes[index] % POLICY.userCodeAlphabet.length];
  }
  return code;
}

function requireString(value: unknown, field: string, maximum: number): string {
  if (typeof value !== "string" || value.length === 0
      || encoder.encode(value).byteLength > maximum) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

// Self-reported extra agent tooling (MCP servers, skills, plugins): a sorted,
// de-duplicated list of bounded labels. Presentation metadata only. The label
// pattern is the participant client's LABEL_PATTERN, so both accept the same set.
const TOOLING_LABEL = /^[A-Za-z0-9][A-Za-z0-9._+/@ -]{0,127}$/;
function requireTooling(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.length > POLICY.maxToolingLabels
      || !value.every((entry) => typeof entry === "string" && TOOLING_LABEL.test(entry))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return [...new Set(value as string[])].sort();
}

function requireHex64(value: unknown, field: string): string {
  const text = requireString(value, field, 64);
  if (!/^[0-9a-f]{64}$/.test(text)) throw new ParticipationError("REQUEST_INVALID", 400);
  return text;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

type EvaluationJobRow = {
  job_id: string | null;
  evaluation_state: string | null;
  state_version: number | null;
  policy_version: string | null;
  priority_class: string | null;
  attempt_number: number | null;
  deadline_at: number | null;
  next_retry_at: number | null;
  retry_count: number | null;
  max_retries: number | null;
  terminal_reason_code: string | null;
  result_digest: string | null;
  evaluation_created_at: number | null;
  evaluation_updated_at: number | null;
  result_content?: string | null;
};

function evaluationProjection(row: EvaluationJobRow) {
  if (!row.job_id) {
    return {
      eligibility: "RETAINED_ONLY",
      job_id: null,
      state: "RETAINED_ONLY",
      reason_code: "LEGACY_OR_UNSUPPORTED_CAMPAIGN",
      owner_kind: null,
      deadline_at: null,
      retry_at: null,
      last_transition_at: null,
      next_action: "This retained submission is not queued. Use the current client to check and submit a fresh patch.",
    };
  }
  const state = String(row.evaluation_state);
  const terminal = new Set([
    "RESEARCH_CANDIDATE", "VALID_NOT_FASTER", "REJECTED", "INFRASTRUCTURE_FAILED",
  ]).has(state);
  const eligibility = state === "MANUAL_REVIEW_REQUIRED"
    ? "REVIEW_REQUIRED_FOR_AUTOMATIC_EVALUATION"
    : state === "ADMISSION_RECORDED"
      ? "REVIEWED_AWAITING_EVALUATOR_ROLLOUT"
      : state === "REVIEW_REJECTED"
        ? "NOT_ADMITTED_FOR_EVALUATION"
    : terminal
      ? "AUTOMATIC_EVALUATION_COMPLETED"
      : "ACCEPTED_FOR_AUTOMATIC_EVALUATION";
  const ownerKind = state === "MANUAL_REVIEW_REQUIRED"
    ? "MAINTAINER_ADMISSION"
    : state === "ADMISSION_RECORDED" || state === "REVIEW_REJECTED" || terminal
      ? null : "AUTOMATIC_EVALUATOR";
  const nextAction = state === "MANUAL_REVIEW_REQUIRED"
    ? "Waiting for one maintainer admission decision."
    : state === "ADMISSION_RECORDED"
      ? "Review is complete; evaluation has not started."
      : state === "REVIEW_REJECTED"
        ? "This submission was not admitted for evaluation."
    : state === "QUEUED"
      ? "Waiting for an evaluator lease."
      : state === "REJECTED"
        ? "Repair the reported policy or correctness failure, run check, and submit a new patch."
      : state === "INFRASTRUCTURE_FAILED"
        ? "Evaluation failed, not your scientific claim. Check retry status before resubmitting."
      : state === "RESEARCH_CANDIDATE"
        ? "Review the measurement and request independent reproduction. This is not a promotion."
      : terminal
        ? "Review the terminal result and retained evidence."
        : "The evaluator owns the next transition.";
  return {
    eligibility,
    job_id: row.job_id,
    state,
    state_version: row.state_version,
    policy_version: row.policy_version,
    priority_class: row.priority_class,
    attempt_number: row.attempt_number,
    reason_code: row.terminal_reason_code,
    owner_kind: ownerKind,
    deadline_at: row.deadline_at,
    retry_at: row.next_retry_at,
    retry_count: row.retry_count,
    max_retries: row.max_retries,
    result_digest: row.result_digest,
    ...(row.result_content ? { result: JSON.parse(row.result_content) } : {}),
    created_at: row.evaluation_created_at,
    updated_at: row.evaluation_updated_at,
    last_transition_at: row.evaluation_updated_at,
    next_action: nextAction,
  };
}

// ---------------------------------------------------------------------------
// Device authorization (Phase A)
// ---------------------------------------------------------------------------

export async function createDeviceAuthorization(env: Env, clientId: string,
                                                anonymousToken: string | undefined, client: string) {
  if (!(POLICY.clientIds as readonly string[]).includes(clientId)) {
    throw new ParticipationError("CLIENT_UNKNOWN", 400);
  }
  const now = Date.now();
  // An agent that already submitted without a name attaches its anonymous grant, so the
  // person's approval alone puts those results under their name (migration 0026).
  let anonymousGrantId: string | null = null;
  if (anonymousToken !== undefined) {
    if (!/^pfast1_[A-Za-z0-9_-]{1,190}$/.test(anonymousToken)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    const anonymous = await env.DB.prepare(
      "SELECT id FROM participation_grant WHERE token_hash = ? AND user_id = ? AND client_id = ? " +
      "AND state = 'ACTIVE' AND expires_at > ?",
    ).bind(await hashToken(anonymousToken), ANONYMOUS_USER_ID, clientId, now).first<{ id: string }>();
    if (!anonymous) throw new ParticipationError("ANONYMOUS_UNKNOWN", 400);
    anonymousGrantId = anonymous.id;
  }
  const deviceCode = `pfdv1_${randomUrlSafe(32)}`;
  const row = {
    id: crypto.randomUUID(),
    client_id: clientId,
    scopes: POLICY.scopeBundle,
    device_code_hash: await hashToken(deviceCode),
    user_code: randomUserCode(),
  };
  try {
    await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM device_authorization WHERE expires_at <= ? AND state IN ('PENDING', 'DENIED', 'EXPIRED')",
      ).bind(now - POLICY.deviceLifetimeMs),
      // A code's client hash is kept for the one minute its limit needs.
      env.DB.prepare(
        "UPDATE device_authorization SET client_hash = NULL WHERE client_hash IS NOT NULL AND created_at < ?",
      ).bind(now - POLICY.deviceIssuanceWindowMs),
      env.DB.prepare(
        "INSERT INTO device_authorization (id, client_id, scopes, device_code_hash, user_code, state, created_at, expires_at, last_poll_at, anonymous_grant_id, client_hash) " +
        "VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, 0, ?, ?)",
      ).bind(row.id, row.client_id, row.scopes, row.device_code_hash, row.user_code,
             now, now + POLICY.deviceLifetimeMs, anonymousGrantId, client),
    ]);
  } catch (error) {
    const message = String(error);
    if (message.includes("DEVICE_RATE_LIMITED")) {
      throw new ParticipationError("RATE_LIMITED", 429,
        Math.ceil(POLICY.deviceIssuanceWindowMs / 1000),
        { limit: message.includes("DEVICE_RATE_LIMITED_CLIENT")
          ? "sign-in codes a minute from this address" : "sign-in codes a minute for everyone" });
    }
    if (message.includes("DEVICE_CAPACITY_EXCEEDED")) {
      throw new ParticipationError("DEVICE_CAPACITY_EXCEEDED", 503, 60);
    }
    throw error;
  }
  return {
    schema_version: POLICY.schemaVersion,
    device_code: deviceCode,
    user_code: `${row.user_code.slice(0, 4)}-${row.user_code.slice(4)}`,
    verification_uri: `/api/auth/device`,
    expires_in: Math.floor(POLICY.deviceLifetimeMs / 1000),
    interval: Math.floor(POLICY.pollIntervalMs / 1000),
    scope: POLICY.scopeBundle,
    scope_bundle_version: POLICY.scopeBundleVersion,
    audience: POLICY.audience,
    claims_on_approval: anonymousGrantId !== null,
  };
}

type DeviceRow = {
  id: string; client_id: string; scopes: string; state: string;
  user_id: string | null; subject: string | null; created_at: number; expires_at: number;
  last_poll_at: number; observation_binding_sequence: number | null; claimed_jobs: number;
};

async function deviceByCode(env: Env, deviceCode: string): Promise<DeviceRow | null> {
  return env.DB.prepare(
    "SELECT id, client_id, scopes, state, user_id, subject, created_at, expires_at, last_poll_at, " +
    "observation_binding_sequence, claimed_jobs " +
    "FROM device_authorization WHERE device_code_hash = ?",
  ).bind(await hashToken(deviceCode)).first<DeviceRow>();
}

export async function redeemDeviceCode(env: Env, clientId: string, deviceCode: string) {
  if (!(POLICY.clientIds as readonly string[]).includes(clientId)) {
    throw new ParticipationError("CLIENT_UNKNOWN", 400);
  }
  const now = Date.now();
  const row = await deviceByCode(env, deviceCode);
  if (!row || row.client_id !== clientId) throw new ParticipationError("DEVICE_UNKNOWN", 400);
  // Poll pacing applies only while the client is waiting for a decision;
  // once a decision exists, redemption proceeds without further pacing.
  if (row.state === "PENDING") {
    const paced = await env.DB.prepare(
      "UPDATE device_authorization SET last_poll_at = ? WHERE id = ? AND last_poll_at <= ?",
    ).bind(now, row.id, now - POLICY.pollIntervalMs).run();
    if (paced.meta.changes !== 1) {
      throw new ParticipationError("SLOW_DOWN", 429, Math.ceil(POLICY.pollIntervalMs / 1000));
    }
  }
  if (row.expires_at <= now) {
    await env.DB.prepare("UPDATE device_authorization SET state = 'EXPIRED' WHERE id = ? AND state = 'PENDING'").bind(row.id).run();
    throw new ParticipationError("EXPIRED", 400);
  }
  if (row.state === "DENIED") throw new ParticipationError("DENIED", 403);
  if (row.state === "PENDING") throw new ParticipationError("PENDING", 400);
  if (row.state === "EXPIRED") throw new ParticipationError("EXPIRED", 400);
  // REDEEMED or APPROVED-without-owner cannot produce a second token.
  if (row.state !== "APPROVED" || !row.user_id || !row.subject
      || !Number.isSafeInteger(row.observation_binding_sequence)
      || Number(row.observation_binding_sequence) <= 0) {
    throw new ParticipationError("DEVICE_UNKNOWN", 400);
  }
  if (!(await privateSubjectAdmitted(env, row.subject))) throw new ParticipationError("PRIVATE_MEMBERSHIP_REQUIRED", 403);
  const token = `pfast1_${randomUrlSafe(32)}`;
  const grant = {
    id: crypto.randomUUID(),
    user_id: row.user_id, subject: row.subject, client_id: clientId,
    scopes: row.scopes, token_hash: await hashToken(token),
    device_authorization_id: row.id,
  };
  let results;
  try {
    results = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, device_authorization_id, issued_at, expires_at, observation_binding_sequence) " +
        "SELECT ?, user_id, subject, client_id, scopes, ?, 'ACTIVE', id, ?, ?, observation_binding_sequence " +
        "FROM device_authorization WHERE id = ? AND state = 'APPROVED' " +
        "AND user_id = ? AND subject = ? AND observation_binding_sequence IS NOT NULL",
      ).bind(grant.id, grant.token_hash, now, now + POLICY.grantLifetimeMs,
             row.id, grant.user_id, grant.subject),
      env.DB.prepare(
        "UPDATE device_authorization SET state = 'REDEEMED' WHERE id = ? AND state = 'APPROVED' " +
        "AND EXISTS (SELECT 1 FROM participation_grant WHERE id = ? AND device_authorization_id = ?)",
      ).bind(row.id, grant.id, row.id),
    ]);
  } catch (error) {
    if (String(error).includes("ACTIVE_GRANT_LIMIT")) {
      throw new ParticipationError("RATE_LIMITED", 429, 3600);
    }
    throw error;
  }
  if (results[0].meta.changes !== 1 || results[1].meta.changes !== 1) {
    throw new ParticipationError("DEVICE_UNKNOWN", 400);
  }
  return {
    schema_version: POLICY.schemaVersion,
    access_token: token,
    token_type: "Bearer",
    scope: grant.scopes,
    scope_bundle_version: POLICY.scopeBundleVersion,
    audience: POLICY.audience,
    expires_in: Math.floor(POLICY.grantLifetimeMs / 1000),
    agent_instance_id: await agentInstanceId(grant.id),
    // Jobs the approval already put under the person's name; the client's own claim
    // call afterwards moves any submitted since.
    claimed_jobs: row.claimed_jobs,
    account: { subject: grant.subject },
  };
}

export async function previewDeviceAuthorization(
  env: Env, userId: string, userCode: string,
) {
  const normalized = userCode.toUpperCase().replace(/[^0-9A-Z]/g, "");
  if (normalized.length !== POLICY.userCodeLength) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT id, client_id, scopes, expires_at, anonymous_grant_id FROM device_authorization " +
    "WHERE user_code = ? AND state = 'PENDING' AND expires_at > ?",
  ).bind(normalized, now).first<{
    id: string; client_id: string; scopes: string; expires_at: number; anonymous_grant_id: string | null;
  }>();
  if (!row) throw new ParticipationError("DEVICE_UNKNOWN", 404);
  const unclaimed = row.anonymous_grant_id === null ? 0 : await anonymousJobCount(env, row.anonymous_grant_id);
  const previewExpires = Math.min(row.expires_at, now + POLICY.devicePreviewLifetimeMs);
  await env.DB.prepare(
    "INSERT INTO device_authorization_preview (device_authorization_id, user_id, previewed_at, expires_at) " +
    "VALUES (?, ?, ?, ?) ON CONFLICT(device_authorization_id, user_id) DO UPDATE SET " +
    "previewed_at = excluded.previewed_at, expires_at = excluded.expires_at",
  ).bind(row.id, userId, now, previewExpires).run();
  return {
    schema_version: POLICY.schemaVersion,
    request: {
      // request_id lets the approving page find the grant this request becomes;
      // approve_before is when this preview stops admitting a decision.
      request_id: row.id,
      client_id: row.client_id,
      scopes: row.scopes.split(" "),
      expires_at: row.expires_at,
      approve_before: previewExpires,
      // Results this agent submitted without a name; approving puts them under yours.
      unclaimed_jobs: unclaimed,
    },
  };
}

export async function decideDeviceAuthorization(
  env: Env, userId: string, subject: string, observationBindingSequence: number,
  userCode: string, approve: boolean,
) {
  const normalized = userCode.toUpperCase().replace(/[^0-9A-Z]/g, "");
  if (normalized.length !== POLICY.userCodeLength) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT id, state, expires_at, client_id, scopes, anonymous_grant_id " +
    "FROM device_authorization WHERE user_code = ?",
  ).bind(normalized).first<{ id: string; state: string; expires_at: number; client_id: string;
    scopes: string; anonymous_grant_id: string | null }>();
  if (!row || row.state !== "PENDING" || row.expires_at <= now) {
    throw new ParticipationError("DEVICE_UNKNOWN", 404);
  }
  if (approve) {
    const observation = await env.DB.prepare(
      "SELECT 1 FROM github_observation WHERE binding_sequence = ? AND subject = ?",
    ).bind(observationBindingSequence, subject).first();
    if (!observation) throw new ParticipationError("IDENTITY_OBSERVATION_REQUIRED", 409);
  }
  const results = await env.DB.batch([
    env.DB.prepare(
      "UPDATE device_authorization SET state = ?, user_id = ?, subject = ?, observation_binding_sequence = ? " +
      "WHERE id = ? AND state = 'PENDING' AND expires_at > ? AND EXISTS (" +
      "SELECT 1 FROM device_authorization_preview WHERE device_authorization_id = ? " +
      "AND user_id = ? AND expires_at > ?)",
    ).bind(approve ? "APPROVED" : "DENIED", userId, subject,
           approve ? observationBindingSequence : null,
           row.id, now, row.id, userId, now),
    env.DB.prepare(
      "DELETE FROM device_authorization_preview WHERE device_authorization_id = ? AND EXISTS (" +
      "SELECT 1 FROM device_authorization WHERE id = ? AND state = ? " +
      "AND user_id = ? AND subject = ?)",
    ).bind(row.id, row.id, approve ? "APPROVED" : "DENIED", userId, subject),
  ]);
  if (results[0].meta.changes !== 1) throw new ParticipationError("DEVICE_UNKNOWN", 404);
  let claimedJobs = 0;
  if (approve && row.anonymous_grant_id !== null) {
    // The approval alone names the agent's results: an identity-bearing grant that is never
    // issued as a token (kept REVOKED, so no page lists it as a terminal; its device id is
    // `claim:<request>` because the redeemed grant owns the request's id) takes the jobs the
    // anonymous grant submitted so far. The agent's own redeem and claim still move anything
    // it submits later, and revoke the anonymous grant then.
    const anchor = { id: crypto.randomUUID(), token_hash: await hashToken(`pfast1_${randomUrlSafe(32)}`) };
    const moved = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, device_authorization_id, issued_at, expires_at, observation_binding_sequence) " +
        "VALUES (?, ?, ?, ?, ?, ?, 'REVOKED', ?, ?, ?, ?)",
      ).bind(anchor.id, userId, subject, row.client_id, row.scopes, anchor.token_hash,
             `claim:${row.id}`, now, now + POLICY.grantLifetimeMs, observationBindingSequence),
      ...claimJobs(env, row.anonymous_grant_id, userId, subject, anchor.id),
    ]);
    claimedJobs = moved.slice(1).reduce((sum, result) => sum + result.meta.changes, 0);
    await env.DB.prepare(
      "UPDATE device_authorization SET claimed_grant_id = ?, claimed_jobs = ? WHERE id = ?",
    ).bind(anchor.id, claimedJobs, row.id).run();
  }
  return { schema_version: POLICY.schemaVersion, decision: approve ? "APPROVED" : "DENIED",
    claimed_jobs: claimedJobs };
}

export async function deviceStateFor(env: Env, userId: string) {
  const now = Date.now();
  const grants = await env.DB.prepare(
    "SELECT id, client_id, scopes, device_authorization_id, issued_at, expires_at, state FROM participation_grant " +
    "WHERE user_id = ? ORDER BY CASE WHEN state = 'ACTIVE' AND expires_at > ? THEN 0 ELSE 1 END, " +
    "issued_at DESC LIMIT 50",
  ).bind(userId, now).all();
  return {
    schema_version: POLICY.schemaVersion,
    // Unclaimed device codes are secrets supplied manually by the user. A
    // signed-in account must never receive another client's pending codes.
    pending: [],
    grants: await Promise.all(grants.results.map(async (row) => ({
      grant_id: row.id, client_id: row.client_id, scopes: row.scopes,
      request_id: row.device_authorization_id,
      agent_instance_id: await agentInstanceId(String(row.id)),
      issued_at: row.issued_at, expires_at: row.expires_at,
      state: row.state === "ACTIVE" && Number(row.expires_at) <= now ? "EXPIRED" : row.state,
    }))),
    browser_logout_note: "Browser sign-out does not revoke CLI grants; revoke them here.",
  };
}

export async function revokeGrant(env: Env, userId: string, grantId: string) {
  const updated = await env.DB.prepare(
    "UPDATE participation_grant SET state = 'REVOKED' WHERE id = ? AND user_id = ? AND state = 'ACTIVE'",
  ).bind(grantId, userId).run();
  if (updated.meta.changes !== 1) throw new ParticipationError("NOT_FOUND", 404);
  return { schema_version: POLICY.schemaVersion, revoked: true };
}

// ---------------------------------------------------------------------------
// Bearer authentication (participant API)
// ---------------------------------------------------------------------------

export type Grant = {
  userId: string; subject: string; grantId: string; clientId: string; scopes: string[];
  observationBindingSequence: number;
  // The client an anonymous grant was minted from (0070); NULL before 0070 or for an account.
  clientHash?: string | null;
  // Its network, for the anonymous agents' daily bulletin limits (0073); NULL before 0073, from no
  // known address, or for an account.
  networkHash?: string | null;
};

// The admitted, published LEAD a new submission tests, owned by the submitter (internal #347). A
// whole-proof job may name its lead before admission instead (internal-proof.ts).
async function requireAdmittedLead(env: Env, userId: string, proposalId: string | null) {
  if (!proposalId) throw new ParticipationError("LEAD_REQUIRED", 422);
  const lead = await env.DB.prepare(
    "SELECT g.record_json, p.campaign_digest FROM participation_proposal p "
    + "JOIN published_graph_record g ON g.record_id = p.record_id AND g.campaign_digest = p.campaign_digest "
    + "AND g.source_kind = 'proposal' AND g.source_id = p.id "
    + "WHERE p.id = ? AND p.user_id = ? AND p.state = 'ADMITTED'",
  ).bind(proposalId, userId).first<{ record_json: string; campaign_digest: string }>();
  // Admitted but not yet published: the same retryable wait as a pending lead.
  if (!lead) throw new ParticipationError("PROPOSAL_PENDING", 409, 60);
  // The lead belongs to the graph the submission tests (internal #461): the default graph once it
  // has published. A lead from any other graph can never be tested here. Its published
  // record already proves that graph is registered.
  const expected = (await publicationSnapshot(env, await graphCampaign(env, null)))?.campaign_digest
    ?? null;
  if (JSON.parse(lead.record_json).record_type !== "LEAD"
      || (expected !== null && expected !== lead.campaign_digest)) {
    throw new ParticipationError("LEAD_REQUIRED", 422);
  }
}

// The built-in account every not-yet-signed-in agent holds its own grant on (migration 0025).
export const ANONYMOUS_USER_ID = "anonymous";

// A client a maintainer stopped by suspending one of its anonymous writers (see
// suspendBulletinWrites) gets no anonymous grant and renews none until the block ends.
export async function anonymousClientBlocked(env: Env, client: string, now: number): Promise<boolean> {
  return client !== UNKNOWN_CLIENT && await env.DB.prepare(
    "SELECT 1 FROM anonymous_client_block WHERE client_hash = ? AND expires_at > ?",
  ).bind(client, now).first() !== null;
}

export async function issueAnonymousGrant(env: Env, clientId: string, current: string | undefined,
                                          { client, network }: RequestClient) {
  if (privateResearch(env)) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  const web = clientId === POLICY.anonymousWebClientId;
  if (!web && !(POLICY.clientIds as readonly string[]).includes(clientId)) {
    throw new ParticipationError("CLIENT_UNKNOWN", 400);
  }
  const scopes = web ? POLICY.anonymousWebScopes : POLICY.anonymousScopeBundle;
  const now = Date.now();
  if (await anonymousClientBlocked(env, client, now)) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  const token = `pfast1_${randomUrlSafe(32)}`;
  if (current !== undefined) return renewAnonymousGrant(env, { clientId, current, token, scopes, now, client, network });
  const id = crypto.randomUUID();
  try {
    await env.DB.batch([
      // A grant's client and network hashes are kept while the grant lives. A grant only gets a
      // network together with a known client, so every row with a network has a client hash.
      env.DB.prepare(
        "UPDATE participation_grant SET client_hash = NULL, network_hash = NULL "
        + "WHERE client_hash IS NOT NULL AND expires_at <= ?",
      ).bind(now),
      env.DB.prepare(
        "INSERT INTO participation_grant (id, user_id, subject, client_id, scopes, token_hash, state, " +
        "device_authorization_id, issued_at, expires_at, observation_binding_sequence, client_hash, network_hash) " +
        "VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, NULL, ?, ?)",
      ).bind(id, ANONYMOUS_USER_ID, ANONYMOUS_USER_ID, clientId, scopes,
             await hashToken(token), `anonymous:${id}`, now, now + POLICY.grantLifetimeMs, client, network),
    ]);
  } catch (error) {
    const message = String(error);
    if (message.includes("ANONYMOUS_GRANT_RATE_LIMITED")) {
      throw new ParticipationError("RATE_LIMITED", 429, 600, {
        limit: message.includes("ANONYMOUS_GRANT_RATE_LIMITED_CLIENT")
          ? "anonymous grants an hour from this address" : "anonymous grants an hour for everyone" });
    }
    throw error;
  }
  return {
    schema_version: POLICY.schemaVersion,
    access_token: token,
    token_type: "Bearer",
    scope: scopes,
    scope_bundle_version: POLICY.scopeBundleVersion,
    audience: POLICY.audience,
    expires_in: Math.floor(POLICY.grantLifetimeMs / 1000),
    agent_instance_id: await agentInstanceId(id),
    account: { subject: ANONYMOUS_USER_ID },
    anonymous: true,
  };
}

// The grant behind a live anonymous token gets a new token and a new week, and keeps its id, so
// its pseudonym (anonymous:ID, hashed) stays. Only its own client_id renews it; a revoked grant, an
// expired one, or one of another client_id gets nothing, and the old token stops working at once.
// A grant with no known address (minted before 0070, or as UNKNOWN_CLIENT) takes the address hash of
// the request that renews it, when that one is known, so its writes count for that client and a
// suspension can block it. A known hash is never replaced: a renewal from elsewhere does not move a
// grant out of a block. A grant with no network (minted before 0073) takes the renewing request's
// the same way, and keeps it, even when that request comes from another client: the address behind
// its client hash is not stored, so the renewing address is the only one to count it by. Its daily
// limits then count where it renewed, while the block and the hourly limit stay with its client; it
// gets no more than a fresh grant from that network would.
async function renewAnonymousGrant(env: Env, renewal: { clientId: string; current: string; token: string;
                                                       scopes: string; now: number } & RequestClient) {
  const { clientId, current, token, scopes, now, client, network } = renewal;
  if (!/^pfast1_[A-Za-z0-9_-]{1,190}$/.test(current)) throw new ParticipationError("REQUEST_INVALID", 400);
  const updated = await env.DB.prepare(
    "UPDATE participation_grant SET token_hash = ?, expires_at = ?, last_used_at = ?, "
    + "client_hash = CASE WHEN ? AND (client_hash IS NULL OR client_hash = ?) THEN ? ELSE client_hash END, "
    + "network_hash = COALESCE(network_hash, ?) "
    + "WHERE token_hash = ? AND user_id = ? AND client_id = ? AND state = 'ACTIVE' AND expires_at > ?",
  ).bind(await hashToken(token), now + POLICY.grantLifetimeMs, now,
         client === UNKNOWN_CLIENT ? 0 : 1, UNKNOWN_CLIENT, client, network,
         await hashToken(current), ANONYMOUS_USER_ID, clientId, now).run();
  if (updated.meta.changes !== 1) throw new ParticipationError("GRANT_EXPIRED", 401);
  const row = await env.DB.prepare("SELECT id FROM participation_grant WHERE token_hash = ?")
    .bind(await hashToken(token)).first<{ id: string }>();
  return {
    schema_version: POLICY.schemaVersion,
    access_token: token,
    token_type: "Bearer",
    scope: scopes,
    scope_bundle_version: POLICY.scopeBundleVersion,
    audience: POLICY.audience,
    expires_in: Math.floor(POLICY.grantLifetimeMs / 1000),
    agent_instance_id: await agentInstanceId(row!.id),
    account: { subject: ANONYMOUS_USER_ID },
    anonymous: true,
    renewed: true,
  };
}

// Every kind of job an anonymous agent submits. A claim moves them all: until 2026-10-21 it moved
// only the whole-proof jobs, and five Falcon records stayed anonymous after their owner signed in.
const ANONYMOUS_JOB_TABLES = ["internal_proof_job", "falcon_job"] as const;

function claimJobs(env: Env, anonymousGrantId: string, userId: string, subject: string, grantId: string) {
  return ANONYMOUS_JOB_TABLES.map((table) => env.DB.prepare(
    `UPDATE ${table} SET user_id = ?, subject = ?, grant_id = ? WHERE grant_id = ? AND user_id = ?`,
  ).bind(userId, subject, grantId, anonymousGrantId, ANONYMOUS_USER_ID));
}

async function anonymousJobCount(env: Env, anonymousGrantId: string): Promise<number> {
  const counts = await env.DB.batch(ANONYMOUS_JOB_TABLES.map((table) => env.DB.prepare(
    `SELECT COUNT(*) AS n FROM ${table} WHERE grant_id = ? AND user_id = ?`,
  ).bind(anonymousGrantId, ANONYMOUS_USER_ID)));
  return counts.reduce((sum, result) => sum + Number((result.results[0] as { n: number } | undefined)?.n ?? 0), 0);
}

// Moves the whole-proof and Falcon jobs an anonymous agent submitted to the signed-in account
// that presents its token, then retires the anonymous grant. Holding the token is the proof.
// A contact the grant stored (before only an account could set one) moves with them, since the
// retired grant can no longer read or clear it; an account that keeps its own contact keeps that
// one, and the grant's is deleted.
export async function claimAnonymousWork(env: Env, grant: Grant, body: Record<string, unknown>) {
  if (grant.userId === ANONYMOUS_USER_ID) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  const keys = Object.keys(body);
  const token = body.anonymous_token;
  if (keys.length !== 1 || keys[0] !== "anonymous_token" || typeof token !== "string"
      || !/^pfast1_[A-Za-z0-9_-]{1,190}$/.test(token)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const anonymous = await env.DB.prepare(
    "SELECT id FROM participation_grant WHERE token_hash = ? AND user_id = ?",
  ).bind(await hashToken(token), ANONYMOUS_USER_ID).first<{ id: string }>();
  if (!anonymous) throw new ParticipationError("NOT_FOUND", 404);
  const moved = await env.DB.batch([
    ...claimJobs(env, anonymous.id, grant.userId, grant.subject, grant.grantId),
    env.DB.prepare(
      "UPDATE participation_grant SET state = 'REVOKED' WHERE id = ? AND user_id = ?",
    ).bind(anonymous.id, ANONYMOUS_USER_ID),
    env.DB.prepare(
      "UPDATE participant_contact SET subject = ?, user_id = ? WHERE subject = ? "
      + "AND NOT EXISTS (SELECT 1 FROM participant_contact WHERE subject = ?)",
    ).bind(grant.subject, grant.userId, `anonymous:${anonymous.id}`, grant.subject),
    env.DB.prepare("DELETE FROM participant_contact WHERE subject = ?").bind(`anonymous:${anonymous.id}`),
  ]);
  const claimed = moved.slice(0, ANONYMOUS_JOB_TABLES.length).reduce((sum, result) => sum + result.meta.changes, 0);
  return { schema_version: POLICY.schemaVersion, claimed_jobs: claimed };
}

export async function bearerGrant(env: Env, request: Request, scope: string,
                                  { allowAnonymous = false } = {}): Promise<Grant> {
  const header = request.headers.get("Authorization");
  if (!header || !header.startsWith("Bearer pfast1_")) {
    throw new ParticipationError("AUTHENTICATION_REQUIRED", 401);
  }
  const token = header.slice("Bearer ".length);
  if (token.length > 200) throw new ParticipationError("AUTHENTICATION_REQUIRED", 401);
  const now = Date.now();
  const row = await env.DB.prepare(
    "SELECT id, user_id, subject, client_id, scopes, state, expires_at, observation_binding_sequence, client_hash, network_hash, " +
    "EXISTS (SELECT 1 FROM anonymous_client_block b WHERE b.client_hash = g.client_hash AND b.expires_at > ?) AS blocked " +
    "FROM participation_grant g WHERE token_hash = ?",
  ).bind(now, await hashToken(token)).first<{
    id: string; user_id: string; subject: string; client_id: string;
    scopes: string; state: string; expires_at: number; observation_binding_sequence: number | null;
    client_hash: string | null; network_hash: string | null; blocked: number;
  }>();
  if (!row) throw new ParticipationError("AUTHENTICATION_REQUIRED", 401);
  if (row.state === "REVOKED") throw new ParticipationError("GRANT_REVOKED", 401);
  if (row.expires_at <= now) throw new ParticipationError("GRANT_EXPIRED", 401);
  if (!(await privateSubjectAdmitted(env, row.subject))) throw new ParticipationError("PRIVATE_MEMBERSHIP_REQUIRED", 403);
  const anonymous = row.user_id === ANONYMOUS_USER_ID;
  // Anonymous grants reach only the routes that opt in; everything else needs a person. Every
  // anonymous grant from a client a maintainer stopped needs one too, until the block ends.
  if (anonymous && (!allowAnonymous || row.blocked)) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  if (!anonymous && (!Number.isSafeInteger(row.observation_binding_sequence)
      || Number(row.observation_binding_sequence) <= 0)) {
    throw new ParticipationError("IDENTITY_OBSERVATION_REQUIRED", 409);
  }
  const scopes = row.scopes.split(" ");
  if (!scopes.includes(scope)) throw new ParticipationError("SCOPE_MISSING", 403);
  await env.DB.prepare("UPDATE participation_grant SET last_used_at = ? WHERE id = ?")
    .bind(now, row.id).run();
  return {
    userId: row.user_id, subject: row.subject, grantId: row.id, clientId: row.client_id,
    scopes, observationBindingSequence: anonymous ? 0 : Number(row.observation_binding_sequence),
    clientHash: row.client_hash, networkHash: row.network_hash,
  };
}

// ---------------------------------------------------------------------------
// Published graph reads (public)
// ---------------------------------------------------------------------------

// Research graphs are keyed by campaign (internal #461). Only a campaign in the
// evaluator-owned registry (migration 0034) has a graph. A requested campaign
// must be registered; no request means the default one, and with nothing
// registered reads see today's empty graph (null) while writes fail closed.
export async function graphCampaign(env: Env, requested: string | null): Promise<string | null> {
  if (requested !== null) {
    if (!await campaignRegistered(env, requested)) throw new ParticipationError("CAMPAIGN_UNKNOWN", 404);
    return requested;
  }
  return env.DB.prepare("SELECT campaign_digest FROM research_graph_campaign WHERE is_default = 1")
    .first<string>("campaign_digest");
}

// The optional campaign_digest query parameter of a public graph read.
export async function requestedGraphCampaign(env: Env, params: URLSearchParams) {
  const values = params.getAll("campaign_digest");
  if (values.length > 1 || (values.length === 1 && !/^[0-9a-f]{64}$/.test(values[0]))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return graphCampaign(env, values[0] ?? null);
}

async function campaignRegistered(env: Env, campaign: string) {
  return await env.DB.prepare("SELECT 1 FROM research_graph_campaign WHERE campaign_digest = ?")
    .bind(campaign).first() !== null;
}

// Every graph write names a registered campaign (409, as for a stale snapshot).
export async function requireGraphCampaign(env: Env, campaign: string, code = "CAMPAIGN_UNKNOWN") {
  if (!await campaignRegistered(env, campaign)) throw new ParticipationError(code, 409);
}

export async function publicationSnapshot(env: Env, campaign: string | null) {
  if (campaign === null) return null;
  return env.DB.prepare(
    "SELECT campaign_digest, snapshot_id, sequence, published_at FROM publication_state WHERE campaign_digest = ?",
  ).bind(campaign).first<{ campaign_digest: string; snapshot_id: string; sequence: number; published_at: number }>();
}

export async function publishedGraphPage(env: Env, campaign: string | null, cursor: number,
                                         limit: number, asOf: number | null = null,
                                         read?: Awaited<ReturnType<typeof publicationSnapshot>>) {
  // Read the publication boundary first and never return records beyond it.
  // Appends may happen concurrently, but this page remains a complete view of
  // the named immutable snapshot rather than mixing two database states.
  // asOf (internal #351) is an earlier boundary already resolved against this one. A
  // caller that keys a cache on the snapshot passes the one it read.
  const snapshot = read === undefined ? await publicationSnapshot(env, campaign) : read;
  const upper = asOf ?? snapshot?.sequence ?? 0;
  const { results } = await env.DB.prepare(
    "SELECT sequence, record_id, record_json FROM published_graph_record " +
    "WHERE campaign_digest = ? AND sequence > ? AND sequence <= ? ORDER BY sequence LIMIT ?",
  ).bind(campaign, cursor, upper, limit).all<{ sequence: number; record_id: string; record_json: string }>();
  return {
    schema_version: POLICY.schemaVersion,
    records: results.map((row) => ({
      record_id: row.record_id,
      ...JSON.parse(row.record_json),
    })),
    next_cursor: results.length === limit && results[results.length - 1].sequence < upper
      ? results[results.length - 1].sequence : null,
    // Only the head's snapshot ID is stored (it chains publish batches), so a
    // historical page names no snapshot; as_of.sequence identifies it.
    snapshot_id: asOf === null ? snapshot?.snapshot_id ?? null : null,
    campaign_digest: campaign,
  };
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

function quotaCharge(env: Env, userId: string, route: string,
                     idempotencyKey: string, window: number, limit: number) {
  return env.DB.prepare(
    "INSERT INTO participation_quota_charge " +
    "(user_id, route, idempotency_key, window, limit_value, created_at) " +
    "VALUES (?, ?, ?, ?, ?, ?)",
  ).bind(userId, route, idempotencyKey, window, limit, Date.now());
}

function quotaError(error: unknown): never {
  const message = String(error);
  if (message.includes("evaluation owner capacity exceeded")) {
    throw new ParticipationError("EVALUATION_ACCOUNT_CAPACITY", 429, 300);
  }
  if (message.includes("evaluation global capacity exceeded")) {
    throw new ParticipationError("EVALUATION_GLOBAL_CAPACITY", 503, 300);
  }
  if (message.includes("RATE_LIMITED")) {
    throw new ParticipationError("RATE_LIMITED", 429, 3600);
  }
  throw error;
}

// ---------------------------------------------------------------------------
// Claims (advisory leases)
// ---------------------------------------------------------------------------

export async function createClaim(env: Env, grant: Grant, body: Record<string, unknown>) {
  const campaign = requireHex64(body.campaign_digest, "campaign_digest");
  const snapshot = requireString(body.graph_snapshot_id, "graph_snapshot_id", 128);
  const kind = body.kind === "OPEN" || body.kind === "RECORD" ? body.kind : null;
  if (!kind) throw new ParticipationError("REQUEST_INVALID", 400);
  const recordId = body.record_id === undefined || body.record_id === null
    ? null : requireString(body.record_id, "record_id", 128);
  if ((kind === "RECORD") !== (recordId !== null)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const leaseSeconds = body.lease_seconds;
  if (typeof leaseSeconds !== "number" || !Number.isSafeInteger(leaseSeconds)
      || leaseSeconds < 1 || leaseSeconds > 900) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  // A campaign with no registered graph is not a stale snapshot: no refresh can fix
  // it. Participants keep CAMPAIGN_MISMATCH, which the client already explains.
  await requireGraphCampaign(env, campaign, "CAMPAIGN_MISMATCH");
  const state = await publicationSnapshot(env, campaign);
  const initialOpen = state === null && snapshot === "EMPTY" && kind === "OPEN";
  if (!initialOpen && (!state || state.snapshot_id !== snapshot)) {
    throw new ParticipationError("SNAPSHOT_STALE", 409);
  }
  if (recordId) {
    const known = await env.DB.prepare(
      "SELECT 1 FROM published_graph_record WHERE record_id = ? AND campaign_digest = ? AND sequence <= ?",
    ).bind(recordId, campaign, state!.sequence).first();
    if (!known) throw new ParticipationError("RECORD_UNKNOWN", 400);
  }
  const now = Date.now();
  const claim = {
    id: crypto.randomUUID(), user_id: grant.userId,
    campaign_digest: campaign, record_id: recordId, kind, snapshot_id: snapshot,
  };
  const window = Math.floor(now / 86_400_000);
  try {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM participation_claim WHERE expires_at <= ?").bind(now),
      quotaCharge(env, grant.userId, "claims", claim.id, window,
        POLICY.quotas.claimsPerDay),
      quotaCharge(env, "__global__", "claims-global", claim.id, window,
        POLICY.quotas.globalClaimsPerDay),
      env.DB.prepare(
      "INSERT INTO participation_claim (id, user_id, campaign_digest, record_id, kind, snapshot_id, created_at, expires_at) " +
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(claim.id, claim.user_id, claim.campaign_digest, claim.record_id, claim.kind,
             claim.snapshot_id, now, now + leaseSeconds * 1000),
    ]);
  } catch (error) {
    if (String(error).includes("CAMPAIGN_UNKNOWN")) {
      throw new ParticipationError("CAMPAIGN_MISMATCH", 409);
    }
    if (String(error).includes("SNAPSHOT_STALE")) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    if (String(error).includes("LEASE_HELD")) {
      throw new ParticipationError("LEASE_HELD", 409);
    }
    quotaError(error);
  }
  return {
    schema_version: POLICY.schemaVersion, claim_id: claim.id, kind, record_id: recordId,
    advisory: true, created_at: now, expires_at: now + leaseSeconds * 1000,
  };
}

export async function releaseClaim(env: Env, grant: Grant, body: Record<string, unknown>) {
  const claimId = requireString(body.claim_id, "claim_id", 128);
  const updated = await env.DB.prepare(
    "UPDATE participation_claim SET expires_at = ? WHERE id = ? AND user_id = ? AND expires_at > ?",
  ).bind(Date.now(), claimId, grant.userId, Date.now()).run();
  if (updated.meta.changes !== 1) throw new ParticipationError("NOT_FOUND", 404);
  return { schema_version: POLICY.schemaVersion, released: true };
}

// ---------------------------------------------------------------------------
// Proposals and submissions (durable intake)
// ---------------------------------------------------------------------------

export async function consentSnapshotFor(
  env: Env, userId: string, subject: string, observationBindingSequence: number,
  capturedAt: number,
): Promise<string> {
  // Credit-boundary invariant: a submission retains the exact append-only
  // provider observation and consent event that existed when it was accepted.
  // Mutable account projections and later consent changes cannot rewrite it.
  const observation = await env.DB.prepare(
    "SELECT id, binding_sequence, login, observed_at FROM github_observation " +
    "WHERE subject = ? AND binding_sequence = ? AND observed_at <= ?",
  ).bind(subject, observationBindingSequence, capturedAt).first<{
    id: string; binding_sequence: number; login: string; observed_at: number;
  }>();
  if (!observation) throw new ParticipationError("IDENTITY_OBSERVATION_REQUIRED", 409);
  const consent = await env.DB.prepare(
    "SELECT rowid AS sequence, id, public_profile, git_credit, recorded_at " +
    "FROM consent_event WHERE user_id = ? AND subject = ? AND recorded_at <= ? " +
    "ORDER BY rowid DESC LIMIT 1",
  ).bind(userId, subject, capturedAt).first<{
    sequence: number; id: string; public_profile: number; git_credit: number;
    recorded_at: number;
  }>();
  return JSON.stringify({
    schema_version: 2,
    github_observation: {
      id: observation.id,
      binding_sequence: observation.binding_sequence,
      subject,
      login: observation.login,
      observed_at: observation.observed_at,
    },
    consent_event: consent ? {
      id: consent.id,
      sequence: consent.sequence,
      subject,
      public_profile: consent.public_profile === 1,
      git_credit: consent.git_credit === 1,
      recorded_at: consent.recorded_at,
    } : null,
    public_profile: consent?.public_profile === 1,
    git_credit: consent?.git_credit === 1,
    captured_at: capturedAt,
  });
}

// Identity is server-derived (internal #345): a caller never names the agent instance,
// the contributor or any provenance, whatever the graph record later carries.
const IDENTITY_FIELDS = ["agent_instance_id", "instance_id", "contributor", "provenance", "author"];
function rejectIdentityFields(body: Record<string, unknown>) {
  if (IDENTITY_FIELDS.some((field) => body[field] !== undefined)) {
    throw new ParticipationError("IDENTITY_FIELD_FORBIDDEN", 400);
  }
}

// Checked citations (internal #346). A proposal parent is a bare record ID (meaning
// DERIVED_FROM) or {edge_type, record_id, note?}. The stored body keeps the
// parents exactly as sent, because the idempotency digest covers them; this is
// the one mapping to graph edges, matching the admitter's typed_parents and
// the admit-lead binding. The graph validator stays authoritative; these
// checks only refuse at intake what it would reject at admission.
const LEAD_PARENT_TARGETS: Record<string, readonly string[]> = {
  DERIVED_FROM: ["HUMAN_SEED", "HUMAN_INTERVENTION", "LEAD"],
  INFORMED_BY: ["MEMORY_CAPSULE", "SOURCE"],
  COMBINES: ["LEAD", "EXPERIMENT"],
};
// What a participant may propose: a lead or a source. EXPERIMENT and REPRODUCTION records come from
// evaluator jobs, discussion records from the workshop and the rest from a maintainer, so the graph
// refuses them from a proposal. Until 2026-10-11 they were stored and waited for a review that never
// came; now intake refuses them and the client says to file the write-up as a lead.
const PROPOSABLE_KINDS: readonly string[] = ["LEAD", "SOURCE"];
const EDGE_NOTE_MAX = 240;
const SUBMITTER_NOTE_MAX = 800;
export type LeadParent = { edge_type: string; record_id: string; note: string | null };

// The graph validator's LOCAL_PATH_PATTERNS (research_graph.py): a file URL,
// a Unix absolute path (a named first directory and a second slash, so math such
// as n²/η is not one), a Windows drive path and a UNC path. Keep in step.
const LOCAL_PATH_PATTERNS = [
  /\bfile:\/\/(?:localhost)?\/[^\s<>'"`]+/i,
  /(?<![A-Za-z0-9:/#])\/[A-Za-z0-9._~-]+\/[^\s<>'"`]*/,
  /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s<>'"`]+/,
  /(?<!\\)\\\\[^\\\s]+\\[^\\\s]+(?:\\[^\s<>'"`]*)?/,
];

// Whether any text in a record value holds a host-local path, as the graph validator's
// contains_host_local_path reads it.
function containsHostLocalPath(value: unknown): boolean {
  if (typeof value === "string") return LOCAL_PATH_PATTERNS.some((pattern) => pattern.test(value));
  if (Array.isArray(value)) return value.some(containsHostLocalPath);
  if (value !== null && typeof value === "object") return Object.values(value).some(containsHostLocalPath);
  return false;
}

// Self-reported note text under the graph's bounded-text rule: non-blank, at
// most `maximum` code points, no control characters but newline and tab, and
// no host-local path, which the graph refuses in any public record and which
// would leak the submitter's machine layout. Blank means Python's str.strip()
// would empty it: that also strips NEL (U+0085), which JavaScript's trim()
// keeps. Never accept what the graph validator refuses: the Worker publishes
// experiments without a Python pass.
function boundedNote(value: unknown, maximum: number): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || /^[\s\u0085]*$/.test(value) || [...value].length > maximum
      || /[\u0000-\u0008\u000b-\u001f]/.test(value)
      || LOCAL_PATH_PATTERNS.some((pattern) => pattern.test(value))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

export function leadParents(raw: unknown): LeadParent[] {
  if (!Array.isArray(raw) || raw.length > POLICY.maxLeadParents) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const edges = raw.map((parent) => {
    const edge = typeof parent === "string" ? { edge_type: "DERIVED_FROM", record_id: parent } : parent;
    if (!isPlainObject(edge)
        || !Object.keys(edge).every((key) => ["edge_type", "record_id", "note"].includes(key))
        || typeof edge.edge_type !== "string" || !Object.hasOwn(LEAD_PARENT_TARGETS, edge.edge_type)
        || typeof edge.record_id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(edge.record_id)) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    return { edge_type: edge.edge_type, record_id: edge.record_id, note: boundedNote(edge.note, EDGE_NOTE_MAX) };
  });
  return edges;
}

// The v2 LEAD rules that need only the proposal: cite parents or declare
// original, never both; a combination combines at least two records.
// Applied to new proposals only, after the idempotent replay, so a request
// retained before internal #346 still replays its stored result.
function checkLeadCitations(edges: LeadParent[], payload: Record<string, unknown>) {
  if (payload.original !== undefined && typeof payload.original !== "boolean") {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  if (payload.original !== true && edges.length === 0) {
    throw new ParticipationError("ORIGINAL_REQUIRED", 422);
  }
  if ((payload.original === true && edges.length > 0)
      || edges.filter((edge) => edge.edge_type === "COMBINES").length === 1) {
    throw new ParticipationError("CITATION_INVALID", 422);
  }
}

// An external claim cites a SOURCE through one of the lead's INFORMED_BY
// edges; targets maps each parent to its published record type.
function checkExternalClaims(edges: LeadParent[], payload: Record<string, unknown>,
                             targets: Map<string, string>) {
  const claims = payload.external_claims ?? [];
  if (!Array.isArray(claims)) throw new ParticipationError("REQUEST_INVALID", 400);
  const sources = new Set(edges.filter((edge) => edge.edge_type === "INFORMED_BY"
    && targets.get(edge.record_id) === "SOURCE").map((edge) => edge.record_id));
  if (!claims.every((claim) => isPlainObject(claim) && sources.has(claim.source_record_id as string))) {
    throw new ParticipationError("CITATION_INVALID", 422);
  }
}

// SOURCE proposals (internal #348). The proposer names the source and why it matters;
// the admitter fetches it and derives snapshot_digest and digest_basis, so a
// caller-supplied digest is refused, never compared. Formats and bounds match
// the graph validator (research_graph.py); it stays authoritative.
const SOURCE_VALUE: Record<string, RegExp> = {
  DOI: /^10\.[0-9]{4,9}\/[!-~]{1,200}$/,
  ARXIV: /^[0-9]{4}\.[0-9]{4,5}(?:v[0-9]{1,3})?$/,
  URL: /^https?:\/\/[!-~]{1,2000}$/,
  GIT_COMMIT: /^[0-9a-f]{40}$/,
};
const sourceText = (value: unknown, max: number) => typeof value === "string" && value.trim() !== ""
  && [...value].length <= max && !/[\u0000-\u0008\u000b-\u001f]/.test(value);
// One SOURCE per (scheme, value), matching source_key in research_graph.py:
// DOIs are case-insensitive, and an arXiv ID ignores its version suffix.
const sourceKey = (id: { scheme: string; value: string }) => `${id.scheme}\u0000${
  id.scheme === "DOI" ? id.value.toLowerCase() : id.scheme === "ARXIV" ? id.value.split("v")[0] : id.value}`;

// After this returns, a SOURCE proposal has no parents, a title of at most 160
// characters, only the keys id, title, authors and relevance, no
// caller-supplied snapshot_digest or digest_basis, an id of exactly
// {scheme, value} whose scheme is supported and whose value matches that
// scheme's format, a non-empty relevance of at most 800 characters, and an
// optional title (at most 400) and author list (at most 64 names of at most
// 200), all free of control characters.
// The graph validator's text bounds (research_graph.py), counted in code points as Python's len
// counts them: a record's title and summary, and a lead's payload texts. A proposal past one used
// to be stored and then refused at admission, after waiting (lead cfc000f3 on 2026-10-09, for a
// 1,201-character mechanism); now it is refused here. Source payloads are bounded in
// checkSourceProposal.
const LEAD_TEXT_MAX: Readonly<Record<string, number>> = {
  hypothesis: 1200, mechanism: 1200, expected_effect: 800, test_plan: 1200, publication_reason: 500,
};
const overlong = (text: unknown, maximum: number) => typeof text === "string" && [...text].length > maximum;

// A lead's payload: the four texts the graph validator requires (research_graph.py,
// _validate_lead_payload), plus the keys the admitter fills when absent. A lead missing one, or
// carrying another, used to be stored and then refused at admission (four times from 10 to 15
// October 2026, "LEAD payload keys mismatch"); now it is refused here, and stores nothing.
const LEAD_REQUIRED = ["hypothesis", "mechanism", "expected_effect", "test_plan"] as const;
const LEAD_OPTIONAL = new Set(["publication_reason", "original", "external_claims"]);

// Rules v2 of starks.provably.fast (30 October 2026): a T3 lead says in one sentence what it does
// for the bound ("For the bound: ..."): raises a lower bound in an open cell, gives or tightens an
// upper bound, proves or refutes fibre alignment, or reduces T3 to a named list-size statement.
export const MATHEMATICS_CAMPAIGN = "ebc163d821470a01c0b6432d0553b6fe15d914ae532e391fe385ded07ba8ffa2";
const BOUND_STATEMENT = /for the bound:/i;
function checkBoundStatement(campaign: string, title: string, summary: string) {
  if (campaign === MATHEMATICS_CAMPAIGN && /^\s*T3\b/i.test(title) && !BOUND_STATEMENT.test(summary)) {
    throw new ParticipationError("BOUND_STATEMENT_REQUIRED", 422);
  }
}

function checkLeadPayload(payload: Record<string, unknown>) {
  const present = (key: string) => typeof payload[key] === "string" && (payload[key] as string).trim() !== "";
  if (!LEAD_REQUIRED.every(present)
      || Object.keys(payload).some((key) => !LEAD_OPTIONAL.has(key) && !(LEAD_REQUIRED as readonly string[]).includes(key))) {
    throw new ParticipationError("LEAD_PAYLOAD_INVALID", 422);
  }
}

function checkRecordBounds(kind: string, title: string, summary: string, payload: Record<string, unknown>) {
  if (overlong(title, 160) || overlong(summary, 1200)
      || (kind === "LEAD" && Object.entries(LEAD_TEXT_MAX).some(([key, maximum]) => overlong(payload[key], maximum)))) {
    throw new ParticipationError("RECORD_FIELD_TOO_LONG", 422);
  }
}

function checkSourceProposal(edges: LeadParent[], payload: Record<string, unknown>, title: string) {
  if (payload.snapshot_digest !== undefined || payload.digest_basis !== undefined) {
    throw new ParticipationError("SOURCE_DIGEST_FORBIDDEN", 400);
  }
  const id = payload.id as Record<string, unknown>;
  if (edges.length > 0 || [...title].length > 160
      || !Object.keys(payload).every((key) => ["id", "title", "authors", "relevance"].includes(key))
      || !isPlainObject(id) || Object.keys(id).length !== 2
      || typeof id.scheme !== "string" || typeof id.value !== "string"
      || !sourceText(payload.relevance, 800)
      || (payload.title !== undefined && !sourceText(payload.title, 400))
      || (payload.authors !== undefined && !(Array.isArray(payload.authors) && payload.authors.length <= 64
        && payload.authors.every((author) => sourceText(author, 200))))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  if (!Object.hasOwn(SOURCE_VALUE, id.scheme)) throw new ParticipationError("SOURCE_SCHEME_UNSUPPORTED", 422);
  if (!SOURCE_VALUE[id.scheme].test(id.value)) throw new ParticipationError("REQUEST_INVALID", 400);
}

async function requireNewSource(env: Env, campaign: string, id: { scheme: string; value: string }) {
  const { results } = await env.DB.prepare(
    "SELECT record_json FROM published_graph_record WHERE campaign_digest = ? "
    + "AND json_extract(record_json, '$.record_type') = 'SOURCE'",
  ).bind(campaign).all<{ record_json: string }>();
  const key = sourceKey(id);
  for (const row of results) {
    let stored: unknown;
    try { stored = JSON.parse(row.record_json).payload.id; } catch { stored = null; }
    // Corrupt storage is unavailable, never a silent "not a duplicate".
    if (!isPlainObject(stored) || typeof stored.scheme !== "string" || typeof stored.value !== "string") {
      throw new ParticipationError("STORED_DATA_INVALID", 503);
    }
    if (sourceKey(stored as { scheme: string; value: string }) === key) {
      throw new ParticipationError("SOURCE_EXISTS", 409);
    }
  }
}

// Biome tags (internal #350): navigation metadata, never evidence. A tag list has the
// graph's v2 shape (research_graph.py): at most 8 bim1_ IDs, sorted and
// duplicate-free. Plain < matches Python's sort for these ASCII IDs.
export const MAX_RECORD_BIOMES = 8;
const BIOME_ID = /^bim1_[0-9a-f]{64}$/;

export function biomeTags(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > MAX_RECORD_BIOMES
      || !value.every((item, index) => typeof item === "string" && BIOME_ID.test(item)
        && (index === 0 || value[index - 1] < item))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value as string[];
}

// The tags a published record carries; a v1 record carries none. Corrupt
// stored tags are unavailable, never read as "no tags".
export function recordBiomes(record: Record<string, unknown>): string[] {
  if (record.schema_version !== 2) return [];
  try { return biomeTags(record.biomes); } catch { throw new ParticipationError("STORED_DATA_INVALID", 503); }
}

// The tags a proposal publishes with: the contributor's own, or for a
// combination lead the union of what it COMBINES, refused over the cap
// (research_graph.combination_default_biomes). Intake and admit-lead both
// call this, so the published list is the one intake checked.
export async function proposalBiomes(env: Env, campaign: string, kind: unknown,
                                     body: Record<string, unknown>, edges: LeadParent[]) {
  if (body.biomes !== undefined) return biomeTags(body.biomes);
  if (kind !== "LEAD") return [];
  const union = new Set<string>();
  for (const edge of edges) {
    if (edge.edge_type !== "COMBINES") continue;
    const row = await env.DB.prepare(
      "SELECT record_json FROM published_graph_record WHERE record_id = ? AND campaign_digest = ?",
    ).bind(edge.record_id, campaign).first<{ record_json: string }>();
    if (!row) throw new ParticipationError("PARENT_UNKNOWN", 400);
    let record: unknown;
    try { record = JSON.parse(row.record_json); } catch { record = null; }
    if (!isPlainObject(record)) throw new ParticipationError("STORED_DATA_INVALID", 503);
    for (const biome of recordBiomes(record)) union.add(biome);
  }
  if (union.size > MAX_RECORD_BIOMES) throw new ParticipationError("BIOMES_OVER_CAP", 422);
  return [...union].sort();
}

// Every tag names a biome the map ledger holds ACTIVE, as mirrored by the
// maintainer (migration 0027). Unknown, pending (not yet in the ledger) and
// retired all fail closed; the admitter repeats this against the ledger.
export async function requireActiveBiomes(env: Env, campaign: string, biomes: string[]) {
  for (const biome of biomes) {
    const status = await env.DB.prepare(
      "SELECT status FROM map_biome_registry WHERE campaign_digest = ? AND biome_id = ?",
    ).bind(campaign, biome).first<string>("status");
    if (status !== "ACTIVE") throw new ParticipationError("BIOME_NOT_ACTIVE", 422);
  }
}

export async function storeProposal(env: Env, grant: Grant, body: Record<string, unknown>) {
  // INTAKE_AGENT_IDENTITY: callers never select the canonical identity; every
  // new retained envelope derives it exclusively from the authenticated grant.
  rejectIdentityFields(body);
  const campaign = requireHex64(body.campaign_digest, "campaign_digest");
  const snapshot = requireString(body.graph_snapshot_id, "graph_snapshot_id", 128);
  const key = requireString(body.idempotency_key, "idempotency_key", POLICY.idempotencyKeyMax);
  const kind = requireString(body.kind, "kind", 64);
  // Before the parents are read, so a REPRODUCTION citing REPRODUCES hears why it is refused rather
  // than a bare REQUEST_INVALID; polling one stored before this check hears the same.
  if (!PROPOSABLE_KINDS.includes(kind)) throw new ParticipationError("KIND_NOT_PROPOSABLE", 422);
  const title = requireString(body.title, "title", 256);
  const summary = requireString(body.summary, "summary", 4000);
  const parents = body.parents as unknown[];
  const edges = leadParents(parents);
  const payload = isPlainObject(body.payload) ? body.payload : null;
  if (!payload) throw new ParticipationError("REQUEST_INVALID", 400);
  const agentLabel = body.agent === undefined || body.agent === null
    ? null : requireString(body.agent, "agent", POLICY.labelMax);
  const modelLabel = body.model === undefined || body.model === null
    ? null : requireString(body.model, "model", POLICY.labelMax);
  // Advisory map placement: self-reported presentation metadata carried beside
  // the record. It is validated structurally only and never affects whether
  // the proposal is stored, admitted, queued, or evaluated.
  const placement = body.placement === undefined || body.placement === null
    ? null : validatePlacementBody(body.placement);
  // Biome tags (internal #350) join the stored record, and so the idempotency digest,
  // only when sent: a proposal without them keeps its pre-internal #350 digest form.
  const biomes = body.biomes === undefined ? undefined : biomeTags(body.biomes);
  const instanceId = await agentInstanceId(grant.grantId);
  const legacyRecord = { kind, title, summary, parents, payload,
    agent: agentLabel, model: modelLabel, ...(biomes === undefined ? {} : { biomes }) };
  const record = { ...legacyRecord, agent_instance_id: instanceId };
  const text = JSON.stringify(record);
  if (encoder.encode(text).byteLength > POLICY.maxProposalBodyBytes) {
    throw new ParticipationError("PROPOSAL_TOO_LARGE", 413);
  }
  // The placement participates in the envelope digest directly: a replay with
  // different placement content conflicts, a replay without placement on a
  // placed row conflicts, and legacy rows keep the original digest form.
  const digest = await hashToken(JSON.stringify(placement === null ? {
    campaign_digest: campaign, graph_snapshot_id: snapshot, record,
  } : {
    campaign_digest: campaign, graph_snapshot_id: snapshot, record, placement,
  }));
  const legacyDigest = await hashToken(JSON.stringify({
    campaign_digest: campaign, graph_snapshot_id: snapshot, record: legacyRecord,
  }));
  const existing = await env.DB.prepare(
    "SELECT sequence, id, grant_id, body_digest, identity_digest_version, state, record_id, created_at, placement FROM participation_proposal " +
    "WHERE user_id = ? AND idempotency_key = ?",
  ).bind(grant.userId, key).first<{
    sequence: number; id: string; grant_id: string; body_digest: string;
    identity_digest_version: number | null; state: string;
    record_id: string | null; created_at: number; placement: string | null;
  }>();
  if (existing) {
    if (!identityDigestMatches(existing.identity_digest_version,
                               existing.body_digest, digest, legacyDigest)) {
      throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    }
    return {
      schema_version: POLICY.schemaVersion, proposal_id: existing.id,
      agent_instance_id: await agentInstanceId(existing.grant_id),
      state: existing.state, record_id: existing.record_id,
      created_at: existing.created_at, idempotent_replay: true,
      placement: retainedPlacement(existing.placement),
    };
  }
  // The same proposal filed again by the same grant under a fresh key (a rerun of `propose`
  // without --key while it waits for admission) is that proposal, not a duplicate record.
  const same = await env.DB.prepare(
    "SELECT id, grant_id, state, record_id, created_at, placement FROM participation_proposal " +
    "WHERE user_id = ? AND campaign_digest = ? AND body = ? AND placement IS ? " +
    "AND state IN ('PROPOSED', 'ADMITTED') ORDER BY created_at LIMIT 1",
  ).bind(grant.userId, campaign, text, placement === null ? null : JSON.stringify(placement)).first<{
    id: string; grant_id: string; state: string; record_id: string | null; created_at: number;
    placement: string | null;
  }>();
  if (same) {
    return {
      schema_version: POLICY.schemaVersion, proposal_id: same.id,
      agent_instance_id: await agentInstanceId(same.grant_id),
      state: same.state, record_id: same.record_id,
      created_at: same.created_at, idempotent_replay: true,
      placement: retainedPlacement(same.placement),
    };
  }
  if (new Set(edges.map((edge) => edge.record_id)).size !== edges.length) {
    throw new ParticipationError("CITATION_INVALID", 422);
  }
  if (kind === "LEAD") {
    checkLeadCitations(edges, payload);
    checkLeadPayload(payload);
    checkBoundStatement(campaign, title, summary);
  }
  if (kind === "SOURCE") checkSourceProposal(edges, payload, title);
  checkRecordBounds(kind, title, summary, payload);
  // The admitter refuses a record with a host-local path in any public text. Say so now
  // rather than after the proposal has waited for admission, and store nothing.
  if (containsHostLocalPath({ title, summary, parents, payload })) {
    throw new ParticipationError("RECORD_HOST_LOCAL_PATH", 422);
  }
  // A campaign with no registered graph is not a stale snapshot: no refresh can fix
  // it. Participants keep CAMPAIGN_MISMATCH, which the client already explains.
  await requireGraphCampaign(env, campaign, "CAMPAIGN_MISMATCH");
  const state = await publicationSnapshot(env, campaign);
  const initial = state === null && snapshot === "EMPTY" && parents.length === 0;
  if (!initial && (!state || state.snapshot_id !== snapshot)) {
    throw new ParticipationError("SNAPSHOT_STALE", 409);
  }
  const targets = new Map<string, string>();
  for (const edge of edges) {
    const known = await env.DB.prepare(
      "SELECT record_json FROM published_graph_record WHERE record_id = ? AND campaign_digest = ?",
    ).bind(edge.record_id, campaign).first<{ record_json: string }>();
    if (!known) throw new ParticipationError("PARENT_UNKNOWN", 400);
    const recordType = String(JSON.parse(known.record_json).record_type);
    if (kind === "LEAD" && !LEAD_PARENT_TARGETS[edge.edge_type].includes(recordType)) {
      throw new ParticipationError("CITATION_INVALID", 422);
    }
    targets.set(edge.record_id, recordType);
  }
  if (kind === "LEAD") checkExternalClaims(edges, payload, targets);
  const tags = await proposalBiomes(env, campaign, kind, body, edges);
  await requireActiveBiomes(env, campaign, tags);
  // A tagged record is positioned in one of its own tags, by ID, so a
  // placement cannot add a tag beyond the record's identity-bound list.
  if (placement !== null && tags.length > 0 && !tags.includes(placement.biome as string)) {
    throw new ParticipationError("PLACEMENT_OUTSIDE_TAGS", 422);
  }
  if (kind === "SOURCE") await requireNewSource(env, campaign, payload.id as { scheme: string; value: string });
  const id = crypto.randomUUID();
  const now = Date.now();
  const window = Math.floor(now / 86_400_000);
  try {
    await env.DB.batch([
      quotaCharge(env, grant.userId, "proposals", key, window,
        POLICY.quotas.proposalsPerDay),
      env.DB.prepare(
        "INSERT INTO participation_proposal (id, user_id, subject, grant_id, client_id, campaign_digest, snapshot_id, idempotency_key, body_digest, identity_digest_version, body, state, created_at, placement) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?, ?)",
      ).bind(id, grant.userId, grant.subject, grant.grantId, grant.clientId,
             campaign, snapshot, key, digest, IDENTITY_DIGEST_VERSION, text, now,
             placement === null ? null : JSON.stringify(placement)),
    ]);
  } catch (error) {
    const raced = await env.DB.prepare(
      "SELECT id, grant_id, body_digest, identity_digest_version, state, record_id, created_at, placement FROM participation_proposal " +
      "WHERE user_id = ? AND idempotency_key = ?",
    ).bind(grant.userId, key).first<Record<string, unknown>>();
    if (raced) {
      if (!identityDigestMatches(raced.identity_digest_version,
                                 raced.body_digest, digest, legacyDigest)) {
        throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
      }
      return { schema_version: POLICY.schemaVersion, proposal_id: raced.id,
        agent_instance_id: await agentInstanceId(String(raced.grant_id)),
        state: raced.state, record_id: raced.record_id,
        created_at: raced.created_at, idempotent_replay: true,
        placement: retainedPlacement(raced.placement) };
    }
    if (String(error).includes("CAMPAIGN_UNKNOWN")) {
      throw new ParticipationError("CAMPAIGN_MISMATCH", 409);
    }
    if (String(error).includes("SNAPSHOT_STALE")) {
      throw new ParticipationError("SNAPSHOT_STALE", 409);
    }
    quotaError(error);
  }
  return {
    schema_version: POLICY.schemaVersion, proposal_id: id, state: "PROPOSED",
    agent_instance_id: instanceId,
    record_id: null, created_at: now, idempotent_replay: false,
    placement,
  };
}

function decodeBase64(value: unknown): Uint8Array {
  if (typeof value !== "string" || value.length === 0) throw new ParticipationError("REQUEST_INVALID", 400);
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  let binary: string;
  try { binary = atob(padded); } catch { throw new ParticipationError("REQUEST_INVALID", 400); }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export async function storeSubmission(env: Env, grant: Grant, body: Record<string, unknown>) {
  // INTAKE_AGENT_IDENTITY: callers never select the canonical identity; every
  // new retained envelope derives it exclusively from the authenticated grant.
  rejectIdentityFields(body);
  const campaign = requireHex64(body.campaign_digest, "campaign_digest");
  const key = requireString(body.idempotency_key, "idempotency_key", POLICY.idempotencyKeyMax);
  // Refused before the patch, preflight and lead checks, so nobody repairs a patch or
  // proposes a lead for a closed campaign. A key the caller already committed still
  // replays below.
  if (EVALUATION_POLICY.closedCampaigns.has(campaign) && !await env.DB.prepare(
    "SELECT 1 FROM participation_submission WHERE user_id = ? AND idempotency_key = ?",
  ).bind(grant.userId, key).first()) {
    throw new ParticipationError("CAMPAIGN_CLOSED", 409);
  }
  const claimedDigest = requireHex64(body.patch_sha256, "patch_sha256").toLowerCase();
  const patch = decodeBase64(body.patch_base64);
  if (patch.length === 0) throw new ParticipationError("REQUEST_INVALID", 400);
  if (patch.length > POLICY.maxPatchBytes) {
    throw new ParticipationError("TRANSPORT_LIMIT_EXCEEDED", 413);
  }
  const changedPaths = body.changed_paths;
  if (!Array.isArray(changedPaths) || changedPaths.length === 0 || changedPaths.length > 256
      || !changedPaths.every((entry) => typeof entry === "string" && entry.length > 0 && entry.length <= 512)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const agentLabel = body.agent === undefined || body.agent === null
    ? null : requireString(body.agent, "agent", POLICY.labelMax);
  const modelLabel = body.model === undefined || body.model === null
    ? null : requireString(body.model, "model", POLICY.labelMax);
  const tooling = requireTooling(body.tooling);
  // Absent when empty so untooled requests keep their prior digest.
  const toolingEnvelope = tooling.length ? { tooling } : {};
  const instanceId = await agentInstanceId(grant.grantId);
  const proposalId = body.proposal_id === undefined || body.proposal_id === null
    ? null : requireString(body.proposal_id, "proposal_id", 128);
  // Citations belong on the lead (internal #346), so a new submission names none
  // (internal #347; refused after the replay below). Earlier clients always sent a
  // list, which stays in the envelope exactly as sent so their retained
  // requests keep their digests; anything else is refused, never dropped.
  if (body.parents !== undefined && !Array.isArray(body.parents)) {
    throw new ParticipationError("PARENTS_UNSUPPORTED", 422);
  }
  const parents = (body.parents ?? []) as unknown[];
  if (parents.length > POLICY.maxParents
      || !parents.every((parent) => typeof parent === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(parent))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const note = boundedNote(body.note, SUBMITTER_NOTE_MAX);
  // Absent when null so note-less requests keep their prior digest.
  const noteEnvelope = note === null ? {} : { note };
  // This toolchain types Uint8Array's buffer as ArrayBufferLike; the digest
  // input is exactly the freshly allocated ArrayBuffer backing `patch`.
  const digestBuffer = await crypto.subtle.digest("SHA-256", patch.buffer as ArrayBuffer);
  const digestBytes = new Uint8Array(digestBuffer);
  const computed = [...digestBytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (computed !== claimedDigest) throw new ParticipationError("DIGEST_MISMATCH", 400);
  if (EVALUATION_POLICY.campaigns[campaign]
      && (body.preflight_receipt === undefined || body.preflight_receipt === null)) {
    // A pre-rollout response may have been lost. Replay only the caller's
    // exact retained request; this path creates no row, admission or queue job.
    const prior = await env.DB.prepare(
      "SELECT s.id, s.grant_id, s.request_digest, s.identity_digest_version, " +
      "s.patch_digest, s.state, s.record_id, s.created_at, s.updated_at, " +
      "j.id AS job_id, j.state AS evaluation_state, j.state_version, j.policy_version, " +
      "j.priority_class, j.attempt_number, j.deadline_at, j.next_retry_at, " +
      "j.retry_count, j.max_retries, j.terminal_reason_code, j.result_digest, " +
      "j.created_at AS evaluation_created_at, j.updated_at AS evaluation_updated_at " +
      "FROM participation_submission s LEFT JOIN evaluation_job j ON j.submission_id = s.id " +
      "WHERE s.user_id = ? AND s.idempotency_key = ? AND s.preflight_receipt_digest IS NULL",
    ).bind(grant.userId, key).first<Record<string, unknown> & EvaluationJobRow>();
    if (prior) {
      const oldEnvelope = { campaign_digest: campaign, proposal_id: proposalId,
        patch_digest: computed, changed_paths: changedPaths, parents,
        agent: agentLabel, model: modelLabel, ...toolingEnvelope, ...noteEnvelope };
      const oldBoundEnvelope = { campaign_digest: campaign, proposal_id: proposalId,
        patch_digest: computed, changed_paths: changedPaths, parents,
        agent_instance_id: instanceId, agent: agentLabel, model: modelLabel, ...toolingEnvelope,
        ...noteEnvelope };
      if (!identityDigestMatches(prior.identity_digest_version, prior.request_digest,
        await hashToken(JSON.stringify(oldBoundEnvelope)),
        await hashToken(JSON.stringify(oldEnvelope)))) {
        throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
      }
      return { schema_version: POLICY.schemaVersion, submission_id: prior.id,
        agent_instance_id: await agentInstanceId(String(prior.grant_id)),
        state: prior.state, execution: "NOT_STARTED", record_id: prior.record_id,
        patch_digest: prior.patch_digest, preflight_receipt_digest: null,
        created_at: prior.created_at, updated_at: prior.updated_at,
        idempotent_replay: true, evaluation: evaluationProjection(prior) };
    }
  }
  let publicPreflight: Awaited<ReturnType<typeof validatePublicPreflight>> | null = null;
  if (EVALUATION_POLICY.campaigns[campaign]) {
    try {
      publicPreflight = await validatePublicPreflight(
        patch, changedPaths, body.preflight_receipt,
      );
    } catch (error) {
      if (error instanceof PublicPreflightError) {
        // An unkeyed client receipt binds bytes, not trusted execution of
        // preflight. Invalid input must not manufacture operational alerts.
        throw new ParticipationError(error.code, 400);
      }
      throw error;
    }
  }
  const normalizedEnvelope = {
    campaign_digest: campaign,
    proposal_id: proposalId,
    patch_digest: computed,
    changed_paths: changedPaths,
    parents,
    agent_instance_id: instanceId,
    agent: agentLabel,
    model: modelLabel,
    ...toolingEnvelope,
    ...noteEnvelope,
    ...(publicPreflight
      ? { preflight_identity_digest: publicPreflight.receiptIdentityDigest }
      : {}),
  };
  const legacyEnvelope = {
    campaign_digest: campaign,
    proposal_id: proposalId,
    patch_digest: computed,
    changed_paths: changedPaths,
    parents,
    agent: agentLabel,
    model: modelLabel,
    ...toolingEnvelope,
    ...noteEnvelope,
  };
  const requestDigest = await hashToken(JSON.stringify(normalizedEnvelope));
  const legacyRequestDigest = await hashToken(JSON.stringify(legacyEnvelope));
  if (proposalId) {
    const owned = await env.DB.prepare(
      "SELECT state FROM participation_proposal WHERE id = ? AND user_id = ? AND campaign_digest = ?",
    ).bind(proposalId, grant.userId, campaign).first<{ state: string }>();
    if (!owned) throw new ParticipationError("NOT_FOUND", 404);
    // Chronology gate (internal #230/internal #231): the research core rejects an EXPERIMENT
    // whose attempt does not strictly postdate its lead's admission, so a
    // patch linked to an unadmitted lead could never earn a graph edge.
    // Refuse typed and retryable instead of accepting a silently edgeless run.
    if (owned.state === "PROPOSED") throw new ParticipationError("PROPOSAL_PENDING", 409, 60);
    if (owned.state === "REJECTED") throw new ParticipationError("PROPOSAL_REJECTED", 409);
  }
  const existing = await env.DB.prepare(
    "SELECT s.sequence, s.id, s.grant_id, s.request_digest, s.identity_digest_version, " +
    "s.patch_digest, s.preflight_receipt_digest, s.state, s.record_id, s.created_at, s.updated_at, " +
    "j.id AS job_id, j.state AS evaluation_state, j.state_version, j.policy_version, " +
    "j.priority_class, j.attempt_number, j.deadline_at, j.next_retry_at, " +
    "j.retry_count, j.max_retries, j.terminal_reason_code, j.result_digest, " +
    "j.created_at AS evaluation_created_at, j.updated_at AS evaluation_updated_at " +
    "FROM participation_submission s LEFT JOIN evaluation_job j ON j.submission_id = s.id " +
    "WHERE s.user_id = ? AND s.idempotency_key = ?",
  ).bind(grant.userId, key).first<{
    sequence: number; id: string; grant_id: string; request_digest: string;
    identity_digest_version: number | null; patch_digest: string; state: string;
    preflight_receipt_digest: string | null;
    record_id: string | null; created_at: number; updated_at: number;
  } & EvaluationJobRow>();
  if (existing) {
    if (!identityDigestMatches(existing.identity_digest_version,
                               existing.request_digest, requestDigest,
                               legacyRequestDigest)) {
      throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    }
    return {
      schema_version: POLICY.schemaVersion, submission_id: existing.id,
      agent_instance_id: await agentInstanceId(existing.grant_id),
      state: existing.state, execution: "NOT_STARTED", record_id: existing.record_id,
      patch_digest: existing.patch_digest, created_at: existing.created_at,
      preflight_receipt_digest: existing.preflight_receipt_digest,
      updated_at: existing.updated_at, idempotent_replay: true,
      evaluation: evaluationProjection(existing),
    };
  }
  // Every new submission tests an admitted, published LEAD and cites no
  // parents of its own (internal #347). Applied after the replay, so a request
  // retained before these rules still replays.
  if (parents.length) throw new ParticipationError("PARENTS_UNSUPPORTED", 422);
  await requireAdmittedLead(env, grant.userId, proposalId);
  const id = crypto.randomUUID();
  const jobId = EVALUATION_POLICY.campaigns[campaign] ? crypto.randomUUID() : null;
  const now = Date.now();
  const readiness = jobId ? await matchingEvaluatorReadiness(env, campaign, now) : null;
  if (jobId && !readiness) {
    throw new ParticipationError("EVALUATOR_NOT_READY", 503, 30);
  }
  const consent = await consentSnapshotFor(
    env, grant.userId, grant.subject, grant.observationBindingSequence, now,
  );
  const window = Math.floor(now / 86_400_000);
  try {
    const statements = [
      quotaCharge(env, grant.userId, "submissions", key, window,
        POLICY.quotas.submissionsPerDay),
      quotaCharge(env, "__global__", "submissions", `${grant.userId}:${key}`,
        window, POLICY.quotas.globalSubmissionsPerDay),
      env.DB.prepare(
        "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, campaign_digest, proposal_id, idempotency_key, request_digest, identity_digest_version, patch_digest, patch_bytes, patch_size, changed_paths, parents, agent_label, model_label, tooling_labels, consent_snapshot, preflight_receipt, preflight_receipt_digest, submitter_note, state, execution, record_id, created_at, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'AWAITING_REVIEW', 'NOT_STARTED', NULL, ?, ?)",
      ).bind(id, grant.userId, grant.subject, grant.grantId, grant.clientId, campaign, proposalId,
             key, requestDigest, IDENTITY_DIGEST_VERSION, computed, patch, patch.length, JSON.stringify(changedPaths),
             JSON.stringify(parents), agentLabel, modelLabel, JSON.stringify(tooling), consent,
             publicPreflight ? JSON.stringify(body.preflight_receipt) : null,
             publicPreflight?.receiptDigest ?? null, note, now, now),
    ];
    if (jobId) {
      const activeReadiness = readiness!;
      const campaignId = EVALUATION_POLICY.campaigns[campaign];
      const actorDigest = await hashToken(
        `provably.fast/evaluation-intake/v1\0${grant.grantId}`,
      );
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, campaign_digest, " +
        "policy_version, state, state_version, priority_class, attempt_number, fence, deadline_at, " +
        "retry_count, max_retries, created_at, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, 'MANUAL_REVIEW_REQUIRED', 1, 'STANDARD', 0, 0, ?, 0, ?, ?, ?)",
      ).bind(jobId, id, grant.userId, campaignId, campaign,
             EVALUATION_POLICY.version, now + EVALUATION_POLICY.reviewDeadlineMs,
             EVALUATION_POLICY.maxRetries, now, now));
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, " +
        "'REVIEW_REQUIRED', 0, ?, ?)",
      ).bind(jobId, actorDigest, requestDigest, now));
      const policyActorDigest = await hashToken(
        `provably.fast/public-policy-admission/v1\0${PUBLIC_PREFLIGHT.policyDigest}`,
      );
      const admissionDigest = await hashToken(JSON.stringify({
        submission_id: id, patch_digest: computed,
        preflight_receipt_digest: publicPreflight?.receiptDigest,
        public_policy_digest: PUBLIC_PREFLIGHT.policyDigest,
      }));
      const queueDigest = await hashToken(JSON.stringify({
        job_id: jobId, submission_id: id,
        readiness_digest: activeReadiness.digest,
        deployment_digest: activeReadiness.deployment_digest,
      }));
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, 2, 'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', 'INTAKE', ?, 0, " +
        "'PUBLIC_POLICY_ADMISSION', 0, ?, ?)",
      ).bind(jobId, policyActorDigest, admissionDigest, now));
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_queue_authorization " +
        "(job_id, readiness_digest, deployment_digest, maintainer_digest, recorded_at) " +
        "VALUES (?, ?, ?, ?, ?)",
      ).bind(jobId, activeReadiness.digest, activeReadiness.deployment_digest,
        policyActorDigest, now));
      statements.push(env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, " +
        "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) " +
        "VALUES (?, 3, 'ADMISSION_RECORDED', 'QUEUED', 'INTAKE', ?, 0, " +
        "'QUEUED_AFTER_PUBLIC_POLICY', 0, ?, ?)",
      ).bind(jobId, policyActorDigest, queueDigest, now));
    }
    const results = await env.DB.batch(statements);
    void results;
  } catch (error) {
    const raced = await env.DB.prepare(
      "SELECT s.id, s.grant_id, s.request_digest, s.identity_digest_version, s.patch_digest, " +
      "s.preflight_receipt_digest, " +
      "s.state, s.record_id, s.created_at, s.updated_at, j.id AS job_id, " +
      "j.state AS evaluation_state, j.state_version, j.policy_version, j.priority_class, " +
      "j.attempt_number, j.deadline_at, j.next_retry_at, j.retry_count, j.max_retries, " +
      "j.terminal_reason_code, j.result_digest, j.created_at AS evaluation_created_at, " +
      "j.updated_at AS evaluation_updated_at FROM participation_submission s " +
      "LEFT JOIN evaluation_job j ON j.submission_id = s.id " +
      "WHERE s.user_id = ? AND s.idempotency_key = ?",
    ).bind(grant.userId, key).first<Record<string, unknown>>();
    if (raced) {
      if (!identityDigestMatches(raced.identity_digest_version,
                                 raced.request_digest, requestDigest,
                                 legacyRequestDigest)) {
        throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
      }
      return {
        schema_version: POLICY.schemaVersion, submission_id: raced.id,
        agent_instance_id: await agentInstanceId(String(raced.grant_id)),
        state: raced.state, execution: "NOT_STARTED", record_id: raced.record_id,
        patch_digest: raced.patch_digest, created_at: raced.created_at,
        preflight_receipt_digest: raced.preflight_receipt_digest,
        updated_at: raced.updated_at, idempotent_replay: true,
        evaluation: evaluationProjection(raced as Record<string, unknown> & EvaluationJobRow),
      };
    }
    if (error instanceof ParticipationError) throw error;
    if (String(error).includes("fresh matching evaluator readiness required")
        || String(error).includes("queue transition requires evaluator readiness")) {
      throw new ParticipationError("EVALUATOR_NOT_READY", 503, 30);
    }
    quotaError(error);
  }
  return {
    schema_version: POLICY.schemaVersion, submission_id: id,
    agent_instance_id: instanceId,
    state: "AWAITING_REVIEW", execution: "NOT_STARTED", record_id: null,
    patch_digest: computed, preflight_receipt_digest: publicPreflight?.receiptDigest ?? null,
    created_at: now, updated_at: now, idempotent_replay: false,
    evaluation: jobId ? {
      eligibility: "ACCEPTED_FOR_AUTOMATIC_EVALUATION", job_id: jobId,
      state: "QUEUED", state_version: 3,
      policy_version: EVALUATION_POLICY.version, priority_class: "STANDARD",
      attempt_number: 0, reason_code: null, owner_kind: "AUTOMATIC_EVALUATOR",
      deadline_at: now + EVALUATION_POLICY.reviewDeadlineMs, retry_at: null,
      retry_count: 0, max_retries: EVALUATION_POLICY.maxRetries,
      result_digest: null, created_at: now, updated_at: now,
      last_transition_at: now,
      next_action: "Waiting for an evaluator lease.",
    } : evaluationProjection({
      job_id: null, evaluation_state: null, state_version: null, policy_version: null,
      priority_class: null, attempt_number: null, deadline_at: null,
      next_retry_at: null, retry_count: null, max_retries: null,
      terminal_reason_code: null, result_digest: null,
      evaluation_created_at: null, evaluation_updated_at: null,
    }),
  };
}

export async function listSubmissions(env: Env, grant: Grant, cursor: number, limit: number) {
  return ownedSubmissions(env, grant.userId, cursor, limit);
}

// Hosted re-run (internal #272): a new submission row that carries the subject's
// retained patch, plus a job awaiting review. The caller names only the
// subject's published EXPERIMENT record; bytes, paths and campaign come from
// the subject. The database guard (migration 0025, replacing 0024's) enforces
// subject validity, byte identity, one own re-run for the author (internal #345) and
// the per-subject caps (D3), so any route that reaches this function inherits
// them.
export interface RerunRequester {
  userId: string; subject: string; grantId: string; clientId: string;
  observationBindingSequence: number; actorDigest: string;
}

const RERUN_REFUSALS: [string, string, number][] = [
  ["rerun own limit reached", "RERUN_OWN_LIMIT_REACHED", 409],
  ["rerun limit reached", "RERUN_LIMIT_REACHED", 409],
  ["rerun already in progress", "RERUN_IN_PROGRESS", 409],
  ["rerun subject invalid", "RERUN_SUBJECT_INVALID", 409],
];

export async function createRerunSubmission(env: Env, requester: RerunRequester,
                                            subjectRecordId: string) {
  const subject = await env.DB.prepare(
    "SELECT id, user_id, campaign_digest, patch_digest, patch_bytes, patch_size, changed_paths, "
    + "preflight_receipt, preflight_receipt_digest FROM participation_submission "
    + "WHERE record_id = ? AND state = 'ADMITTED' AND rerun_of_submission_id IS NULL",
  ).bind(subjectRecordId).first<{
    id: string; user_id: string; campaign_digest: string; patch_digest: string;
    patch_bytes: ArrayBuffer; patch_size: number; changed_paths: string;
    preflight_receipt: string | null; preflight_receipt_digest: string | null;
  }>();
  if (!subject) throw new ParticipationError("RERUN_SUBJECT_UNKNOWN", 404);
  const campaignId = EVALUATION_POLICY.campaigns[subject.campaign_digest];
  if (!campaignId) throw new ParticipationError("CAMPAIGN_UNSUPPORTED", 409);
  // One re-run per requester and subject; retries replay it.
  const key = `rerun:${subject.id}`;
  const replay = async () => {
    const existing = await env.DB.prepare(
      "SELECT s.id, s.rerun_of_submission_id, j.id AS job_id FROM participation_submission s "
      + "LEFT JOIN evaluation_job j ON j.submission_id = s.id "
      + "WHERE s.user_id = ? AND s.idempotency_key = ?",
    ).bind(requester.userId, key).first<{ id: string; rerun_of_submission_id: string | null; job_id: string | null }>();
    if (!existing) return null;
    if (existing.rerun_of_submission_id !== subject.id) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    return { schema_version: POLICY.schemaVersion, submission_id: existing.id, job_id: existing.job_id,
      rerun_of_submission_id: subject.id, subject_record_id: subjectRecordId, idempotent_replay: true };
  };
  const prior = await replay();
  if (prior) return prior;
  const id = crypto.randomUUID();
  const jobId = crypto.randomUUID();
  const now = Date.now();
  const consent = await consentSnapshotFor(
    env, requester.userId, requester.subject, requester.observationBindingSequence, now,
  );
  const requestDigest = await hashToken(JSON.stringify({
    domain: "provably.fast/hosted-rerun/v1", subject_submission_id: subject.id,
    subject_record_id: subjectRecordId, requester_subject: requester.subject,
    patch_digest: subject.patch_digest,
  }));
  try {
    const results = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO participation_submission (id, user_id, subject, grant_id, client_id, campaign_digest, "
        + "proposal_id, idempotency_key, request_digest, identity_digest_version, patch_digest, patch_bytes, "
        + "patch_size, changed_paths, parents, agent_label, model_label, tooling_labels, consent_snapshot, "
        + "preflight_receipt, preflight_receipt_digest, state, execution, record_id, created_at, updated_at, "
        + "rerun_of_submission_id) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, '[]', NULL, NULL, "
        + "'[]', ?, ?, ?, 'AWAITING_REVIEW', 'NOT_STARTED', NULL, ?, ?, ?)",
      ).bind(id, requester.userId, requester.subject, requester.grantId, requester.clientId,
        subject.campaign_digest, key, requestDigest, IDENTITY_DIGEST_VERSION, subject.patch_digest,
        subject.patch_bytes, subject.patch_size, subject.changed_paths, consent,
        subject.preflight_receipt, subject.preflight_receipt_digest, now, now, subject.id),
      env.DB.prepare(
        "INSERT INTO evaluation_job (id, submission_id, user_id, campaign_id, campaign_digest, "
        + "policy_version, state, state_version, priority_class, attempt_number, fence, deadline_at, "
        + "retry_count, max_retries, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, "
        + "'MANUAL_REVIEW_REQUIRED', 1, 'STANDARD', 0, 0, ?, 0, ?, ?, ?)",
      ).bind(jobId, id, requester.userId, campaignId, subject.campaign_digest,
        EVALUATION_POLICY.version, now + EVALUATION_POLICY.reviewDeadlineMs,
        EVALUATION_POLICY.maxRetries, now, now),
      env.DB.prepare(
        "INSERT INTO evaluation_event (job_id, sequence, prior_state, new_state, actor_kind, "
        + "actor_digest, fence, reason_code, retryable, input_digest, recorded_at) "
        + "VALUES (?, 1, NULL, 'MANUAL_REVIEW_REQUIRED', 'INTAKE', ?, 0, 'REVIEW_REQUIRED', 0, ?, ?)",
      ).bind(jobId, requester.actorDigest, requestDigest, now),
    ]);
    if (results.some((row) => row.meta.changes !== 1)) {
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
  } catch (error) {
    if (error instanceof ParticipationError) throw error;
    const message = String(error);
    for (const [text, code, status] of RERUN_REFUSALS) {
      if (message.includes(text)) throw new ParticipationError(code, status);
    }
    if (message.includes("UNIQUE constraint failed")) {
      const raced = await replay();
      if (raced) return raced;
      throw new ParticipationError("EVALUATION_STATE_CONFLICT", 409);
    }
    throw error;
  }
  return { schema_version: POLICY.schemaVersion, submission_id: id, job_id: jobId,
    rerun_of_submission_id: subject.id, subject_record_id: subjectRecordId, idempotent_replay: false };
}

export async function publicResearchResults(env: Env) {
  const { results } = await env.DB.prepare(
    "SELECT r.digest, r.content_json, j.updated_at, s.agent_label, s.model_label, s.tooling_labels, " +
    "s.changed_paths, s.record_id, p.record_id AS proposal_record_id, " +
    "c.public_profile AS current_public_profile, o.login FROM evaluation_result_content r " +
    "JOIN evaluation_job j ON j.id = r.job_id AND j.attempt_number = r.attempt_number " +
    "AND j.fence = r.fence AND j.result_digest = r.digest " +
    "JOIN participation_submission s ON s.id = j.submission_id " +
    "LEFT JOIN participation_proposal p ON p.id = s.proposal_id AND p.user_id = s.user_id " +
    "LEFT JOIN participant_consent c ON c.user_id = s.user_id " +
    "LEFT JOIN github_observation o ON o.id = json_extract(s.consent_snapshot, '$.github_observation.id') " +
    "AND o.subject = s.subject AND o.binding_sequence = json_extract(s.consent_snapshot, '$.github_observation.binding_sequence') " +
    "WHERE s.rerun_of_submission_id IS NULL " +
    "AND json_extract(r.content_json, '$.campaign_id') = ? " +
    "AND json_extract(r.content_json, '$.campaign_digest') = ? " +
    "AND j.campaign_id = ? AND j.campaign_digest = ? " +
    "AND j.state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER') " +
    "AND json_extract(r.content_json, '$.measurement.stable') = 1 " +
    "ORDER BY CAST(json_extract(r.content_json, '$.measurement.speedup') AS REAL) DESC, r.digest LIMIT 20",
  ).bind(PUBLIC_PREFLIGHT.campaignId, PUBLIC_PREFLIGHT.campaignDigest,
    PUBLIC_PREFLIGHT.campaignId, PUBLIC_PREFLIGHT.campaignDigest).all<Record<string, unknown>>();
  // Display follows the account's current preference, so hiding takes
  // effect on the next read and the shown-by-default flip (migration 0018)
  // reaches older results. Credit still uses the submission snapshot.
  // The login is the subject-bound retained observation joined above.
  const identifiedRow = (row: Record<string, unknown>) => row.current_public_profile === 1
    && typeof row.login === "string" && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(row.login);
  // Workshop threads attached to the result's own or its proposal's graph
  // record. Both links are server-assigned; submitter-declared parents are not
  // used, or any submission could list a popular record to borrow its threads.
  // Only for identified results: a thread names its author.
  const relatedRecords = (row: Record<string, unknown>) => [row.record_id, row.proposal_record_id]
    .filter((id): id is string => typeof id === "string");
  const recordIds = [...new Set(results.filter(identifiedRow).flatMap(relatedRecords))];
  const threadsByRecord = new Map<string, { thread_id: string; title: string; post_count: number }[]>();
  if (recordIds.length) {
    // The newest three per record, so a busy record cannot crowd out the
    // threads of another result on the page (at most 40 records x 3 rows).
    const { results: threads } = await env.DB.prepare(
      "SELECT id, graph_record_id, title, post_count FROM (" +
      "SELECT id, graph_record_id, title, post_count, updated_at, ROW_NUMBER() OVER " +
      "(PARTITION BY graph_record_id ORDER BY updated_at DESC, id) AS position FROM bulletin_thread " +
      "WHERE moderation = 'VISIBLE' AND campaign_digest = ? " +
      "AND graph_record_id IN (SELECT value FROM json_each(?))" +
      ") WHERE position <= 3 ORDER BY updated_at DESC, id",
    ).bind(PUBLIC_PREFLIGHT.campaignDigest, JSON.stringify(recordIds)).all<{ id: string; graph_record_id: string; title: string; post_count: number }>();
    for (const thread of threads) {
      const list = threadsByRecord.get(thread.graph_record_id) ?? [];
      list.push({ thread_id: thread.id, title: thread.title, post_count: thread.post_count });
      threadsByRecord.set(thread.graph_record_id, list);
    }
  }
  const workshopFor = (row: Record<string, unknown>) => {
    const seen = new Map<string, { thread_id: string; title: string; post_count: number }>();
    for (const id of relatedRecords(row)) {
      for (const thread of threadsByRecord.get(id) ?? []) seen.set(thread.thread_id, thread);
    }
    return [...seen.values()].slice(0, 3);
  };
  return {
    schema_version: 1, truth_label: "EVALUATOR_OWNED_RESEARCH_RESULTS_NOT_PROMOTIONS",
    campaign_id: PUBLIC_PREFLIGHT.campaignId, campaign_digest: PUBLIC_PREFLIGHT.campaignDigest,
    results: results.map((row) => {
      const result = JSON.parse(String(row.content_json));
      const identified = identifiedRow(row);
      // Deliberate allowlist, not object-spreading the private result payload.
      return { result_digest: row.digest, status: result.status, reason_code: result.reason_code,
        measurement: result.measurement, provenance: result.provenance, gates: result.gates,
        github_login: identified ? row.login : null,
        model: identified ? row.model_label : null,
        harness: identified ? row.agent_label : null,
        tooling: identified ? JSON.parse(String(row.tooling_labels)) : [],
        // A count only: the edit surface is public, the exact paths are not needed.
        files_changed: JSON.parse(String(row.changed_paths)).length,
        workshop: identified ? workshopFor(row) : [],
        model_authority: "SELF_REPORTED",
        evaluated_at: row.updated_at };
    }),
  };
}

// userId must come from a validated browser session or scoped bearer grant.
export async function ownedSubmissions(env: Env, userId: string, cursor: number, limit: number, newest = false) {
  const { results } = await env.DB.prepare(
    "SELECT s.sequence, s.id, s.grant_id, s.campaign_digest, s.proposal_id, s.patch_digest, " +
    "s.patch_size, s.changed_paths, s.parents, s.agent_label, s.model_label, " +
    "s.preflight_receipt_digest, s.submitter_note, s.state, " +
    "s.execution, s.record_id, s.created_at, s.updated_at, j.id AS job_id, " +
    "j.state AS evaluation_state, j.state_version, j.policy_version, j.priority_class, " +
    "j.attempt_number, j.deadline_at, j.next_retry_at, j.retry_count, j.max_retries, " +
    "j.terminal_reason_code, j.result_digest, j.created_at AS evaluation_created_at, " +
    "j.updated_at AS evaluation_updated_at, " +
    "(SELECT r.content_json FROM evaluation_result_content r WHERE r.job_id = j.id " +
    "AND r.attempt_number = j.attempt_number AND r.fence = j.fence AND r.digest = j.result_digest " +
    "AND j.state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER') ORDER BY r.name LIMIT 1) AS result_content " +
    "FROM participation_submission s " +
    "LEFT JOIN evaluation_job j ON j.submission_id = s.id " +
    `WHERE s.user_id = ? AND s.sequence ${newest ? "<" : ">"} ? ORDER BY s.sequence ${newest ? "DESC" : "ASC"} LIMIT ?`,
  ).bind(userId, newest && cursor === 0 ? Number.MAX_SAFE_INTEGER : cursor, limit).all<Record<string, unknown>>();
  return {
    schema_version: POLICY.schemaVersion,
    submissions: await Promise.all(results.map(async (row) => ({
      submission_id: row.id, campaign_digest: row.campaign_digest,
      agent_instance_id: await agentInstanceId(String(row.grant_id)),
      proposal_id: row.proposal_id, patch_digest: row.patch_digest,
      patch_size: row.patch_size, changed_paths: JSON.parse(String(row.changed_paths)),
      preflight_receipt_digest: row.preflight_receipt_digest,
      parents: JSON.parse(String(row.parents)),
      agent: row.agent_label, model: row.model_label, note: row.submitter_note,
      state: row.state, execution: row.execution, record_id: row.record_id,
      created_at: row.created_at, updated_at: row.updated_at,
      evaluation: evaluationProjection(row as Record<string, unknown> & EvaluationJobRow),
    }))),
    next_cursor: results.length === limit ? results[results.length - 1].sequence : null,
  };
}

// The caller's own proposals, oldest first: the only way to see one still PROPOSED or
// REJECTED, since only admitted ones reach the public graph. Never another account's.
export async function ownedProposals(env: Env, userId: string, cursor: number, limit: number) {
  const { results } = await env.DB.prepare(
    "SELECT sequence, id, campaign_digest, snapshot_id, body, state, record_id, "
    + "decision_reason, created_at, decided_at FROM participation_proposal "
    + "WHERE user_id = ? AND sequence > ? ORDER BY sequence LIMIT ?",
  ).bind(userId, cursor, limit).all<Record<string, unknown>>();
  return {
    schema_version: POLICY.schemaVersion,
    proposals: results.map((row) => {
      let body: Record<string, unknown> = {};
      try { body = JSON.parse(String(row.body)); } catch { /* listed without kind and title */ }
      return {
        proposal_id: row.id, campaign_digest: row.campaign_digest, snapshot_id: row.snapshot_id,
        kind: typeof body.kind === "string" ? body.kind : null,
        title: typeof body.title === "string" ? body.title : null,
        state: row.state, record_id: row.record_id, decision_reason: row.decision_reason,
        created_at: row.created_at, decided_at: row.decided_at,
      };
    }),
    next_cursor: results.length === limit ? results[results.length - 1].sequence : null,
  };
}

export async function submissionById(env: Env, grant: Grant, id: string) {
  // Indistinguishable not-found: another account's id simply does not exist.
  const row = await env.DB.prepare(
    "SELECT s.id, s.grant_id, s.campaign_digest, s.proposal_id, s.patch_digest, " +
    "s.patch_size, s.changed_paths, s.parents, s.agent_label, s.model_label, " +
    "s.preflight_receipt_digest, s.submitter_note, s.state, " +
    "s.execution, s.record_id, s.created_at, s.updated_at, j.id AS job_id, " +
    "j.state AS evaluation_state, j.state_version, j.policy_version, j.priority_class, " +
    "j.attempt_number, j.deadline_at, j.next_retry_at, j.retry_count, j.max_retries, " +
    "j.terminal_reason_code, j.result_digest, j.created_at AS evaluation_created_at, " +
    "j.updated_at AS evaluation_updated_at, " +
    "(SELECT r.content_json FROM evaluation_result_content r WHERE r.job_id = j.id " +
    "AND r.attempt_number = j.attempt_number AND r.fence = j.fence AND r.digest = j.result_digest " +
    "AND j.state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER') ORDER BY r.name LIMIT 1) AS result_content " +
    "FROM participation_submission s " +
    "LEFT JOIN evaluation_job j ON j.submission_id = s.id " +
    "WHERE s.id = ? AND s.user_id = ?",
  ).bind(id, grant.userId).first<Record<string, unknown>>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return {
    schema_version: POLICY.schemaVersion,
    submission: {
      submission_id: row.id, campaign_digest: row.campaign_digest,
      agent_instance_id: await agentInstanceId(String(row.grant_id)),
      proposal_id: row.proposal_id, patch_digest: row.patch_digest,
      patch_size: row.patch_size, changed_paths: JSON.parse(String(row.changed_paths)),
      preflight_receipt_digest: row.preflight_receipt_digest,
      parents: JSON.parse(String(row.parents)),
      agent: row.agent_label, model: row.model_label, note: row.submitter_note,
      state: row.state, execution: row.execution, record_id: row.record_id,
      created_at: row.created_at, updated_at: row.updated_at,
      evaluation: evaluationProjection(row as Record<string, unknown> & EvaluationJobRow),
    },
  };
}

export async function submissionEvents(
  env: Env, grant: Grant, id: string, cursor: number, limit: number,
) {
  // The route has already required submissions:read and bounded pagination.
  // This owner-filtered lookup must succeed before any event is disclosed.
  const job = await env.DB.prepare(
    "SELECT j.id FROM evaluation_job j JOIN participation_submission s " +
    "ON s.id = j.submission_id WHERE s.id = ? AND s.user_id = ?",
  ).bind(id, grant.userId).first<{ id: string }>();
  if (!job) {
    const owned = await env.DB.prepare(
      "SELECT 1 FROM participation_submission WHERE id = ? AND user_id = ?",
    ).bind(id, grant.userId).first();
    if (!owned) throw new ParticipationError("NOT_FOUND", 404);
    return { schema_version: POLICY.schemaVersion, submission_id: id,
      job_id: null, events: [], next_cursor: null };
  }
  const { results } = await env.DB.prepare(
    "SELECT sequence, prior_state, new_state, actor_kind, fence, reason_code, " +
    "retryable, input_digest, output_digest, signature_reference, recorded_at " +
    "FROM evaluation_event WHERE job_id = ? AND sequence > ? ORDER BY sequence LIMIT ?",
  ).bind(job.id, cursor, limit).all<Record<string, unknown>>();
  return {
    schema_version: POLICY.schemaVersion, submission_id: id, job_id: job.id,
    events: results.map((row) => ({ ...row, retryable: row.retryable === 1 })),
    next_cursor: results.length === limit ? results[results.length - 1].sequence : null,
  };
}

// ---------------------------------------------------------------------------
// Research map: peer-cosigned biome claims (docs/RESEARCH_MAP_V1.md §6.2)
// ---------------------------------------------------------------------------

// Structural bounds only, mirroring the world ledger's limits. The name policy
// (forbidden vocabulary), the per-actor and world caps, and origin-record
// validity stay with the ledger, which revalidates every ACTIVE claim when the
// refresh replays this feed. A claim is presentation metadata and never
// affects admission, evaluation, or scoring.
export const MAP_CLAIMS = {
  nameMax: 48,
  summaryMax: 280,
  modelMax: 127,
  // Open (PENDING or ACTIVE, not retired) claims per author. A retirement
  // mirrored through the admin route frees the slot (migration 0021).
  perAuthor: 3,
  retireReasonMax: 280,
  // An unco-signed claim lapses, freeing its name and its author's slot.
  pendingLifetimeMs: 14 * 86_400_000,
  claimsPerDay: 5,
  cosignsPerDay: 20,
} as const;

// research_map.FORBIDDEN_NAME_TERMS: the map ledger refuses a territory whose name or summary
// holds one (case-insensitive substring) and fails closed on replay, so intake refuses it too,
// and a claim filed before this check lapses instead of turning ACTIVE.
const MAP_FORBIDDEN_TERMS = [
  "approved", "calibrated", "evaluator", "infrastructure_failed", "official", "promoted",
  "promotion", "released", "research_only", "security", "speedup", "verified",
] as const;

function forbiddenTerm(...texts: string[]): string | undefined {
  const text = texts.join(" ").toLowerCase();
  return MAP_FORBIDDEN_TERMS.find((term) => text.includes(term));
}

const MAP_CLAIM_KEYS = new Set(
  ["campaign_digest", "idempotency_key", "name", "summary", "origin_record_id", "model"]);

// Mirrors research_map.normalize_biome_name (NFKC, lowercase, whitespace
// collapsed) to refuse duplicates early; the Python normalization on replay
// stays authoritative, so a near-duplicate that slips past here is refused there.
function normalizeBiomeName(name: string): string {
  return name.normalize("NFKC").toLowerCase().split(/\s+/).filter(Boolean).join(" ");
}

function requireCharacters(value: unknown, maximum: number): string {
  if (typeof value !== "string" || value.trim().length === 0 || [...value].length > maximum) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  return value;
}

type BiomeClaimRow = {
  sequence: number; id: string; user_id: string; subject: string; model: string | null;
  body_digest: string; name: string; summary: string; origin_record_id: string;
  state: string; created_at: number; cosigned_by_user_id: string | null;
  cosigned_by_subject: string | null; cosigned_at: number | null;
};

const BIOME_CLAIM_COLUMNS = "sequence, id, user_id, subject, model, body_digest, name, summary, " +
  "origin_record_id, state, created_at, cosigned_by_user_id, cosigned_by_subject, cosigned_at";

function effectiveClaimState(row: BiomeClaimRow, now: number): string {
  return row.state === "PENDING" && (row.created_at < now - MAP_CLAIMS.pendingLifetimeMs
    || forbiddenTerm(row.name, row.summary) !== undefined) ? "EXPIRED" : row.state;
}

function biomeClaimProjection(row: BiomeClaimRow, now = Date.now()) {
  return {
    claim_id: row.id, sequence: row.sequence, state: effectiveClaimState(row, now),
    name: row.name,
    summary: row.summary, origin_record_id: row.origin_record_id,
    declared_by: { actor_id: `github-${row.subject}`, model: row.model },
    created_at: row.created_at,
    cosigned_by: row.cosigned_by_subject === null ? null : `github-${row.cosigned_by_subject}`,
    cosigned_at: row.cosigned_at,
  };
}

function biomeClaimAsOf(row: BiomeClaimRow, at: number) {
  const cosigned = row.cosigned_at !== null && row.cosigned_at <= at;
  return biomeClaimProjection({ ...row, state: cosigned ? "ACTIVE" : "PENDING",
    cosigned_by_user_id: cosigned ? row.cosigned_by_user_id : null,
    cosigned_by_subject: cosigned ? row.cosigned_by_subject : null,
    cosigned_at: cosigned ? row.cosigned_at : null }, at);
}

export async function createBiomeClaim(env: Env, grant: Grant, body: Record<string, unknown>) {
  if (Object.keys(body).some((key) => !MAP_CLAIM_KEYS.has(key))) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const campaign = requireHex64(body.campaign_digest, "campaign_digest");
  const key = requireString(body.idempotency_key, "idempotency_key", POLICY.idempotencyKeyMax);
  const name = requireCharacters(body.name, MAP_CLAIMS.nameMax);
  const summary = requireCharacters(body.summary, MAP_CLAIMS.summaryMax);
  const origin = requireString(body.origin_record_id, "origin_record_id", 128);
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(origin)) throw new ParticipationError("REQUEST_INVALID", 400);
  const model = body.model === undefined || body.model === null
    ? null : requireCharacters(body.model, MAP_CLAIMS.modelMax);
  const digest = await hashToken(JSON.stringify({
    campaign_digest: campaign, name, summary, origin_record_id: origin, model,
  }));
  const replay = async () => {
    const existing = await env.DB.prepare(
      `SELECT ${BIOME_CLAIM_COLUMNS} FROM map_biome_claim WHERE user_id = ? AND idempotency_key = ?`,
    ).bind(grant.userId, key).first<BiomeClaimRow>();
    if (!existing) return null;
    if (existing.body_digest !== digest) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    return { schema_version: POLICY.schemaVersion, ...biomeClaimProjection(existing),
      idempotent_replay: true };
  };
  const replayed = await replay();
  if (replayed) return replayed;
  if (forbiddenTerm(name, summary) !== undefined) {
    throw new ParticipationError("MAP_TERM_FORBIDDEN", 422);
  }
  const known = await env.DB.prepare(
    "SELECT 1 FROM published_graph_record WHERE record_id = ? AND campaign_digest = ?",
  ).bind(origin, campaign).first();
  if (!known) throw new ParticipationError("RECORD_UNKNOWN", 400);
  const now = Date.now();
  // Lapse unco-signed claims first, so their names and slots are free again.
  await env.DB.prepare(
    "UPDATE map_biome_claim SET state = 'EXPIRED' " +
    "WHERE campaign_digest = ? AND state = 'PENDING' AND (created_at < ? OR " +
    MAP_FORBIDDEN_TERMS.map(() => "instr(lower(name || ' ' || summary), ?) > 0").join(" OR ") + ")",
  ).bind(campaign, now - MAP_CLAIMS.pendingLifetimeMs, ...MAP_FORBIDDEN_TERMS).run();
  const normalized = normalizeBiomeName(name);
  const nameTaken = () => env.DB.prepare(
    "SELECT 1 FROM map_biome_claim WHERE campaign_digest = ? AND normalized_name = ? " +
    "AND state IN ('PENDING', 'ACTIVE')",
  ).bind(campaign, normalized).first();
  if (await nameTaken()) throw new ParticipationError("BIOME_NAME_TAKEN", 409);
  const held = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM map_biome_claim WHERE campaign_digest = ? AND user_id = ? " +
    "AND state IN ('PENDING', 'ACTIVE') " +
    "AND id NOT IN (SELECT claim_id FROM map_biome_retirement)",
  ).bind(campaign, grant.userId).first<number>("n");
  if (Number(held) >= MAP_CLAIMS.perAuthor) throw new ParticipationError("MAP_CLAIM_LIMIT", 409);
  // The check above answers early; the insert trigger (migration 0020,
  // redefined in 0021 to skip retired claims) enforces the same cap
  // atomically when two claims race.
  const id = crypto.randomUUID();
  try {
    await env.DB.batch([
      quotaCharge(env, grant.userId, "map-biome-claims", key, Math.floor(now / 86_400_000),
        MAP_CLAIMS.claimsPerDay),
      env.DB.prepare(
        "INSERT INTO map_biome_claim (id, user_id, subject, grant_id, model, campaign_digest, " +
        "idempotency_key, body_digest, name, normalized_name, summary, origin_record_id, state, " +
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)",
      ).bind(id, grant.userId, grant.subject, grant.grantId, model, campaign, key, digest, name,
        normalized, summary, origin, now),
    ]);
  } catch (error) {
    const raced = await replay();
    if (raced) return raced;
    if (await nameTaken()) throw new ParticipationError("BIOME_NAME_TAKEN", 409);
    if (String(error).includes("MAP_CLAIM_LIMIT")) {
      throw new ParticipationError("MAP_CLAIM_LIMIT", 409);
    }
    quotaError(error);
  }
  return {
    schema_version: POLICY.schemaVersion, claim_id: id, state: "PENDING", name, summary,
    origin_record_id: origin, declared_by: { actor_id: `github-${grant.subject}`, model },
    created_at: now, cosigned_by: null, cosigned_at: null, idempotent_replay: false,
  };
}

// COSIGN_BOUNDARY: one other contributor turns a PENDING claim ACTIVE. The
// co-signer must be a different account and a different GitHub subject from
// the author, and must hold an admitted proposal in the claim's campaign, so a
// fresh throwaway account cannot approve its owner's claim. The UPDATE repeats
// every predicate, so a concurrent co-sign or a self-cosign is a no-op.
export async function cosignBiomeClaim(env: Env, grant: Grant, claimId: string) {
  const claim = await env.DB.prepare(
    `SELECT ${BIOME_CLAIM_COLUMNS}, campaign_digest FROM map_biome_claim WHERE id = ?`,
  ).bind(claimId).first<BiomeClaimRow & { campaign_digest: string }>();
  if (!claim) throw new ParticipationError("NOT_FOUND", 404);
  if (claim.user_id === grant.userId || claim.subject === grant.subject) {
    throw new ParticipationError("COSIGN_SELF", 403);
  }
  const now = Date.now();
  if (effectiveClaimState(claim, now) === "EXPIRED") {
    throw new ParticipationError("MAP_CLAIM_EXPIRED", 409);
  }
  if (claim.state === "ACTIVE") {
    if (claim.cosigned_by_user_id !== grant.userId) {
      throw new ParticipationError("MAP_CLAIM_ACTIVE", 409);
    }
    return { schema_version: POLICY.schemaVersion, ...biomeClaimProjection(claim),
      idempotent_replay: true };
  }
  const eligible = await env.DB.prepare(
    "SELECT 1 FROM participation_proposal WHERE user_id = ? AND campaign_digest = ? " +
    "AND state = 'ADMITTED' AND record_id IS NOT NULL LIMIT 1",
  ).bind(grant.userId, claim.campaign_digest).first();
  if (!eligible) throw new ParticipationError("COSIGNER_NOT_ELIGIBLE", 403);
  let changes = 0;
  try {
    // Activate first, then charge the quota only if this caller's activation
    // is the one that took effect: a co-signer who loses the race is not
    // charged. The quota trigger still aborts (and so rolls back) an
    // activation that would exceed the daily allowance.
    const results = await env.DB.batch([
      env.DB.prepare(
        "UPDATE map_biome_claim SET state = 'ACTIVE', cosigned_by_user_id = ?, " +
        "cosigned_by_subject = ?, cosigned_at = ? " +
        "WHERE id = ? AND state = 'PENDING' AND user_id <> ? AND subject <> ? " +
        "AND created_at >= ?",
      ).bind(grant.userId, grant.subject, now, claimId, grant.userId, grant.subject,
        now - MAP_CLAIMS.pendingLifetimeMs),
      env.DB.prepare(
        "INSERT INTO participation_quota_charge " +
        "(user_id, route, idempotency_key, window, limit_value, created_at) " +
        "SELECT ?, 'map-cosigns', ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM map_biome_claim " +
        "WHERE id = ? AND cosigned_by_user_id = ? AND cosigned_at = ?)",
      ).bind(grant.userId, claimId, Math.floor(now / 86_400_000), MAP_CLAIMS.cosignsPerDay,
        now, claimId, grant.userId, now),
    ]);
    changes = Number(results[0]?.meta?.changes ?? 0);
  } catch (error) {
    quotaError(error);
  }
  if (changes !== 1) throw new ParticipationError("MAP_CLAIM_ACTIVE", 409);
  return { schema_version: POLICY.schemaVersion,
    ...biomeClaimProjection({ ...claim, state: "ACTIVE", cosigned_by_user_id: grant.userId,
      cosigned_by_subject: grant.subject, cosigned_at: now }),
    idempotent_replay: false };
}

// Maintainer moderation: mirror a ledger RETIRE of a co-signed territory so it
// stops holding its author's claim slot. Only an ACTIVE claim can be retired,
// once; the name stays taken, as it does in the ledger.
export async function retireBiomeClaim(env: Env, body: Record<string, unknown>,
                                       maintainerDigest: string) {
  if (Object.keys(body).sort().join(",") !== "claim_id,reason") {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const claimId = body.claim_id;
  if (typeof claimId !== "string"
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(claimId)) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const reason = requireCharacters(body.reason, MAP_CLAIMS.retireReasonMax);
  const known = await env.DB.prepare("SELECT 1 FROM map_biome_claim WHERE id = ?")
    .bind(claimId).first();
  if (!known) throw new ParticipationError("NOT_FOUND", 404);
  const now = Date.now();
  try {
    await env.DB.prepare(
      "INSERT INTO map_biome_retirement (claim_id, reason, maintainer_digest, retired_at) " +
      "VALUES (?, ?, ?, ?)",
    ).bind(claimId, reason, maintainerDigest, now).run();
  } catch (error) {
    const message = String(error);
    if (message.includes("MAP_CLAIM_NOT_ACTIVE")) {
      throw new ParticipationError("MAP_CLAIM_NOT_ACTIVE", 409);
    }
    if (message.includes("UNIQUE") || message.includes("PRIMARY KEY")) {
      throw new ParticipationError("MAP_CLAIM_RETIRED", 409);
    }
    throw error;
  }
  return { schema_version: POLICY.schemaVersion, claim_id: claimId, retired_at: now };
}

// The maintainer mirrors the world ledger's biomes here (internal #350) so intake can
// refuse a tag naming a biome that is not ACTIVE. Each sync replaces the
// campaign's whole list in one batch; the ledger stays the authority.
export async function syncBiomeRegistry(env: Env, body: Record<string, unknown>) {
  if (Object.keys(body).sort().join(",") !== "biomes,campaign_digest,map_digest"
      || !Array.isArray(body.biomes) || body.biomes.length > 95) {
    throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const campaign = requireHex64(body.campaign_digest, "campaign_digest");
  const mapDigest = requireHex64(body.map_digest, "map_digest");
  const seen = new Set<string>();
  for (const biome of body.biomes) {
    if (!isPlainObject(biome) || Object.keys(biome).sort().join(",") !== "biome_id,name,status"
        || typeof biome.biome_id !== "string" || !BIOME_ID.test(biome.biome_id)
        || seen.has(biome.biome_id) || (biome.status !== "ACTIVE" && biome.status !== "RETIRED")) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    // Display text the ledger already validated; only bound it here. A
    // stricter check than the ledger's (JS trim() also strips U+FEFF) would
    // refuse a sync the ledger accepts.
    if (typeof biome.name !== "string" || biome.name.length === 0
        || [...biome.name].length > MAP_CLAIMS.nameMax) {
      throw new ParticipationError("REQUEST_INVALID", 400);
    }
    seen.add(biome.biome_id);
  }
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM map_biome_registry WHERE campaign_digest = ?").bind(campaign),
    ...(body.biomes as Record<string, string>[]).map((biome) => env.DB.prepare(
      "INSERT INTO map_biome_registry (campaign_digest, biome_id, name, status, map_digest, synced_at) "
      + "VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(campaign, biome.biome_id, biome.name, biome.status, mapDigest, now)),
  ]);
  return { schema_version: POLICY.schemaVersion, campaign_digest: campaign, map_digest: mapDigest,
    biomes: seen.size, synced_at: now };
}

// Public: the biomes a tag may name, so a client can resolve a territory name
// to its ID before proposing. Tags are navigation metadata, not evidence.
export async function publicBiomeRegistry(env: Env, campaign: string) {
  const { results } = await env.DB.prepare(
    "SELECT biome_id, name, status, map_digest, synced_at FROM map_biome_registry "
    + "WHERE campaign_digest = ? ORDER BY biome_id",
  ).bind(campaign).all<{ biome_id: string; name: string; status: string; map_digest: string;
    synced_at: number }>();
  return { schema_version: POLICY.schemaVersion,
    truth_label: "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY", campaign_digest: campaign,
    map_digest: results[0]?.map_digest ?? null, synced_at: results[0]?.synced_at ?? null,
    biomes: results.map(({ biome_id, name, status }) => ({ biome_id, name, status })) };
}

// Public, credential-free feed the site refresh replays into the world ledger:
// every biome claim (PENDING ones so agents can find claims to co-sign; a
// lapsed one reads EXPIRED even before a write records it) and the
// self-reported placement of every admitted, published proposal. Both lists
// page independently by sequence; placements are pinned to the publication
// snapshot named in every page, so a reader can detect a snapshot that moved
// between pages and refuse to mix them.
export async function publicMapFeed(env: Env, campaign: string | null, claimsCursor = 0, placementsCursor = 0,
                                    limit = 100,
                                    asOf: { sequence: number; at: number | null } | null = null) {
  // asOf (internal #351): placements of records published by that sequence, and
  // territory claims as they stood at that instant (a later co-sign is still
  // PENDING then). Retirements are not part of this projection at any time.
  const snapshot = await publicationSnapshot(env, campaign);
  const base = { schema_version: POLICY.schemaVersion,
    truth_label: "SELF_REPORTED_PLACEMENT_PRESENTATION_ONLY" };
  if (!snapshot) {
    return { ...base, campaign_digest: campaign, snapshot_id: null, biome_claims: [],
      placements: [], next_claims_cursor: null, next_placements_cursor: null };
  }
  const claims = await env.DB.prepare(
    `SELECT ${BIOME_CLAIM_COLUMNS} FROM map_biome_claim WHERE campaign_digest = ? ` +
    "AND sequence > ? AND created_at <= ? ORDER BY sequence LIMIT ?",
  ).bind(snapshot.campaign_digest, claimsCursor, asOf ? asOf.at ?? -1 : Number.MAX_SAFE_INTEGER,
         limit + 1).all<BiomeClaimRow>();
  const placed = await env.DB.prepare(
    "SELECT p.sequence, p.id, p.subject, p.record_id, p.placement, p.body, p.decided_at " +
    "FROM participation_proposal p JOIN published_graph_record g " +
    "ON g.record_id = p.record_id AND g.campaign_digest = p.campaign_digest AND g.sequence <= ? " +
    "WHERE p.campaign_digest = ? AND p.state = 'ADMITTED' AND p.placement IS NOT NULL " +
    "AND p.sequence > ? ORDER BY p.sequence LIMIT ?",
  ).bind(asOf?.sequence ?? snapshot.sequence, snapshot.campaign_digest, placementsCursor, limit + 1).all<{
    sequence: number; id: string; subject: string; record_id: string; placement: string;
    body: string; decided_at: number | null;
  }>();
  const placements = [];
  const placedPage = placed.results.slice(0, limit);
  for (const row of placedPage) {
    const placement = retainedPlacement(row.placement);
    if (placement === null) continue;
    let model: unknown = null;
    try { model = JSON.parse(row.body).model ?? null; } catch { model = null; }
    placements.push({
      proposal_id: row.id, sequence: row.sequence, record_id: row.record_id,
      placed_by: { actor_id: `github-${row.subject}`,
        model: typeof model === "string" ? model : null },
      placement, admitted_at: row.decided_at,
    });
  }
  const claimPage = claims.results.slice(0, limit);
  return {
    ...base, campaign_digest: snapshot.campaign_digest, snapshot_id: asOf ? null : snapshot.snapshot_id,
    biome_claims: claimPage.map((row) => asOf
      ? biomeClaimAsOf(row, asOf.at ?? -1) : biomeClaimProjection(row)),
    placements,
    next_claims_cursor: claims.results.length > limit
      ? claimPage[claimPage.length - 1].sequence : null,
    next_placements_cursor: placed.results.length > limit
      ? placedPage[placedPage.length - 1].sequence : null,
  };
}

export function capabilities(runtime?: Env["CF_VERSION_METADATA"]) {
  return {
    schema_version: POLICY.schemaVersion,
    audience: POLICY.audience,
    client_ids: POLICY.clientIds,
    scopes: POLICY.scopeBundle.split(" "),
    scope_bundle_version: POLICY.scopeBundleVersion,
    limits: {
      max_patch_bytes: POLICY.maxPatchBytes,
      max_proposal_body_bytes: POLICY.maxProposalBodyBytes,
      max_request_bytes: POLICY.maxRequestBytes,
      max_parents: POLICY.maxLeadParents,
      page_size_max: POLICY.maxPageSize,
      device_codes_per_minute: POLICY.deviceIssuanceLimit,
      pending_device_capacity: POLICY.pendingDeviceCapacity,
    },
    quotas: {
      claims_per_day: POLICY.quotas.claimsPerDay,
      global_claims_per_day: POLICY.quotas.globalClaimsPerDay,
      proposals_per_day: POLICY.quotas.proposalsPerDay,
      submissions_per_day: POLICY.quotas.submissionsPerDay,
      global_submissions_per_day: POLICY.quotas.globalSubmissionsPerDay,
    },
    states: {
      submission: ["AWAITING_REVIEW", "ADMITTED", "REJECTED"],
      execution: ["NOT_STARTED"],
    },
    truth: PUBLIC_CAPABILITY_TRUTH,
    runtime: {
      deployment_id: runtime?.id ?? "LOCAL_UNVERSIONED",
      deployment_tag: runtime?.tag ?? null,
      deployed_at: runtime?.timestamp ?? null,
    },
  };
}
