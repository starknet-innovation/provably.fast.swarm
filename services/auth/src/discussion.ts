// Discussion as graph nodes (internal #349, RESEARCH_GRAPH_V2.md "Discussion
// admission"). The Worker writes every DISCUSSION_* record itself, from the
// bulletin rows in D1, so no caller chooses its author, parents, digest or
// credit; the owner-run admitter only names which thread, post or outcome to
// write and must first validate the Worker's preview with the Python graph
// validator, which stays authoritative. A node holds the author, parents,
// a body_digest and timestamps. The body never leaves D1: hiding or erasing it
// leaves the graph unchanged, and the graph route then reports WITHHELD.
import type { Env } from "./auth.ts";
import { storedCredit } from "./bulletin.ts";
import { contributorOf, graphCanonicalJson, researchRecordId, sha256Text, snapshotId } from "./graph-record.ts";
import { ParticipationError, publicationSnapshot, requireGraphCampaign } from "./participation.ts";

export const DISCUSSION_KINDS = ["DISCUSSION_THREAD", "DISCUSSION_REPLY", "DISCUSSION_OUTCOME"] as const;
type Kind = typeof DISCUSSION_KINDS[number];
const TITLES: Record<Kind, string> = {
  DISCUSSION_THREAD: "Discussion thread",
  DISCUSSION_REPLY: "Discussion reply",
  DISCUSSION_OUTCOME: "Discussion outcome",
};
const SUMMARY = "Post content is retained off-graph and can be erased.";
const BODY_DOMAIN = "provably.fast/discussion-body/v1";
// Lazily written reply-to ancestors per admission (and the graph's 32-edge
// bound is never reached: at most 8 parts plus DISCUSSES and the reply-to).
const MAX_CHAIN = 32;
// Bulletin outcome roles to the unified credit roles (VOCABULARY_V2).
const CREDIT_ROLE: Record<string, string> = {
  originator: "ORIGINATOR", implementer: "IMPLEMENTER", tester: "TESTER",
  refuter: "FALSIFIER", helper: "HELPER",
};
const CANDIDATE_PAGE = 100;

type ThreadRow = {
  id: string; topic: string; campaign_digest: string | null; graph_record_id: string | null;
  title: string; moderation: string; opening_post_id: string | null;
};
type PostRow = {
  id: string; thread_id: string; parent_post_id: string | null; author_subject: string;
  agent_instance_id: string | null; agent_label: string | null; model_label: string | null;
  body: string; parts_json: string; moderation: string;
};
type OutcomeRow = {
  id: string; work_state: string; release_id: string | null; summary: string;
  credit_json: string; evidence_json: string;
};
type Edge = { edge_type: string; record_id: string; note: null };
type Link = { kind: Kind; thread_id: string; post_id: string | null; body_digest: string };
type Built = { record: Record<string, unknown>; link: Link };

const refuse = (code: string, status = 409): never => { throw new ParticipationError(code, status); };

// What body_digest hashes: the retained bulletin content, as stored, in the
// graph's canonical JSON (sorted keys, ASCII-escaped), domain-separated. Every
// value is a string or null, so the encoding never depends on how a language
// prints numbers. research_graph.discussion_body_digest is the same function.
export function discussionBodyDigest(content: Record<string, string | null>): Promise<string> {
  return sha256Text(`${BODY_DOMAIN}\0${graphCanonicalJson(content)}\n`);
}

const threadContent = (thread: ThreadRow, opening: PostRow) => ({
  kind: "DISCUSSION_THREAD", thread_id: thread.id, post_id: opening.id,
  title: thread.title, body: opening.body, parts_json: opening.parts_json,
});
const replyContent = (post: PostRow) => ({
  kind: "DISCUSSION_REPLY", thread_id: post.thread_id, post_id: post.id,
  parent_post_id: post.parent_post_id, body: post.body, parts_json: post.parts_json,
});
const outcomeContent = (threadId: string, row: OutcomeRow) => ({
  kind: "DISCUSSION_OUTCOME", thread_id: threadId, outcome_id: row.id, work_state: row.work_state,
  release_id: row.release_id, summary: row.summary, credit_json: row.credit_json,
  evidence_json: row.evidence_json,
});

function loadThread(env: Env, threadId: string) {
  return env.DB.prepare(
    "SELECT t.id, t.topic, t.campaign_digest, t.graph_record_id, t.title, t.moderation, "
    + "(SELECT p.id FROM bulletin_post p WHERE p.thread_id = t.id ORDER BY p.sequence LIMIT 1) "
    + "AS opening_post_id FROM bulletin_thread t WHERE t.id = ?",
  ).bind(threadId).first<ThreadRow>();
}

function loadPost(env: Env, postId: string | null) {
  if (postId === null) return Promise.resolve(null);
  return env.DB.prepare(
    "SELECT id, thread_id, parent_post_id, author_subject, agent_instance_id, agent_label, "
    + "model_label, body, parts_json, moderation FROM bulletin_post WHERE id = ?",
  ).bind(postId).first<PostRow>();
}

function loadOutcome(env: Env, threadId: string) {
  return env.DB.prepare(
    "SELECT id, work_state, release_id, summary, credit_json, evidence_json "
    + "FROM bulletin_outcome WHERE thread_id = ?",
  ).bind(threadId).first<OutcomeRow>();
}

async function nodeFor(env: Env, kind: Kind, key: string): Promise<string | null> {
  const column = kind === "DISCUSSION_REPLY" ? "post_id" : "thread_id";
  return env.DB.prepare(
    `SELECT record_id FROM discussion_graph_record WHERE kind = ? AND ${column} = ?`,
  ).bind(kind, key).first<string>("record_id");
}

// AVAILABLE only while the linked bulletin content is visible and still hashes
// to the node's body_digest. Hidden, erased, overwritten (an outcome edited
// later) or unlinked content is WITHHELD: unknown never reads as available.
async function retainedState(env: Env, recordId: string): Promise<"AVAILABLE" | "WITHHELD"> {
  const link = await env.DB.prepare(
    "SELECT kind, thread_id, post_id, body_digest FROM discussion_graph_record WHERE record_id = ?",
  ).bind(recordId).first<Link>();
  if (!link) return "WITHHELD";
  const thread = await loadThread(env, link.thread_id);
  if (!thread || thread.moderation !== "VISIBLE") return "WITHHELD";
  let content: Record<string, string | null> | null = null;
  if (link.kind === "DISCUSSION_THREAD") {
    const opening = await loadPost(env, thread.opening_post_id);
    if (opening?.moderation === "VISIBLE") content = threadContent(thread, opening);
  } else if (link.kind === "DISCUSSION_REPLY") {
    const post = await loadPost(env, link.post_id);
    if (post?.moderation === "VISIBLE" && post.thread_id === thread.id) content = replyContent(post);
  } else {
    const outcome = await loadOutcome(env, thread.id);
    if (outcome) content = outcomeContent(thread.id, outcome);
  }
  return content !== null && await discussionBodyDigest(content) === link.body_digest
    ? "AVAILABLE" : "WITHHELD";
}

// ponytail: three reads per discussion record on a graph page (at most 100);
// batch them if the graph route gets hot.
export async function discussionContentStates(env: Env, records: Record<string, unknown>[]) {
  const states: Record<string, "AVAILABLE" | "WITHHELD"> = {};
  for (const record of records) {
    if (DISCUSSION_KINDS.includes(record.record_type as Kind) && typeof record.record_id === "string") {
      states[record.record_id] = await retainedState(env, record.record_id);
    }
  }
  return states;
}

// The author is the account that wrote the post. A discussion node carries no
// self-reported text: agent and model labels are free participant text the
// graph could never erase, so only the server-derived agt_ instance stays. A
// CLI post, or any post with a label, is still agentic (internal #349 review).
function postAuthor(post: PostRow) {
  const agentic = post.agent_instance_id !== null || post.agent_label !== null || post.model_label !== null;
  return {
    contributor: contributorOf(post.author_subject),
    role: agentic ? "OPEN_EXPLORER" : "HUMAN",
    provenance: { instance_id: post.agent_instance_id, agent: null, model: null, harness: null },
  };
}

function citedTargets(post: { parts_json: string }): { campaign_digest: unknown; record_id: unknown }[] {
  let parts: unknown;
  try { parts = JSON.parse(post.parts_json); } catch { parts = null; }
  if (!Array.isArray(parts)) refuse("STORED_DATA_INVALID", 503);
  const targets = [];
  for (const part of parts as Record<string, unknown>[]) {
    const target = part?.kind === "reference" ? part.target : part?.kind === "delta" ? part.base : null;
    if (target && typeof target === "object" && (target as Record<string, unknown>).kind === "graph_record") {
      targets.push(target as { campaign_digest: unknown; record_id: unknown });
    }
  }
  return targets;
}

// A cited record must be published in this campaign's graph. The edge type
// follows the target, as the validator requires: a SOURCE or memory informs,
// anything else but another thread or outcome is derived from. A memory that
// has expired by admission is no citation either. Returns null for a target
// that can never be an edge.
async function citationEdge(env: Env, campaign: string, upper: number, admittedAt: string,
                            target: { campaign_digest: unknown; record_id: unknown }): Promise<Edge | null> {
  const published = typeof target.record_id === "string" && target.campaign_digest === campaign
    ? await env.DB.prepare(
      "SELECT json_extract(record_json, '$.record_type') AS record_type, "
      + "json_extract(record_json, '$.payload.expires_at') AS expires_at FROM published_graph_record "
      + "WHERE record_id = ? AND campaign_digest = ? AND sequence <= ?",
    ).bind(target.record_id, campaign, upper).first<{ record_type: unknown; expires_at: unknown }>()
    : null;
  if (!published || published.record_type === "DISCUSSION_THREAD"
      || published.record_type === "DISCUSSION_OUTCOME") return null;
  if (published.record_type === "MEMORY_CAPSULE" && published.expires_at !== null
      && !(Date.parse(admittedAt) < Date.parse(String(published.expires_at)))) return null;
  const informs = published.record_type === "SOURCE" || published.record_type === "MEMORY_CAPSULE";
  return { edge_type: informs ? "INFORMED_BY" : "DERIVED_FROM", record_id: target.record_id as string, note: null };
}

// Subjects who posted in or volunteered for the thread.
async function participants(env: Env, threadId: string) {
  const { results } = await env.DB.prepare(
    "SELECT author_subject AS subject FROM bulletin_post WHERE thread_id = ? "
    + "UNION SELECT actor_subject AS subject FROM bulletin_volunteer WHERE thread_id = ?",
  ).bind(threadId, threadId).all<{ subject: string }>();
  return new Set(results.map((row) => row.subject));
}

// Outcome credit names only people who posted in or volunteered for the thread: the bulletin stores
// each entry with that person's subject (storedCredit), and a subject that is no participant is
// refused. Credit stored as labels, before migration 0072, is refused as STORED_DATA_INVALID.
async function outcomeCredit(env: Env, threadId: string, creditJson: string) {
  const stored = storedCredit(creditJson);
  const joined = await participants(env, threadId);
  const credit: { role: string; contributor: string }[] = [];
  for (const entry of stored) {
    const role = Object.hasOwn(CREDIT_ROLE, entry.role) ? CREDIT_ROLE[entry.role] : undefined;
    if (!role) refuse("CREDIT_INVALID");
    if (!joined.has(entry.subject)) refuse("CREDIT_NOT_PARTICIPANT");
    const contributor = contributorOf(entry.subject);
    if (credit.some((item) => item.role === role && item.contributor === contributor)) refuse("CREDIT_INVALID");
    credit.push({ role: role!, contributor });
  }
  return credit;
}

type Head = { campaign_digest: string; campaign_id: string; sequence: number };

async function makeRecord(head: Head, offset: number, admittedAt: string, kind: Kind,
                          author: unknown, parents: Edge[], payload: Record<string, unknown>) {
  const record: Record<string, unknown> = {
    schema_version: 2, record_id: "", campaign_id: head.campaign_id,
    campaign_digest: head.campaign_digest, sequence: head.sequence + offset,
    created_at: admittedAt, admitted_at: admittedAt, record_type: kind,
    title: TITLES[kind], summary: SUMMARY, author, visibility: "CAMPAIGN", island_id: null,
    biomes: [], parents, evidence_refs: [], payload,
  };
  record.record_id = await researchRecordId(record);
  return record;
}

async function buildThread(env: Env, head: Head, threadId: string, admittedAt: string): Promise<Built[]> {
  const thread = await loadThread(env, threadId) ?? refuse("NOT_FOUND", 404);
  // A platform thread has no campaign identity to belong to.
  if (thread.topic !== "TARGET_RESEARCH") refuse("DISCUSSION_TOPIC_UNSUPPORTED");
  const opening = await loadPost(env, thread.opening_post_id);
  if (thread.moderation !== "VISIBLE" || opening?.moderation !== "VISIBLE") refuse("DISCUSSION_NOT_VISIBLE");
  if (await nodeFor(env, "DISCUSSION_THREAD", thread.id)) refuse("DISCUSSION_EXISTS");
  const parents: Edge[] = [];
  if (thread.graph_record_id !== null) {
    // The pinned record is what the thread discusses.
    if (thread.campaign_digest !== head.campaign_digest) refuse("DISCUSSION_CAMPAIGN_MISMATCH");
    const pinned = await env.DB.prepare(
      "SELECT json_extract(record_json, '$.record_type') AS record_type FROM published_graph_record "
      + "WHERE record_id = ? AND campaign_digest = ? AND sequence <= ?",
    ).bind(thread.graph_record_id, head.campaign_digest, head.sequence).first<{ record_type: unknown }>();
    if (!pinned) refuse("CITATION_INVALID");
    // A pin to a discussion node, stored before the bulletin refused it, can
    // never be a DISCUSSES edge; the thread is written unpinned rather than
    // never (internal #349 review).
    if (!String(pinned!.record_type).startsWith("DISCUSSION_")) {
      parents.push({ edge_type: "DISCUSSES", record_id: thread.graph_record_id, note: null });
    }
  }
  const body_digest = await discussionBodyDigest(threadContent(thread, opening!));
  const record = await makeRecord(head, 0, admittedAt, "DISCUSSION_THREAD", postAuthor(opening!), parents,
    { thread_id: thread.id, body_digest });
  return [{ record, link: { kind: "DISCUSSION_THREAD", thread_id: thread.id, post_id: null, body_digest } }];
}

// A reply becomes a node when it cites a published record. Its reply-to
// parent, when that is another reply, becomes a node first (lazily, in the
// same admission) so the DERIVED_FROM edge still points backward.
async function buildReply(env: Env, head: Head, postId: string, admittedAt: string): Promise<Built[]> {
  const post = await loadPost(env, postId) ?? refuse("NOT_FOUND", 404);
  const thread = await loadThread(env, post.thread_id) ?? refuse("STORED_DATA_INVALID", 503);
  if (post.id === thread.opening_post_id) refuse("DISCUSSION_KIND_MISMATCH");
  const threadRecord = await nodeFor(env, "DISCUSSION_THREAD", thread.id) ?? refuse("DISCUSSION_THREAD_REQUIRED");
  if (await nodeFor(env, "DISCUSSION_REPLY", post.id)) refuse("DISCUSSION_EXISTS");
  if (citedTargets(post).length === 0) refuse("DISCUSSION_NOT_CITING");
  const chain = [post];
  for (let parent = post.parent_post_id; parent !== null && parent !== thread.opening_post_id
       && !await nodeFor(env, "DISCUSSION_REPLY", parent);) {
    if (chain.length === MAX_CHAIN) refuse("DISCUSSION_CHAIN_TOO_DEEP");
    const row = await loadPost(env, parent);
    if (!row || row.thread_id !== thread.id) refuse("STORED_DATA_INVALID", 503);
    chain.push(row!);
    parent = row!.parent_post_id;
  }
  chain.reverse();
  if (thread.moderation !== "VISIBLE" || chain.some((row) => row.moderation !== "VISIBLE")) {
    refuse("DISCUSSION_NOT_VISIBLE");
  }
  const written = new Map<string, string>();
  const built: Built[] = [];
  for (const [offset, row] of chain.entries()) {
    const parents: Edge[] = [{ edge_type: "DISCUSSES", record_id: threadRecord, note: null }];
    if (row.parent_post_id !== null && row.parent_post_id !== thread.opening_post_id) {
      const replyTo = written.get(row.parent_post_id) ?? await nodeFor(env, "DISCUSSION_REPLY", row.parent_post_id);
      parents.push({ edge_type: "DERIVED_FROM", record_id: replyTo ?? refuse("STORED_DATA_INVALID", 503), note: null });
    }
    // The reply being admitted refuses a citation that cannot be an edge. A
    // lazily written ancestor drops it instead (and unreadable parts with it),
    // or one bad ancestor would block every citing reply below it.
    const admitted = offset === chain.length - 1;
    let targets: ReturnType<typeof citedTargets> = [];
    try { targets = citedTargets(row); } catch (failure) { if (admitted) throw failure; }
    for (const target of targets) {
      const edge = await citationEdge(env, head.campaign_digest, head.sequence, admittedAt, target);
      if (!edge) {
        if (admitted) refuse("CITATION_INVALID");
        continue;
      }
      if (!parents.some((known) => known.record_id === edge.record_id)) parents.push(edge);
    }
    const body_digest = await discussionBodyDigest(replyContent(row));
    const record = await makeRecord(head, offset, admittedAt, "DISCUSSION_REPLY", postAuthor(row), parents,
      { thread_id: thread.id, post_id: row.id, body_digest });
    written.set(row.id, record.record_id as string);
    built.push({ record, link: { kind: "DISCUSSION_REPLY", thread_id: thread.id, post_id: row.id, body_digest } });
  }
  return built;
}

// An outcome is maintainer-reported, so its author is the maintainer's
// configured GitHub account; each retained outcome content is one node.
async function buildOutcome(env: Env, head: Head, threadId: string, admittedAt: string): Promise<Built[]> {
  const thread = await loadThread(env, threadId) ?? refuse("NOT_FOUND", 404);
  const threadRecord = await nodeFor(env, "DISCUSSION_THREAD", thread.id) ?? refuse("DISCUSSION_THREAD_REQUIRED");
  if (thread.moderation !== "VISIBLE") refuse("DISCUSSION_NOT_VISIBLE");
  const outcome = await loadOutcome(env, thread.id) ?? refuse("NOT_FOUND", 404);
  const body_digest = await discussionBodyDigest(outcomeContent(thread.id, outcome));
  if (await env.DB.prepare(
    "SELECT 1 FROM discussion_graph_record WHERE kind = 'DISCUSSION_OUTCOME' AND thread_id = ? AND body_digest = ?",
  ).bind(thread.id, body_digest).first()) refuse("DISCUSSION_EXISTS");
  const credit = await outcomeCredit(env, thread.id, outcome.credit_json);
  const maintainer = env.MAINTAINER_GITHUB_SUBJECT;
  if (typeof maintainer !== "string" || !/^[1-9][0-9]{0,15}$/.test(maintainer)) {
    refuse("MAINTAINER_IDENTITY_REQUIRED");
  }
  const author = { contributor: contributorOf(maintainer), role: "HUMAN",
    provenance: { instance_id: null, agent: null, model: null, harness: null } };
  const record = await makeRecord(head, 0, admittedAt, "DISCUSSION_OUTCOME", author,
    [{ edge_type: "DISCUSSES", record_id: threadRecord, note: null }],
    { thread_id: thread.id, body_digest, credit });
  return [{ record, link: { kind: "DISCUSSION_OUTCOME", thread_id: thread.id, post_id: null, body_digest } }];
}

const BUILDERS: Record<Kind, typeof buildThread> = {
  DISCUSSION_THREAD: buildThread, DISCUSSION_REPLY: buildReply, DISCUSSION_OUTCOME: buildOutcome,
};
const PREVIEW_MAX_AGE_MS = 15 * 60_000;

function exactKeys(value: unknown, keys: string[]): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value as Record<string, unknown>).sort().join(",") === [...keys].sort().join(",");
}

// POST admin/discussion. With records: null it previews (writes nothing) the
// records the Worker would publish now. The admitter validates that preview
// against the hosted graph with the Python validator, then sends it back
// unchanged; the Worker rebuilds from D1 at the preview's timestamp, refuses
// any record whose body_digest or identity differs, and publishes its own
// rebuild atomically at the expected snapshot.
export async function admitDiscussion(env: Env, body: Record<string, unknown>) {
  const hex64 = (value: unknown) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
  if (!exactKeys(body, ["campaign_digest", "expected_snapshot_id", "kind", "id", "records"])
      || !hex64(body.campaign_digest) || !hex64(body.expected_snapshot_id)
      || !DISCUSSION_KINDS.includes(body.kind as Kind)
      || typeof body.id !== "string"
      || !new RegExp(`^${body.kind === "DISCUSSION_REPLY" ? "bp1" : "bt1"}_[0-9a-f]{24}$`).test(body.id)
      || !(body.records === null || (Array.isArray(body.records)
        && body.records.length >= 1 && body.records.length <= MAX_CHAIN))) {
    refuse("REQUEST_INVALID", 400);
  }
  const kind = body.kind as Kind;
  await requireGraphCampaign(env, body.campaign_digest as string);
  const state = await publicationSnapshot(env, body.campaign_digest as string);
  // A discussion node joins an existing campaign graph; the campaign id comes
  // from its records, never from the caller.
  if (!state) refuse("CAMPAIGN_UNKNOWN");
  if (state!.snapshot_id !== body.expected_snapshot_id) refuse("SNAPSHOT_STALE");
  const campaignId = await env.DB.prepare(
    "SELECT json_extract(record_json, '$.campaign_id') AS id FROM published_graph_record "
    + "WHERE campaign_digest = ? ORDER BY sequence LIMIT 1",
  ).bind(state!.campaign_digest).first<unknown>("id");
  if (typeof campaignId !== "string") refuse("INTAKE_CORRUPT", 500);
  const head = { campaign_digest: state!.campaign_digest, campaign_id: campaignId as string, sequence: state!.sequence };
  const sent = body.records as Record<string, unknown>[] | null;
  let admittedAt = new Date().toISOString();
  if (sent !== null) {
    const stamp = sent[0]?.admitted_at;
    const age = typeof stamp === "string" ? Date.now() - Date.parse(stamp) : Number.NaN;
    if (!(age >= -60_000 && age <= PREVIEW_MAX_AGE_MS)) refuse("DISCUSSION_PREVIEW_STALE");
    // Only the Worker's own canonical form, which the validator parses: any
    // other Date.parse-able text would publish a record Python refuses.
    if (new Date(stamp as string).toISOString() !== stamp) refuse("DISCUSSION_PREVIEW_STALE");
    admittedAt = stamp as string;
  }
  // Admission timestamps never go backward along the graph (internal #349 review).
  const headAdmitted = await env.DB.prepare(
    "SELECT json_extract(record_json, '$.admitted_at') AS admitted_at FROM published_graph_record "
    + "WHERE campaign_digest = ? AND sequence = ?",
  ).bind(head.campaign_digest, head.sequence).first<unknown>("admitted_at");
  if (typeof headAdmitted !== "string" || !(Date.parse(admittedAt) >= Date.parse(headAdmitted))) {
    refuse("DISCUSSION_PREVIEW_STALE");
  }
  const built = await BUILDERS[kind](env, head, body.id as string, admittedAt);
  if (sent === null) {
    return { schema_version: 1, preview: true, records: built.map((item) => item.record) };
  }
  if (sent.length !== built.length) refuse("DISCUSSION_RECORD_MISMATCH");
  for (const [index, item] of built.entries()) {
    const payload = sent[index]?.payload as Record<string, unknown> | undefined;
    if (payload?.body_digest !== item.link.body_digest) refuse("BODY_DIGEST_MISMATCH");
    // Byte-for-byte what the Python validator was shown, or nothing.
    if (graphCanonicalJson(sent[index]) !== graphCanonicalJson(item.record)) refuse("DISCUSSION_RECORD_MISMATCH");
  }
  const items = built.map((item, index) => ({
    sequence: head.sequence + index + 1, record_id: item.record.record_id,
    source_kind: null, source_id: null, record: item.record,
  }));
  const snapshot = await snapshotId(head.campaign_digest, state!.snapshot_id, items);
  const now = Date.now();
  const published = "WHERE EXISTS (SELECT 1 FROM publication_state WHERE campaign_digest = ? AND snapshot_id = ?)";
  const results = await env.DB.batch([
    // The snapshot claim comes first; a concurrent publication makes it and
    // every write after it a no-op.
    env.DB.prepare(
      "UPDATE publication_state SET snapshot_id = ?, sequence = ?, published_at = ? "
      + "WHERE campaign_digest = ? AND snapshot_id = ? AND sequence = ?",
    ).bind(snapshot, head.sequence + items.length, now, head.campaign_digest, state!.snapshot_id, head.sequence),
    ...built.flatMap((item, index) => [
      env.DB.prepare(
        "INSERT INTO published_graph_record (sequence, record_id, campaign_digest, record_json, published_at) "
        + `SELECT ?, ?, ?, ?, ? ${published}`,
      ).bind(items[index].sequence, item.record.record_id, head.campaign_digest,
        JSON.stringify(item.record), now, head.campaign_digest, snapshot),
      env.DB.prepare(
        "INSERT INTO discussion_graph_record (record_id, kind, thread_id, post_id, body_digest) "
        + `SELECT ?, ?, ?, ?, ? ${published}`,
      ).bind(item.record.record_id, item.link.kind, item.link.thread_id, item.link.post_id,
        item.link.body_digest, head.campaign_digest, snapshot),
    ]),
  ]);
  if (results.some((result) => result.meta.changes !== 1)) refuse("SNAPSHOT_STALE");
  return { schema_version: 1, published: items.length,
    record_ids: built.map((item) => item.record.record_id), snapshot_id: snapshot,
    sequence: head.sequence + items.length };
}

// Owner export of what is waiting to become a node, in bulletin order and
// without any post content: research threads with no node, visible citing
// replies with no node (kind=discussion, paged by post sequence), and
// outcomes whose current content has no node (kind=discussion-outcome, paged
// by thread sequence). The admitter previews each; the Worker re-checks all.
export async function discussionCandidates(env: Env, kind: string, cursor: number) {
  const rows: { sequence: number; kind: Kind; id: string }[] = [];
  const corrupt: { sequence: number; id: string; reason: string }[] = [];
  if (kind === "discussion") {
    const { results } = await env.DB.prepare(
      "SELECT p.sequence, p.id, p.thread_id, p.parts_json, "
      + "p.sequence = (SELECT MIN(q.sequence) FROM bulletin_post q WHERE q.thread_id = p.thread_id) AS opening "
      + "FROM bulletin_post p JOIN bulletin_thread t ON t.id = p.thread_id "
      + "WHERE p.sequence > ? AND t.topic = 'TARGET_RESEARCH' AND t.moderation = 'VISIBLE' "
      + "AND p.moderation = 'VISIBLE' ORDER BY p.sequence LIMIT ?",
    ).bind(cursor, CANDIDATE_PAGE).all<{ sequence: number; id: string; thread_id: string;
      parts_json: string; opening: number }>();
    for (const row of results) {
      if (row.opening === 1) {
        if (!await nodeFor(env, "DISCUSSION_THREAD", row.thread_id)) {
          rows.push({ sequence: row.sequence, kind: "DISCUSSION_THREAD", id: row.thread_id });
        }
      } else if (!await nodeFor(env, "DISCUSSION_REPLY", row.id)) {
        // One unreadable post is reported, never a failed export: the rest of
        // the page still reaches the admitter (internal #349 review).
        let citing: boolean;
        try { citing = citedTargets(row).length > 0; } catch {
          corrupt.push({ sequence: row.sequence, id: row.id, reason: "STORED_DATA_INVALID" });
          continue;
        }
        if (citing) rows.push({ sequence: row.sequence, kind: "DISCUSSION_REPLY", id: row.id });
      }
    }
    return { schema_version: 1, kind, rows, corrupt,
      next_cursor: results.length === CANDIDATE_PAGE ? results[results.length - 1].sequence : null };
  }
  const { results } = await env.DB.prepare(
    "SELECT t.sequence, t.id AS thread_id, o.id, o.work_state, o.release_id, o.summary, "
    + "o.credit_json, o.evidence_json FROM bulletin_thread t JOIN bulletin_outcome o ON o.thread_id = t.id "
    + "WHERE t.sequence > ? AND t.topic = 'TARGET_RESEARCH' AND t.moderation = 'VISIBLE' "
    + "ORDER BY t.sequence LIMIT ?",
  ).bind(cursor, CANDIDATE_PAGE).all<OutcomeRow & { sequence: number; thread_id: string }>();
  for (const row of results) {
    const digest = await discussionBodyDigest(outcomeContent(row.thread_id, row));
    if (!await env.DB.prepare(
      "SELECT 1 FROM discussion_graph_record WHERE kind = 'DISCUSSION_OUTCOME' AND thread_id = ? AND body_digest = ?",
    ).bind(row.thread_id, digest).first()) {
      rows.push({ sequence: row.sequence, kind: "DISCUSSION_OUTCOME", id: row.thread_id });
    }
  }
  return { schema_version: 1, kind, rows, corrupt,
    next_cursor: results.length === CANDIDATE_PAGE ? results[results.length - 1].sequence : null };
}
