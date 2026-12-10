// Public contribution feed and as-of boundaries (internal #351, CONTRIBUTION_FEED_V1).
//
// Invariant: every item comes from published_graph_record inside a
// publication boundary, so unadmitted submissions, AWAITING_REVIEW work and
// the internal proof queue cannot appear: they never enter that table. Island
// records and seeds under a retained REDACT are scrubbed exactly as
// research_graph.site_research_graph scrubs them, and never match a filter on
// the content they hide. A login appears only with current public_profile
// consent. Ordering is admission order, never a ranking; nothing is scored.
import type { Env } from "./auth.ts";
import { ParticipationError, publicationSnapshot, requestedGraphCampaign } from "./participation.ts";

export const FEED_LIMITS = { defaultPage: 50, maxPage: 100, combinesShown: 3 } as const;

// research_graph.CONTRIBUTION_TYPE_BY_RECORD_TYPE.
const CONTRIBUTION_TYPE: Record<string, string> = {
  HUMAN_SEED: "SEED", HUMAN_INTERVENTION: "CURATION", LEAD: "LEAD", EXPERIMENT: "EXPERIMENT",
  REPRODUCTION: "REPRODUCTION", FINALIST_HANDOFF: "CURATION", MEMORY_CAPSULE: "CURATION",
  SOURCE: "SOURCE", DISCUSSION_THREAD: "DISCUSSION", DISCUSSION_OUTCOME: "DISCUSSION",
  DISCUSSION_REPLY: "DISCUSSION",
};
const CONTRIBUTION_TYPES = new Set(Object.values(CONTRIBUTION_TYPE));
const FEED_KEYS = new Set(["type", "biome", "contributor", "since", "combines", "cites", "record", "cursor", "limit",
  "campaign_digest"]);
const RECORD_ID = /^rgr1_[0-9a-f]{64}$/;
const BIOME_ID = /^bim1_[0-9a-f]{64}$/;
const ACTOR_ID = /^[A-Za-z0-9_-]{1,128}$/;
const SEQUENCE = /^(0|[1-9][0-9]{0,14})$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
// research_graph.VISIBILITIES; anything else is corrupt storage, never public.
const VISIBILITIES = new Set(["ISLAND", "CAMPAIGN", "PUBLIC"]);
// fc1.<boundary>.<before>: the boundary pins every page to one snapshot while
// records keep arriving; before is the exclusive upper sequence of the page.
const CURSOR = /^fc1\.([1-9][0-9]{0,14})\.([1-9][0-9]{0,14})$/;

const invalid = (code = "REQUEST_INVALID") => new ParticipationError(code, 400);

// A point in the append-only ledger: a sequence, or an ISO-8601 UTC instant
// resolved to the last record published at or before it. Later than the
// ledger head (or now) is AS_OF_FUTURE; earlier than the first record is
// sequence 0, an explicit empty graph, never an error.
export async function resolveBoundary(env: Env, campaign: string | null, raw: string, head: number) {
  if (SEQUENCE.test(raw)) {
    const sequence = Number(raw);
    if (sequence > head) throw new ParticipationError("AS_OF_FUTURE", 422);
    const row = sequence === 0 ? null : await env.DB.prepare(
      "SELECT published_at FROM published_graph_record WHERE campaign_digest = ? AND sequence = ?",
    ).bind(campaign, sequence).first<{ published_at: number }>();
    return { sequence, at: row?.published_at ?? null };
  }
  const at = TIMESTAMP.test(raw) ? Date.parse(raw) : NaN;
  // Date.parse rolls 2026-02-31 over to March 3: a date it had to normalize
  // is refused, never silently read as another point in history.
  if (!Number.isFinite(at) || new Date(at).toISOString().slice(0, 19) !== raw.slice(0, 19)) throw invalid();
  if (at > Date.now()) throw new ParticipationError("AS_OF_FUTURE", 422);
  const row = await env.DB.prepare(
    "SELECT MAX(sequence) AS sequence FROM published_graph_record "
    + "WHERE campaign_digest = ? AND sequence <= ? AND published_at <= ?",
  ).bind(campaign, head, at).first<{ sequence: number | null }>();
  return { sequence: row?.sequence ?? 0, at };
}

type Edge = { edge_type: string; record_id: string; note: string | null };
type Stored = {
  record_id: string; sequence: number; admitted_at: unknown; record_type: string; title: unknown;
  visibility: unknown; author: Record<string, unknown>; biomes?: unknown; parents: Edge[];
  payload: Record<string, unknown> | null; schema_version: unknown;
};

function parseStored(row: { sequence: number; record_id: string; record_json: string }): Stored {
  let record: Stored;
  try { record = JSON.parse(row.record_json); } catch { throw new ParticipationError("STORED_DATA_INVALID", 503); }
  // Corrupt storage is unavailable, never silently dropped from a public view.
  if (!record || typeof record !== "object" || !Array.isArray(record.parents)
      || !record.parents.every((edge) => edge && typeof edge.edge_type === "string"
        && typeof edge.record_id === "string")
      || typeof record.record_type !== "string" || !record.author || typeof record.author !== "object"
      || !VISIBILITIES.has(record.visibility as string)) {
    throw new ParticipationError("STORED_DATA_INVALID", 503);
  }
  return { ...record, record_id: row.record_id, sequence: row.sequence };
}

const contributorOf = (record: Stored) =>
  String(record.author.contributor ?? record.author.actor_id ?? "");

function verdictOf(record: Stored): string | null {
  if (record.record_type === "EXPERIMENT") {
    return record.parents.find((edge) => edge.edge_type === "SUPPORTS" || edge.edge_type === "REFUTES")
      ?.edge_type ?? null;
  }
  if (record.record_type === "REPRODUCTION" && typeof record.payload?.result === "string") {
    return record.payload.result;
  }
  return null;
}

// One campaign's graph per read (internal #461): the requested or default campaign.
// Nothing is aggregated across graphs yet. cached keeps a page by the head it was read at:
// everything in it is fixed by the records published up to the head (a REDACT is one of
// them). The consented logins can change without a publication, so cachedLogins keeps
// them only briefly: the join costs a D1 round trip on every page, and a withdrawn consent
// may show for as long as /people may show it.
export type PageCache = <T>(key: string, build: () => Promise<T>) => Promise<T>;
type FeedItem = { contributor: { actor_id: string; login?: string | null } };

// Each item's contributor login when that GitHub account consents to a public profile, else null.
// The logins are looked up through `cachedLogins` under `key`, so a caller sets how long one is kept.
export async function withConsentedLogins(env: Env, items: FeedItem[], cachedLogins: PageCache, key: string) {
  const subjects = new Set(items.map((item) => /^github-([1-9][0-9]{0,15})$/.exec(item.contributor.actor_id)?.[1])
    .filter((subject): subject is string => subject !== undefined));
  if (subjects.size === 0) return;
  const shown = await cachedLogins(key, async () => (await env.DB.prepare(
    'SELECT a."accountId" AS subject, o.login FROM account a '
    + 'JOIN participant_consent c ON c.user_id = a."userId" AND c.public_profile = 1 '
    + 'JOIN github_observation o ON o.subject = a."accountId" AND o.binding_sequence = '
    + '(SELECT MAX(g.binding_sequence) FROM github_observation g WHERE g.subject = a."accountId") '
    + "WHERE a.\"providerId\" = 'github' AND a.\"accountId\" IN (SELECT value FROM json_each(?))",
  ).bind(JSON.stringify([...subjects])).all<{ subject: string; login: string }>()).results);
  const logins = new Map(shown.filter((row) => /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(row.login))
    .map((row) => [`github-${row.subject}`, row.login]));
  for (const item of items) item.contributor.login = logins.get(item.contributor.actor_id) ?? null;
}

export async function publicFeed(env: Env, params: URLSearchParams, cached: PageCache = (_key, build) => build(),
  cachedLogins: PageCache = (_key, build) => build()) {
  for (const key of params.keys()) {
    if (!FEED_KEYS.has(key) || params.getAll(key).length !== 1) throw invalid();
  }
  const campaign = await requestedGraphCampaign(env, params);
  const snapshot = await publicationSnapshot(env, campaign);
  const head = snapshot?.sequence ?? 0;
  const pageKey = `${campaign}/${head}/${snapshot?.snapshot_id ?? "none"}?${params}`;
  const { upper, items, next_cursor } = await cached(`feed/${pageKey}`, () => feedPage(env, params, campaign, head));

  await withConsentedLogins(env, items, cachedLogins, `feed-logins/${pageKey}`);

  return {
    schema_version: 1,
    contract: "CONTRIBUTION_FEED_V1",
    truth_label: "CONSENTED_PUBLIC_ACTIVITY_NOT_MERIT",
    ordering: "ADMISSION_ORDER_NEWEST_FIRST",
    campaign_digest: campaign,
    boundary_sequence: upper,
    items,
    next_cursor,
  };
}

// The page itself: every item, scrubbed and counted, inside the boundary the head and the
// cursor name. A bad query throws here, so nothing invalid is ever kept.
async function feedPage(env: Env, params: URLSearchParams, campaign: string | null, head: number) {
  const get = (key: string) => params.get(key);
  let upper = head;
  let before = head + 1;
  const cursor = get("cursor");
  if (cursor !== null) {
    const match = CURSOR.exec(cursor);
    // A cursor names a page this endpoint could have issued, or it is refused.
    if (!match || Number(match[1]) > head || Number(match[2]) > Number(match[1])) {
      throw invalid("CURSOR_INVALID");
    }
    upper = Number(match[1]);
    before = Number(match[2]);
  }
  const limitText = get("limit") ?? String(FEED_LIMITS.defaultPage);
  const limit = SEQUENCE.test(limitText) ? Number(limitText) : 0;
  if (limit < 1 || limit > FEED_LIMITS.maxPage) throw invalid();
  const type = get("type");
  const biome = get("biome");
  const contributor = get("contributor");
  const combines = get("combines");
  const cites = get("cites");
  const only = get("record");
  if ((type !== null && !CONTRIBUTION_TYPES.has(type)) || (biome !== null && !BIOME_ID.test(biome))
      || (contributor !== null && !ACTOR_ID.test(contributor))
      || (combines !== null && !RECORD_ID.test(combines)) || (cites !== null && !RECORD_ID.test(cites))
      || (only !== null && !RECORD_ID.test(only))) {
    throw invalid();
  }
  const since = get("since");
  const after = since === null ? 0 : (await resolveBoundary(env, campaign, since, upper)).sequence;

  // Redactions come from the head, never the page boundary: a cursor pinned
  // before a REDACT must not read the content it removed. Interventions are
  // few, so this read is small.
  const { results: redactions } = await env.DB.prepare(
    "SELECT json_extract(e.value, '$.record_id') AS record_id FROM published_graph_record r, "
    + "json_each(r.record_json, '$.parents') e WHERE r.campaign_digest = ? AND r.sequence <= ? "
    + "AND json_extract(r.record_json, '$.record_type') = 'HUMAN_INTERVENTION' "
    + "AND json_extract(r.record_json, '$.payload.action') = 'REDACT' "
    + "AND json_extract(e.value, '$.edge_type') = 'DERIVED_FROM'",
  ).bind(campaign, head).all<{ record_id: unknown }>();
  const redactedSeeds = new Set(redactions.map((row) => String(row.record_id)));

  // Only the page is read: the boundary, cursor and every filter run in SQL.
  // A filter on hidden content (biome, contributor) never matches an island
  // or redacted record; an unknown visibility still reaches parseStored and
  // fails the response closed.
  const visible = "json_extract(record_json, '$.visibility') IS NOT 'ISLAND' "
    + "AND record_id NOT IN (SELECT value FROM json_each(?))";
  const where = ["campaign_digest = ?", "sequence <= ?", "sequence < ?", "sequence > ?"];
  const binds: unknown[] = [campaign, upper, before, after];
  if (only !== null) { where.push("record_id = ?"); binds.push(only); }
  if (type !== null) {
    where.push("json_extract(record_json, '$.record_type') IN (SELECT value FROM json_each(?))");
    binds.push(JSON.stringify(Object.keys(CONTRIBUTION_TYPE).filter((key) => CONTRIBUTION_TYPE[key] === type)));
  }
  if (biome !== null) {
    where.push(`${visible} AND EXISTS (SELECT 1 FROM json_each(record_json, '$.biomes') WHERE value = ?)`);
    binds.push(JSON.stringify([...redactedSeeds]), biome);
  }
  if (contributor !== null) {
    where.push(`${visible} AND COALESCE(json_extract(record_json, '$.author.contributor'), `
      + "json_extract(record_json, '$.author.actor_id')) = ?");
    binds.push(JSON.stringify([...redactedSeeds]), contributor);
  }
  if (combines !== null) {
    where.push("EXISTS (SELECT 1 FROM json_each(record_json, '$.parents') "
      + "WHERE json_extract(value, '$.edge_type') = 'COMBINES' AND json_extract(value, '$.record_id') = ?)");
    binds.push(combines);
  }
  if (cites !== null) {
    // Edges are public on every record, redacted or not, as on the site.
    where.push("EXISTS (SELECT 1 FROM json_each(record_json, '$.parents') "
      + "WHERE json_extract(value, '$.record_id') = ?)");
    binds.push(cites);
  }
  const { results } = await env.DB.prepare(
    "SELECT sequence, record_id, record_json FROM published_graph_record "
    + `WHERE ${where.join(" AND ")} ORDER BY sequence DESC LIMIT ?`,
  ).bind(...binds, limit + 1).all<{ sequence: number; record_id: string; record_json: string }>();
  const page = results.map(parseStored);

  // What each experiment or re-run tests, fetched by ID: a re-run reaches its
  // lead in two hops, and edges only point backward, so this ends.
  const byId = new Map(page.map((record) => [record.record_id, record]));
  const testedBy = (record: Stored) =>
    record.parents.find((edge) => edge.edge_type === "TESTS" || edge.edge_type === "REPRODUCES");
  for (let wanted = page; wanted.length > 0;) {
    const ids = [...new Set(wanted.filter((record) => !record.parents.some((edge) => edge.edge_type === "COMBINES"))
      .map((record) => testedBy(record)?.record_id).filter((id): id is string => id !== undefined && !byId.has(id)))];
    if (ids.length === 0) break;
    const { results: targets } = await env.DB.prepare(
      "SELECT sequence, record_id, record_json FROM published_graph_record "
      + "WHERE campaign_digest = ? AND sequence <= ? AND record_id IN (SELECT value FROM json_each(?))",
    ).bind(campaign, upper, JSON.stringify(ids)).all<{ sequence: number; record_id: string; record_json: string }>();
    wanted = targets.map(parseStored);
    for (const record of wanted) byId.set(record.record_id, record);
  }
  const constituentsOf = (record: Stored): string[] => {
    const own = record.parents.filter((edge) => edge.edge_type === "COMBINES").map((edge) => edge.record_id);
    if (own.length > 0) return own;
    const tested = testedBy(record);
    const target = tested && byId.get(tested.record_id);
    return target && target.sequence < record.sequence ? constituentsOf(target) : [];
  };

  // Distinct records inside the boundary with any edge to a page item.
  // ponytail: a json_each scan in SQL; add an edge table with an index on
  // the target if it shows up in D1 read costs.
  const { results: counts } = await env.DB.prepare(
    "SELECT json_extract(e.value, '$.record_id') AS target, COUNT(DISTINCT c.record_id) AS n "
    + "FROM published_graph_record c, json_each(c.record_json, '$.parents') e "
    + "WHERE c.campaign_digest = ? AND c.sequence <= ? "
    + "AND json_extract(e.value, '$.record_id') IN (SELECT value FROM json_each(?)) GROUP BY target",
  ).bind(campaign, upper, JSON.stringify(page.map((record) => record.record_id))).all<{ target: string; n: number }>();
  const citedBy = new Map(counts.map((row) => [row.target, Number(row.n)]));

  const hidden = (record: Stored) => record.visibility === "ISLAND" || redactedSeeds.has(record.record_id);
  // research_graph.reproduction_is_independent (internal #345): a re-run counts only
  // when a different person ran it. A missing or v1 target fails closed; a
  // hidden side is null, so the feed never says who ran a private record.
  const independentOf = (record: Stored): boolean | null => {
    if (record.record_type !== "REPRODUCTION") return null;
    const reproduces = record.parents.find((edge) => edge.edge_type === "REPRODUCES");
    const target = reproduces && byId.get(reproduces.record_id);
    if (hidden(record) || (target && hidden(target))) return null;
    return target !== undefined && record.schema_version === 2 && target.schema_version === 2
      && typeof record.author.contributor === "string" && typeof target.author.contributor === "string"
      && record.author.contributor !== target.author.contributor;
  };

  const project = (record: Stored) => {
    const island = record.visibility === "ISLAND";
    const redacted = hidden(record);
    const constituents = constituentsOf(record);
    const shown = only === null ? FEED_LIMITS.combinesShown : constituents.length;
    return {
      record_id: record.record_id,
      sequence: record.sequence,
      admitted_at: record.admitted_at,
      record_type: record.record_type,
      type: CONTRIBUTION_TYPE[record.record_type] ?? null,
      title: !redacted ? record.title
        : island ? `Private ${record.record_type.split("_").map((word) => word[0] + word.slice(1).toLowerCase()).join(" ")}`
          : "Redacted Human Seed",
      redacted,
      contributor: {
        actor_id: !redacted ? contributorOf(record) : island ? "private-island" : "redacted-human-seed",
        login: null as string | null,
      },
      biomes: redacted || !Array.isArray(record.biomes) ? [] : record.biomes,
      parents: record.parents.filter((edge) => edge.edge_type !== "COMBINES").map((edge) => ({
        edge_type: edge.edge_type, record_id: edge.record_id, note: redacted ? null : edge.note ?? null,
      })),
      combines: constituents.length === 0 ? null : {
        count: constituents.length, record_ids: constituents.slice(0, shown),
        truncated: constituents.length > shown,
      },
      cited_by_count: citedBy.get(record.record_id) ?? 0,
      verdict: redacted ? null : verdictOf(record),
      independent: independentOf(record),
    };
  };
  const matches = page.map(project);
  const items = matches.slice(0, limit);
  return { upper, items, next_cursor: matches.length > limit ? `fc1.${upper}.${items[items.length - 1].sequence}` : null };
}

// The as_of query of /graph and /map, in that read's campaign: null when absent.
export async function asOfBoundary(env: Env, campaign: string | null, raw: string | null) {
  if (raw === null) return null;
  return resolveBoundary(env, campaign, raw, (await publicationSnapshot(env, campaign))?.sequence ?? 0);
}
