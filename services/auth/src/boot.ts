// What a research page reads at boot that comes in pages: the bulletin's event log and thread
// list, and the contribution feed. The page walked them one request per page, about thirty on the
// shared board, and showed nothing until the last arrived; under load a read that missed its
// deadline sent the walk one page at a time, and stwo.provably.fast took a minute to appear.
// One answer now holds every page those walks read, each with the cursor it was read at, so the
// client validates and ends them as before and reads live only a page the answer lacks.
import type { Env } from "./auth.ts";
import * as bulletin from "./bulletin.ts";
import { publicFeed, withConsentedLogins, type PageCache } from "./feed.ts";
import { ParticipationError } from "./participation.ts";

// The walks' own page sizes and caps (site/v2.js: loadEvents, loadThreads, loadFeed).
const EVENTS = { size: 100, pages: 40 };
const THREADS = { size: 50, pages: 20 };
const FEED = { size: 100, pages: 10 };
const KEYS = new Set(["topic", "campaign_digest"]);

type Scope = { topic: string | null; campaign: string | null };
type FeedPage = Awaited<ReturnType<typeof publicFeed>>;
export type Boot = Awaited<ReturnType<typeof bootPages>>;

// A topic site's walks name its topic; the shared board's walk the default listing. The feed is the
// site's own graph when it has one.
export function bootScope(params: URLSearchParams): Scope {
  for (const key of params.keys()) {
    if (!KEYS.has(key) || params.getAll(key).length !== 1) throw new ParticipationError("REQUEST_INVALID", 400);
  }
  const topic = params.get("topic");
  const campaign = params.get("campaign_digest");
  if (topic !== null && !bulletin.THREAD_TOPICS.includes(topic)) throw new ParticipationError("REQUEST_INVALID", 400);
  if (campaign !== null && !/^[0-9a-f]{64}$/.test(campaign)) throw new ParticipationError("REQUEST_INVALID", 400);
  return { topic, campaign };
}

// The feed's cursor is fc1.<boundary>.<last sequence>, and a page whose records all show steps 100
// sequences down, so the pages after the first are read together on that guess, as the client's
// walk guessed them; a cursor the guess misses is read in turn. Read one by one, a cold build from a
// colo far from D1 took about nine seconds.
export async function feedWalk(read: (cursor: string | null) => Promise<FeedPage>, pages: number) {
  const first = await read(null);
  const guessed = new Map<string, Promise<FeedPage>>();
  const head = /^fc1\.(\d+)\.(\d+)$/.exec(first.next_cursor ?? "");
  for (let k = 0; head && k < pages - 1 && Number(head[2]) - FEED.size * k >= 1; k += 1) {
    const cursor = `fc1.${head[1]}.${Number(head[2]) - FEED.size * k}`;
    const page = read(cursor);
    page.catch(() => {});
    guessed.set(cursor, page);
  }
  const out: { at: string | null; page: FeedPage }[] = [{ at: null, page: first }];
  for (let at = first.next_cursor; at !== null && out.length < pages; at = out[out.length - 1].page.next_cursor) {
    out.push({ at, page: await (guessed.get(at) ?? read(at)) });
  }
  return out;
}

// The feed's logins are left out: they are added to each answer (withBootLogins), so a withdrawn
// public profile leaves it as fast as it leaves /feed.
const withoutLogins: PageCache = async () => [] as never;

export async function bootPages(env: Env, { topic, campaign }: Scope, feedPages: PageCache) {
  const feedQuery = (cursor: string | null) => new URLSearchParams({
    limit: String(FEED.size), ...(campaign ? { campaign_digest: campaign } : {}), ...(cursor ? { cursor } : {}) });
  // A part that cannot be read is null, and the client reads it live, as each walk failed alone before.
  const part = <T>(read: Promise<T>) => read.catch(() => null);
  const [events, threads, feed] = await Promise.all([
    part(bulletin.bootEventPages(env, topic, EVENTS.size, EVENTS.pages)),
    part(bulletin.listThreadPages(env, topic, THREADS.size, THREADS.pages)),
    part(feedWalk((cursor) => publicFeed(env, feedQuery(cursor), feedPages, withoutLogins), FEED.pages)),
  ]);
  // recent_events: a log longer than the walk, as its newest window (bulletin.bootEventPages);
  // events is then null.
  return { schema_version: 1, built_at: Date.now(), events: events?.events ?? null, recent_events: events?.recent ?? null, threads, feed };
}

export async function withBootLogins(env: Env, boot: Boot, cachedLogins: PageCache, scope: Scope) {
  const items = (boot.feed ?? []).flatMap(({ page }) => page.items);
  await withConsentedLogins(env, items, cachedLogins, `boot-logins/${scope.topic ?? "-"}/${scope.campaign ?? "-"}/${boot.built_at}`);
  return boot;
}
