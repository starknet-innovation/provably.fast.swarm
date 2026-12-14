// Challenges served on a site of their own: the registry's entries with a "site"
// (research/discovery/site/data/campaigns.json), copied into sites.json so this Worker builds
// on its own; research/discovery/tests/test_challenge_sites.py keeps the two equal. Every site
// runs the same page and reaches this Worker through its own (research/discovery/site-host/
// worker.js): its threads take its topic, its sign-in returns to it, its thread pages are
// rendered here for it (the x-pf-site header names the site asking), and its session cookie is
// provably.fast's own, set for the parent domain so that site's Worker can present it. A site
// that names no topic holds the shared board (TARGET_RESEARCH and PLATFORM): stwo.provably.fast,
// since the Stwo challenge left provably.fast on 2026-10-11.
import registry from "./sites.json" with { type: "json" };
import type { Env } from "./auth.ts";
import { privateResearch } from "./private-research.ts";

export interface Site {
  campaignId: string;
  origin: string;
  topic: string | null;
  title: string;
}

const HOST = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
export const SITES: readonly Site[] = (registry.sites as Array<Record<string, unknown>>)
  .filter((entry) => typeof entry.site === "string" && HOST.test(entry.site)
    && (typeof entry.topic === "string" || entry.topic === undefined)
    && typeof entry.campaign_id === "string" && typeof entry.title === "string")
  .map((entry) => ({ campaignId: entry.campaign_id as string, origin: `https://${entry.site as string}`,
    topic: (entry.topic as string | undefined) ?? null, title: entry.title as string }));
const SHARED_TOPICS = new Set(["TARGET_RESEARCH", "PLATFORM"]);

export const sitesFor = (env?: Env): readonly Site[] => {
  const config = env && privateResearch(env);
  return config ? [config.site] : SITES;
};
export const siteById = (id: string | null, env?: Env): Site | null =>
  (id === null ? null : sitesFor(env).find((site) => site.campaignId === id) ?? null);
export const siteForTopic = (topic: string, env?: Env): Site | null => sitesFor(env).find((site) => site.topic === topic)
  ?? (SHARED_TOPICS.has(topic) ? sitesFor(env).find((site) => site.topic === null) ?? null : null);
