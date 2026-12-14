// Whole-proof seasons (research/discovery/pvfast_lab/internal_frontier.py SEASONS): one campaign
// of whole-proof jobs each, with its own published frontier history and objective. The memory
// season scores peak memory with a time guard; the provable-security seasons (internal issue #629, at 90
// and then 100 provable bits) and the mainnet season (StarkWare's own settings, step three) score
// time with a memory ceiling. A contract belongs to the season whose history names its frontier.
import frontierHistory from "../../../research/discovery/site/data/frontier-history.json" with { type: "json" };
import provableHistory from "../../../research/discovery/site/data/frontier-history-provable.json" with { type: "json" };
import provable100History from "../../../research/discovery/site/data/frontier-history-provable-100.json" with { type: "json" };
import mainnetHistory from "../../../research/discovery/site/data/frontier-history-mainnet.json" with { type: "json" };

export type Objective = "memory" | "time";
export type HistoryEntry = { commit: string; patch_sha256: string | null; campaign_digest: string | null };
export type Season = { campaignId: string; objective: Objective; frontiers: readonly HistoryEntry[] };

export const SEASONS: readonly Season[] = [
  { campaignId: "stwo-privacy-whole-proof-internal-v1", objective: "memory", frontiers: frontierHistory.frontiers },
  { campaignId: "stwo-privacy-provable-whole-proof-v1", objective: "time", frontiers: provableHistory.frontiers },
  { campaignId: "stwo-privacy-provable-100-whole-proof-v1", objective: "time", frontiers: provable100History.frontiers },
  { campaignId: "stwo-privacy-mainnet-whole-proof-v1", objective: "time", frontiers: mainnetHistory.frontiers },
];

export function seasonOf(campaignDigest: string): Season | null {
  return SEASONS.find((season) => season.frontiers.some((entry) => entry.campaign_digest === campaignDigest))
    ?? null;
}

export function contractObjective(campaignDigest: string): Objective | null {
  return seasonOf(campaignDigest)?.objective ?? null;
}
