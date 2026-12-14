-- 0040: register the mathematics research graph (#535).
--
-- The graph-only campaign campaigns/proven-mca-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator: it may take claims, proposals and publications, binds no
-- results, and is not the default, so reads without campaign_digest keep serving Challenge 1.
-- The Challenge 2 admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('ebc163d821470a01c0b6432d0553b6fe15d914ae532e391fe385ded07ba8ffa2', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
