-- 0065: register the P-256 challenge's research graph (p256.provably.fast).
--
-- The graph-only campaign campaigns/p256-gas-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator campaign: its verifiers are scored by the P-256 lane
-- (falcon_job, campaign p256-gas-v1). It takes claims, proposals and publications and is not the
-- default. The graph-only admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('56cfc20e0bf2dd0381d26242204aec39757e65a10cff950ee629b9f813cc6a2d', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
