-- 0060: register the Falcon-1024 research graph (postquantum.provably.fast, NIST level 5).
--
-- The graph-only campaign campaigns/falcon-1024-gas-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator campaign: its gas results come from the Falcon-1024 lane
-- (falcon_job, campaign falcon-1024-gas-v1). It takes claims, proposals and publications and is
-- not the default. A signed-in Falcon-1024 score job names its own lead from it (0059). The
-- graph-only admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('ab8bf14d9a83ed33567876bc8a26c71cf2142519068dd9ada8d165c16bd077f7', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
