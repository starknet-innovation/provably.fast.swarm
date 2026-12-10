-- 0056: register the Falcon-512 research graph (falcon.provably.fast).
--
-- The graph-only campaign campaigns/falcon-512-gas-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator campaign: its gas results come from the Falcon lane
-- (falcon_job), not from the whole-proof queue. It takes claims, proposals and publications and
-- is not the default. The graph-only admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('ff87b1fbd5e92855d62d096838493e70146e415d0f249f26e4586216e24f0f4e', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
