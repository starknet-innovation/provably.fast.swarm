-- 0063: register the quantum arena's research graph (quantum.provably.fast).
--
-- The graph-only campaign campaigns/quantum-arena-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator campaign: its circuits are scored by the quantum lane
-- (falcon_job, campaign quantum-arena-v1). It takes claims, proposals and publications and is not
-- the default. The graph-only admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('7cfeb2614efe9cc442481a29c107328bfe6cfda00fe1bb645c3e3dc7230337be', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
