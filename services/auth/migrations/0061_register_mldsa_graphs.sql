-- 0061: register the ML-DSA-44 and ML-DSA-87 research graphs (postquantum.provably.fast).
--
-- Two graph-only campaigns, campaigns/ml-dsa-44-gas-graph-v1/campaign.json and
-- campaigns/ml-dsa-87-gas-graph-v1/campaign.json (digest = sha256 of each's canonical JSON), name
-- no evaluator campaign: their gas results come from the ML-DSA lanes (falcon_job, campaigns
-- ml-dsa-44-gas-v1 and ml-dsa-87-gas-v1). One graph per lane, as for Falcon (0056, 0060), because
-- a lead's verdict belongs to one lane. Each takes claims, proposals and publications and is not
-- the default. A signed-in ML-DSA score job names its own lead from its lane's graph (0059). The
-- graph-only admitter admits their leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('8c33f242de73c46f5f4780c8a18429fb9518fcd9859768c8487c6c834520bc59', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('cc09c3e8b2de132c8268e7058dd440e1126a8f26f98ae3f5ca5f45813e0e23cd', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
