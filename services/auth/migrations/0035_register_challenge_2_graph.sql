-- 0035: register the Challenge 2 research graph (#461 step 4).
--
-- The graph-only campaign campaigns/stwo-privacy-whole-proof-graph-v1/campaign.json
-- (digest = sha256 of its canonical JSON) may now take claims, proposals and
-- publications. It is not the default: reads without campaign_digest keep
-- serving Challenge 1. The active internal contract names the same digest as its
-- leadCampaign, so signed-in whole-proof submissions test Challenge 2 leads.

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
