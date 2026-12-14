-- 0042: reads without campaign_digest serve the Challenge 2 graph.
--
-- Challenge 1 (the SIMD FFT/IFFT campaign) closed on 2026-09-29, but stayed the default,
-- so a reader that named no graph saw its 62 records and none of the whole-proof work.
-- The whole-proof graph (0035) is the open challenge with an evaluator. Challenge 1 and
-- the mathematics graph (0040) stay registered and readable with ?campaign_digest=.
--
-- Two statements: a unique index allows one default, and SQLite checks it row by row.

UPDATE research_graph_campaign SET is_default = 0;
UPDATE research_graph_campaign SET is_default = 1
WHERE campaign_digest = 'b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b';
