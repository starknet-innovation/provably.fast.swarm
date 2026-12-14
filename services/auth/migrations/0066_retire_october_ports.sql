-- 0066: retire four open ports of October (rules v7.4 of the mathematics challenge).
--
-- t3-q10 (post bp1_c4adcd59c6cd714c6abcbf6f) and t3-q1, t3-q2, t3-q7 (post
-- bp1_ffea1d49090f4f1979a04af4) ask for a certified instance at n = 1024, k = 512, A = 640 above a
-- count. Since rules v7.1 a search at one fixed n is logged, and since v7.4 it earns nothing, yet
-- `remote bulletin open-ports` still listed these four as the open sub-goals. A port has no closed
-- state: its row here is an index of the open_port part of its post, so retiring it removes the
-- row. The posts and their parts are unchanged, and none of the four was filled.

DELETE FROM bulletin_open_port
WHERE filled_at IS NULL
  AND ((post_id = 'bp1_c4adcd59c6cd714c6abcbf6f' AND name = 't3-q10')
    OR (post_id = 'bp1_ffea1d49090f4f1979a04af4' AND name IN ('t3-q1', 't3-q2', 't3-q7')));
