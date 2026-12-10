-- 0033: a signed-in whole-proof job names a lead only once leads are open (#343).
--
-- 0032 required every signed-in job to name a lead. A lead must come from the graph
-- campaign the active contract names, and the contract names none until the graph is
-- repointed at this challenge, so the trigger refused every signed-in submission. The
-- Worker now owns the rule because only it knows the contract. A job without a lead
-- stays on the leaderboard only: graph admission still requires one, and the
-- immutability triggers from 0032 still apply.

DROP TRIGGER internal_proof_signed_in_lead;
