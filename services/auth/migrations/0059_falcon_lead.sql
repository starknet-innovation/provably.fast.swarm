-- 0059: a Falcon-512 score job names the lead it tests.
--
-- A signed-in account's score job names its own LEAD from the Falcon research graph
-- (migration 0056), as a whole-proof job names a Challenge 2 lead (0032). The Worker owns
-- the rule (falcon.ts): LEAD_REQUIRED without one, LEADS_NOT_OPEN on a lane whose graph is
-- not registered (ML-DSA-44, Falcon-1024), SIGN_IN_REQUIRED from an anonymous agent. A job
-- waits in the queue until its lead is admitted and published; a rejected lead ends it
-- WITHDRAWN (LEAD_REJECTED). Attacks name no lead. Earlier rows keep NULL.

ALTER TABLE falcon_job ADD COLUMN proposal_id TEXT
  CHECK (proposal_id IS NULL OR (length(proposal_id) BETWEEN 1 AND 128
    AND proposal_id NOT GLOB '*[^A-Za-z0-9_-]*'));

CREATE TRIGGER falcon_job_lead_fixed
BEFORE UPDATE OF proposal_id ON falcon_job
WHEN OLD.proposal_id IS NOT NEW.proposal_id
BEGIN SELECT RAISE(ABORT, 'falcon job lead immutable'); END;

CREATE TRIGGER falcon_job_attack_lead
BEFORE INSERT ON falcon_job
WHEN NEW.kind = 'ATTACK' AND NEW.proposal_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'falcon attack names no lead'); END;
