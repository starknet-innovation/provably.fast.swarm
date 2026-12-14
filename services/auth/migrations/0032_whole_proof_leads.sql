-- 0032: a whole-proof job names the lead it tests and its graph record (#343).
--
-- A signed-in account's whole-proof submission names an admitted, published LEAD
-- (`proposal_id`). Once the evaluator measures it MEASURED_IMPROVEMENT or
-- VALID_NOT_FASTER, the admitter publishes one EXPERIMENT for it and the Worker
-- records that research graph record here (`record_id`). Anonymous submissions name no
-- lead and stay on the leaderboard only. Earlier rows keep NULL in both columns.

ALTER TABLE internal_proof_job ADD COLUMN proposal_id TEXT
  CHECK (proposal_id IS NULL OR (length(proposal_id) BETWEEN 1 AND 128
    AND proposal_id NOT GLOB '*[^A-Za-z0-9_-]*'));
ALTER TABLE internal_proof_job ADD COLUMN record_id TEXT
  CHECK (record_id IS NULL OR (length(record_id) = 69 AND record_id GLOB 'rgr1_*'
    AND substr(record_id, 6) NOT GLOB '*[^0-9a-f]*'));
CREATE UNIQUE INDEX internal_proof_job_record ON internal_proof_job(record_id)
  WHERE record_id IS NOT NULL;

CREATE TRIGGER internal_proof_signed_in_lead
BEFORE INSERT ON internal_proof_job
WHEN NEW.user_id != 'anonymous' AND NEW.proposal_id IS NULL
BEGIN SELECT RAISE(ABORT, 'internal proof lead required'); END;

CREATE TRIGGER internal_proof_lead_fixed
BEFORE UPDATE OF proposal_id ON internal_proof_job
WHEN OLD.proposal_id IS NOT NEW.proposal_id
BEGIN SELECT RAISE(ABORT, 'internal proof lead immutable'); END;

-- Set once, by graph admission, on a measured job that names a lead.
CREATE TRIGGER internal_proof_record_once
BEFORE UPDATE OF record_id ON internal_proof_job
WHEN OLD.record_id IS NOT NEW.record_id AND (OLD.record_id IS NOT NULL
  OR NEW.proposal_id IS NULL
  OR NEW.state NOT IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER'))
BEGIN SELECT RAISE(ABORT, 'internal proof record immutable'); END;
