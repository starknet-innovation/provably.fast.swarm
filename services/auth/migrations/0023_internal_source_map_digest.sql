-- Existing rows, if any, have no trusted source-map identity and cannot be
-- claimed under a real contract. The internal lane remains inactive here.
ALTER TABLE internal_proof_readiness ADD COLUMN source_map_digest TEXT NOT NULL
  DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
  CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*');
ALTER TABLE internal_proof_job ADD COLUMN source_map_digest TEXT NOT NULL
  DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
  CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*');

DROP TRIGGER internal_proof_intake_ready;
CREATE TRIGGER internal_proof_intake_ready
BEFORE INSERT ON internal_proof_job
WHEN NOT EXISTS (
  SELECT 1 FROM internal_proof_readiness r WHERE r.id = 1
    AND r.campaign_digest = NEW.campaign_digest
    AND r.policy_digest = NEW.policy_digest
    AND r.source_map_digest = NEW.source_map_digest
    AND r.scorer_digest = NEW.scorer_digest
    AND r.registered_at <= NEW.created_at AND r.expires_at > NEW.created_at
)
BEGIN SELECT RAISE(ABORT, 'internal proof evaluator not ready'); END;
