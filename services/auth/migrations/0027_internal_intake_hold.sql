-- Intake through a planned rotation.
--
-- A frontier rotation stops the evaluator for two to three and a half hours, and
-- readiness lapses 90 seconds later, so every submission in that window was refused.
-- Before stopping the service for a planned rotation, the evaluator may hold intake
-- open for its live contract, for at most four hours. A hold admits jobs and nothing
-- else: claims still need live readiness, so no job runs until the evaluator is back.
-- The evaluator's next registration ends the hold.
CREATE TABLE internal_proof_intake_hold (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_digest TEXT NOT NULL
    CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL
    CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  source_map_digest TEXT NOT NULL
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL
    CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  held_at INTEGER NOT NULL,
  held_until INTEGER NOT NULL,
  CHECK (held_until > held_at AND held_until <= held_at + 14400000)
);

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
) AND NOT EXISTS (
  SELECT 1 FROM internal_proof_intake_hold h WHERE h.id = 1
    AND h.campaign_digest = NEW.campaign_digest
    AND h.policy_digest = NEW.policy_digest
    AND h.source_map_digest = NEW.source_map_digest
    AND h.scorer_digest = NEW.scorer_digest
    AND h.held_at <= NEW.created_at AND h.held_until > NEW.created_at
)
BEGIN SELECT RAISE(ABORT, 'internal proof evaluator not ready'); END;
