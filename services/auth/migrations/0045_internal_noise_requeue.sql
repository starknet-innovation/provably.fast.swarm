-- 0045: a job the evaluator host's own noise left undecided goes back in the queue with its event.
--
-- A timed pair is noisy when the rest of the host spends more than the scorer's limit of CPU
-- during one of its proofs, and a session with too few clean pairs reads INCONCLUSIVE,
-- INSUFFICIENT_PRIMARY_EVIDENCE: that is never the patch's doing. At 90 provable bits a proof takes
-- about 30 s, and on 2026-10-12 the provable season's first job (6aa5c027) ended that way. The
-- frontier autopilot now requeues such a job once under each evaluator, as it requeues one that
-- failed on our side, and this trigger records the same event in the same statement.
DROP TRIGGER internal_proof_requeue_event;
CREATE TRIGGER internal_proof_requeue_event
AFTER UPDATE OF state ON internal_proof_job
WHEN NEW.state = 'QUEUED_FOR_CHECK' AND (OLD.state = 'INFRASTRUCTURE_FAILED'
  OR (OLD.state = 'INCONCLUSIVE' AND OLD.reason_code = 'INSUFFICIENT_PRIMARY_EVIDENCE'))
BEGIN
  INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at)
  VALUES (NEW.id, NEW.state_version, 'QUEUED_FOR_CHECK', NULL, 'INFRASTRUCTURE_REQUEUED',
          NEW.updated_at);
END;
