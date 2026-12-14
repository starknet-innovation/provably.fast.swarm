-- A whole-proof job that failed on our side goes back in the queue with its event.
--
-- INFRASTRUCTURE_FAILED is never the patch's fault: a lost lease, a runner or dispatcher fault.
-- On 2026-10-08 five such jobs were requeued by hand after their participant had been told to
-- resubmit. The frontier autopilot now requeues these jobs itself, and this trigger records the
-- event in the same statement, with the sequence the claim expects (state_version), so a
-- requeue can never leave the event log behind the job.
CREATE TRIGGER internal_proof_requeue_event
AFTER UPDATE OF state ON internal_proof_job
WHEN OLD.state = 'INFRASTRUCTURE_FAILED' AND NEW.state = 'QUEUED_FOR_CHECK'
BEGIN
  INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at)
  VALUES (NEW.id, NEW.state_version, 'QUEUED_FOR_CHECK', NULL, 'INFRASTRUCTURE_REQUEUED',
          NEW.updated_at);
END;
