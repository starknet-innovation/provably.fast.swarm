-- Whole-proof intake no longer waits for the evaluator.
--
-- A job used to be admitted only while the evaluator's readiness, or a hold through a planned
-- rotation, named the live contract. Otherwise the submission was refused and nothing was
-- kept, and on 2026-10-07 and 2026-10-08 participants lost work that way while the evaluator
-- restarted. Intake now queues every valid submission for the Worker's live contract; the
-- evaluator claims it once it registers that contract, and claims still need live readiness.
DROP TRIGGER internal_proof_intake_ready;
