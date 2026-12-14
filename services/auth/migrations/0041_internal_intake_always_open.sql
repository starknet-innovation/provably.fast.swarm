-- Whole-proof intake accepts every valid submission, whatever the queue holds.
--
-- A job used to be refused with QUEUE_FULL once its owner had two jobs waiting (four for all
-- anonymous submitters together) or the queue held twenty. That happened only while the
-- evaluator was down or rotating, the client does not retry, and the participant's work was
-- lost. The claim already serves owners in turn (internal_proof_owner_service), so a long
-- queue stays fair without a cap. The daily limits stay, against a runaway agent.
DROP TRIGGER internal_proof_global_capacity;
DROP TRIGGER internal_proof_owner_capacity;
DROP TABLE internal_proof_intake_refusal;
