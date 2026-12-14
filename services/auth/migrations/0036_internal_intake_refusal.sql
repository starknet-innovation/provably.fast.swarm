-- Whole-proof submissions refused because the evaluator was not ready.
--
-- Intake admits a job only while the evaluator's readiness, or a hold through a planned
-- rotation, names the live contract. On 2026-10-07 and 2026-10-08 readiness kept lapsing
-- between registrations, and submissions were refused with nothing recorded, so nobody saw
-- it until participants said so. Each refusal now counts in its hour, and the frontier
-- autopilot reports any count on the tracking issue with the host's state.
CREATE TABLE internal_proof_intake_refusal (
  hour INTEGER PRIMARY KEY CHECK (hour >= 0),
  refused INTEGER NOT NULL CHECK (refused >= 1)
);
