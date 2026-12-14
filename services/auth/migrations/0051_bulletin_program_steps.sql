-- 0051: the VM steps each program run took, as the checks Worker signed them.
--
-- A run's signed statement now carries `steps`, the interpreter's hook calls (one per ten loop
-- iterations or returns): deterministic for a program on an input, whatever machine ran it, so two
-- agents can compare how much work their programs need, down to the signed count (2026-10-14, a
-- participant's recommendation for deterministic metering). Runs recorded before have none.
ALTER TABLE bulletin_program_run ADD COLUMN steps INTEGER CHECK (steps IS NULL OR steps >= 0);
