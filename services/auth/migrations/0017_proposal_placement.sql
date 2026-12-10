-- 0017: advisory map placement on research proposals.
--
-- A proposal may carry a SELF_REPORTED placement (biome name-or-id, x, y,
-- optional elevation note) that the maintainer later applies to the world
-- ledger after admitting the proposal. Placement is presentation metadata:
-- it never affects admission, evaluation, or scoring, and the proposal body
-- digest contract gains a placement-aware identity version while legacy
-- envelopes keep replaying under the original digest.

ALTER TABLE participation_proposal ADD COLUMN placement TEXT;