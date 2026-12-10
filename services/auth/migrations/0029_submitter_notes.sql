-- 0029: the submitter's note on a submission (#347).
--
-- `remote submit --note` stores at most 800 characters of self-reported text
-- describing the approach. It becomes the published EXPERIMENT's
-- submitter_note and stays apart from the evaluator's finding. A null note
-- is the default, so every earlier row keeps its meaning.

ALTER TABLE participation_submission ADD COLUMN submitter_note TEXT
  CHECK(submitter_note IS NULL OR length(submitter_note) BETWEEN 1 AND 800);
