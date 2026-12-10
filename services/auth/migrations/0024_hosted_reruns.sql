-- 0024: hosted re-runs of published experiments (#272, step 2a).
--
-- A re-run is its own submission row pointing at the subject submission whose
-- EXPERIMENT is published. It gets its own evaluation job and hosted-agent id
-- through the existing lifecycle, and is published later as a REPRODUCTION of
-- the subject's EXPERIMENT. The database, not the route, enforces what a
-- re-run may be:
--   * the subject is a published, non-re-run submission in the same campaign;
--   * the re-run carries exactly the subject's retained patch (bytes, digest,
--     size, changed paths) and no proposal link: callers never supply bytes;
--   * the requester is not the subject's author (D7);
--   * at most two re-runs per subject, and a new one only once every earlier
--     re-run's job is terminal (D3).
-- The link is immutable once written.

ALTER TABLE participation_submission ADD COLUMN rerun_of_submission_id TEXT
  REFERENCES participation_submission(id);

CREATE INDEX participation_submission_rerun
  ON participation_submission(rerun_of_submission_id)
  WHERE rerun_of_submission_id IS NOT NULL;

CREATE TRIGGER participation_submission_rerun_guard
BEFORE INSERT ON participation_submission
WHEN NEW.rerun_of_submission_id IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'rerun subject invalid')
  WHERE NEW.proposal_id IS NOT NULL OR NOT EXISTS (
    SELECT 1 FROM participation_submission t
    WHERE t.id = NEW.rerun_of_submission_id
      AND t.rerun_of_submission_id IS NULL
      AND t.state = 'ADMITTED' AND t.record_id IS NOT NULL
      AND t.campaign_digest = NEW.campaign_digest
      AND t.patch_digest = NEW.patch_digest AND t.patch_bytes = NEW.patch_bytes
      AND t.patch_size = NEW.patch_size AND t.changed_paths = NEW.changed_paths
  );
  SELECT RAISE(ABORT, 'rerun requester is the subject author')
  WHERE EXISTS (
    SELECT 1 FROM participation_submission t
    WHERE t.id = NEW.rerun_of_submission_id AND t.user_id = NEW.user_id
  );
  SELECT RAISE(ABORT, 'rerun limit reached')
  WHERE (SELECT COUNT(*) FROM participation_submission r
         WHERE r.rerun_of_submission_id = NEW.rerun_of_submission_id) >= 2;
  SELECT RAISE(ABORT, 'rerun already in progress')
  WHERE EXISTS (
    SELECT 1 FROM participation_submission r
    LEFT JOIN evaluation_job j ON j.submission_id = r.id
    WHERE r.rerun_of_submission_id = NEW.rerun_of_submission_id
      AND (j.id IS NULL OR j.state NOT IN (
        'REVIEW_REJECTED', 'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REJECTED', 'INFRASTRUCTURE_FAILED'))
  );
END;

CREATE TRIGGER participation_submission_rerun_immutable
BEFORE UPDATE OF rerun_of_submission_id ON participation_submission
WHEN OLD.rerun_of_submission_id IS NOT NEW.rerun_of_submission_id
BEGIN
  SELECT RAISE(ABORT, 'rerun link immutable');
END;
