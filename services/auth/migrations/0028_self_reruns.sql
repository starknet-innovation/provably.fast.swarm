-- 0028: an author may re-run their own submission once (#345 follow-up).
--
-- Replaces 0024's guard. A same-person re-run is published as a REPRODUCTION
-- naming the experiment's own contributor, which the research graph derives
-- as a re-measurement: shown in the feed, no reproduction credit, never
-- independent for FINALIST_HANDOFF (RESEARCH_GRAPH_V2.md). What changes:
--   * the requester may be the subject's author (0024's D7 is lifted);
--   * the author gets one re-run of their own, outside the two slots kept for
--     other requesters, so an author can never exhaust them (D3);
-- Unchanged: the subject and retained-bytes binding, one re-run in progress
-- at a time per subject, and the immutable link.

DROP TRIGGER participation_submission_rerun_guard;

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
  SELECT RAISE(ABORT, 'rerun own limit reached')
  WHERE EXISTS (
    SELECT 1 FROM participation_submission t
    JOIN participation_submission r ON r.rerun_of_submission_id = t.id AND r.user_id = t.user_id
    WHERE t.id = NEW.rerun_of_submission_id AND t.user_id = NEW.user_id
  );
  SELECT RAISE(ABORT, 'rerun limit reached')
  WHERE NOT EXISTS (
    SELECT 1 FROM participation_submission t
    WHERE t.id = NEW.rerun_of_submission_id AND t.user_id = NEW.user_id
  ) AND (SELECT COUNT(*) FROM participation_submission r
         JOIN participation_submission t ON t.id = r.rerun_of_submission_id
         WHERE r.rerun_of_submission_id = NEW.rerun_of_submission_id
           AND r.user_id <> t.user_id) >= 2;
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
