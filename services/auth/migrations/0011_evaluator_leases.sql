-- Enable the dedicated evaluator principal without weakening the participant
-- or maintainer boundaries. Every runtime mutation is backed by an append-only
-- lease event, and every evaluator transition must match the current live
-- owner and monotonic fence.

CREATE TABLE evaluation_lease_event (
  job_id TEXT NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  sequence INTEGER NOT NULL CHECK(sequence >= 1),
  operation TEXT NOT NULL CHECK(operation IN ('CLAIM', 'RENEW')),
  fence INTEGER NOT NULL CHECK(fence >= 1),
  owner_digest TEXT NOT NULL
    CHECK(length(owner_digest) = 64 AND owner_digest NOT GLOB '*[^0-9a-f]*'),
  attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
  prior_expires_at INTEGER CHECK(prior_expires_at IS NULL OR prior_expires_at >= 0),
  expires_at INTEGER NOT NULL CHECK(expires_at >= 0),
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
  PRIMARY KEY (job_id, sequence)
);

CREATE TRIGGER evaluation_lease_event_guard
BEFORE INSERT ON evaluation_lease_event
WHEN NEW.sequence != COALESCE((
    SELECT MAX(sequence) + 1 FROM evaluation_lease_event WHERE job_id = NEW.job_id
  ), 1)
  OR NOT EXISTS (
    SELECT 1 FROM evaluation_job j WHERE j.id = NEW.job_id AND (
      (NEW.operation = 'CLAIM' AND j.state = 'QUEUED'
        AND j.lease_owner_digest IS NULL AND j.lease_expires_at IS NULL
        AND NEW.prior_expires_at IS NULL AND NEW.fence = j.fence + 1
        AND NEW.attempt_number = j.attempt_number + 1
        AND NEW.expires_at > NEW.recorded_at)
      OR
      (NEW.operation = 'RENEW'
        AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
        AND j.lease_owner_digest = NEW.owner_digest
        AND j.lease_expires_at = NEW.prior_expires_at
        AND j.lease_expires_at >= NEW.recorded_at AND NEW.fence = j.fence
        AND NEW.attempt_number = j.attempt_number
        AND NEW.expires_at >= j.lease_expires_at)
    )
  )
BEGIN
  SELECT RAISE(ABORT, 'invalid evaluation lease event');
END;

CREATE TRIGGER evaluation_lease_event_no_update
BEFORE UPDATE ON evaluation_lease_event BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_lease_event_no_delete
BEFORE DELETE ON evaluation_lease_event BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE UNIQUE INDEX evaluation_job_active_lease_owner
  ON evaluation_job(lease_owner_digest) WHERE lease_owner_digest IS NOT NULL;

DROP TRIGGER evaluation_job_runtime_reserved;

CREATE TRIGGER evaluation_job_runtime_guard
BEFORE UPDATE OF attempt_number, fence, lease_owner_digest, lease_expires_at,
  next_retry_at, retry_count ON evaluation_job
WHEN (OLD.attempt_number != NEW.attempt_number
  OR OLD.fence != NEW.fence
  OR OLD.lease_owner_digest IS NOT NEW.lease_owner_digest
  OR OLD.lease_expires_at IS NOT NEW.lease_expires_at
  OR OLD.next_retry_at IS NOT NEW.next_retry_at
  OR OLD.retry_count != NEW.retry_count)
  AND NOT (
    EXISTS (
      SELECT 1 FROM evaluation_lease_event e
      WHERE e.job_id = OLD.id
        AND e.sequence = (SELECT MAX(sequence) FROM evaluation_lease_event WHERE job_id = OLD.id)
        AND e.owner_digest = NEW.lease_owner_digest
        AND e.fence = NEW.fence AND e.attempt_number = NEW.attempt_number
        AND e.expires_at = NEW.lease_expires_at
        AND ((e.operation = 'CLAIM' AND OLD.state = 'QUEUED'
          AND OLD.lease_owner_digest IS NULL AND OLD.lease_expires_at IS NULL
          AND e.prior_expires_at IS NULL AND NEW.attempt_number = OLD.attempt_number + 1
          AND NEW.fence = OLD.fence + 1 AND NEW.next_retry_at IS NULL
          AND NEW.retry_count = OLD.retry_count)
        OR (e.operation = 'RENEW'
          AND OLD.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
          AND OLD.lease_owner_digest = NEW.lease_owner_digest
          AND e.prior_expires_at = OLD.lease_expires_at
          AND NEW.attempt_number = OLD.attempt_number AND NEW.fence = OLD.fence
          AND NEW.next_retry_at IS OLD.next_retry_at
          AND NEW.retry_count = OLD.retry_count))
    )
    OR EXISTS (
      SELECT 1 FROM evaluation_event e
      WHERE e.job_id = OLD.id AND e.sequence = NEW.state_version
        AND e.prior_state = OLD.state AND e.new_state = NEW.state
        AND e.fence = NEW.fence AND (
          (e.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
              'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
            AND NEW.lease_owner_digest IS NULL AND NEW.lease_expires_at IS NULL
            AND NEW.next_retry_at IS NULL AND NEW.retry_count = OLD.retry_count)
          OR (e.actor_kind = 'RECOVERY' AND e.new_state = 'QUEUED'
            AND e.retryable = 1 AND OLD.lease_expires_at < e.recorded_at
            AND NEW.fence = OLD.fence + 1
            AND NEW.lease_owner_digest IS NULL AND NEW.lease_expires_at IS NULL
            AND NEW.next_retry_at = e.recorded_at + 60000
            AND NEW.retry_count = OLD.retry_count + 1)
        )
    )
  )
BEGIN
  SELECT RAISE(ABORT, 'evaluation lease event required');
END;

DROP TRIGGER evaluation_job_transition_guard;

CREATE TRIGGER evaluation_job_transition_guard
BEFORE UPDATE OF state, state_version, deadline_at,
  terminal_reason_code, result_digest, updated_at ON evaluation_job
WHEN (OLD.state != NEW.state OR OLD.state_version != NEW.state_version
  OR OLD.deadline_at != NEW.deadline_at
  OR OLD.terminal_reason_code IS NOT NEW.terminal_reason_code
  OR OLD.result_digest IS NOT NEW.result_digest
  OR OLD.updated_at != NEW.updated_at) AND NOT EXISTS (
  SELECT 1 FROM evaluation_event e
  WHERE e.job_id = OLD.id AND e.sequence = NEW.state_version
    AND e.prior_state = OLD.state AND e.new_state = NEW.state
    AND e.fence = NEW.fence
    AND NEW.updated_at = e.recorded_at
    AND NEW.deadline_at = CASE
      WHEN e.new_state = 'QUEUED' THEN e.recorded_at + 86400000
      WHEN e.new_state IN ('BUILDING', 'CHECKING') THEN e.recorded_at + 2700000
      WHEN e.new_state IN ('MEASURING', 'REPRODUCING') THEN e.recorded_at + 5400000
      ELSE e.recorded_at
    END
    AND NEW.terminal_reason_code IS CASE
      WHEN e.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
      THEN e.reason_code ELSE NULL END
    AND NEW.result_digest IS CASE
      WHEN e.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
      THEN e.output_digest ELSE NULL END
)
BEGIN
  SELECT RAISE(ABORT, 'evaluation event required');
END;

DROP TRIGGER evaluation_event_transition_guard;

CREATE TRIGGER evaluation_event_transition_guard
BEFORE INSERT ON evaluation_event
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j
  WHERE j.id = NEW.job_id AND (
    (NEW.sequence = 1 AND NEW.prior_state IS NULL
      AND j.state_version = 1 AND j.state = 'MANUAL_REVIEW_REQUIRED'
      AND NEW.new_state = 'MANUAL_REVIEW_REQUIRED' AND j.fence = NEW.fence
      AND NEW.actor_kind = 'INTAKE' AND NEW.reason_code = 'REVIEW_REQUIRED'
      AND NEW.retryable = 0 AND NEW.output_digest IS NULL
      AND NEW.signature_reference IS NULL AND NEW.recorded_at = j.created_at)
    OR
    (NEW.sequence = j.state_version + 1 AND NEW.prior_state = j.state
      AND ((NEW.actor_kind = 'RECOVERY' AND NEW.fence = j.fence + 1)
        OR (NEW.actor_kind != 'RECOVERY' AND NEW.fence = j.fence))
      AND NEW.recorded_at >= j.updated_at
      AND (NEW.actor_kind != 'EVALUATOR' OR (
        j.lease_owner_digest = NEW.actor_digest
        AND j.lease_expires_at IS NOT NULL
        AND j.lease_expires_at >= NEW.recorded_at))
      AND (NEW.new_state NOT IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER')
        OR (NEW.output_digest IS NOT NULL AND EXISTS (
          SELECT 1 FROM evaluation_artifact a
          WHERE a.job_id = j.id AND a.attempt_number = j.attempt_number
            AND a.fence = NEW.fence AND a.digest = NEW.output_digest
            AND a.producer_digest = NEW.actor_digest
            AND a.storage_class = 'PUBLIC_SANITIZED'
        )))
      AND (NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER')
        OR (NEW.output_digest IS NULL AND NEW.signature_reference IS NULL))
      AND EXISTS (
        SELECT 1 FROM evaluation_event prior
        WHERE prior.job_id = j.id AND prior.sequence = j.state_version
          AND prior.new_state = j.state
      ) AND (
        (j.state = 'MANUAL_REVIEW_REQUIRED'
          AND NEW.actor_kind = 'MAINTAINER'
          AND NEW.new_state IN (
            'ADMISSION_RECORDED', 'REVIEW_REJECTED', 'INFRASTRUCTURE_FAILED'
          ))
        OR (j.state = 'ADMISSION_RECORDED' AND NEW.actor_kind = 'MAINTAINER'
          AND NEW.new_state = 'QUEUED' AND NEW.reason_code = 'QUEUED_AFTER_REVIEW'
          AND NEW.retryable = 0)
        OR (j.state = 'QUEUED' AND NEW.actor_kind = 'EVALUATOR'
          AND NEW.new_state = 'BUILDING' AND NEW.reason_code = 'EVALUATOR_CLAIMED'
          AND NEW.retryable = 0)
        OR (j.state = 'BUILDING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'CHECKING', 'REJECTED', 'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'CHECKING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'MEASURING', 'REJECTED', 'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'MEASURING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'REPRODUCING', 'VALID_NOT_FASTER', 'REJECTED', 'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'REPRODUCING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED',
            'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
      )
      AND (NEW.actor_kind != 'RECOVERY' OR (
        j.lease_expires_at IS NOT NULL AND j.lease_expires_at < NEW.recorded_at
        AND ((NEW.new_state = 'QUEUED' AND NEW.retryable = 1
          AND j.retry_count < j.max_retries)
          OR (NEW.new_state = 'INFRASTRUCTURE_FAILED' AND NEW.retryable = 0
            AND j.retry_count >= j.max_retries))))
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'invalid evaluation transition');
END;

DROP TRIGGER evaluation_event_apply_projection;

CREATE TRIGGER evaluation_event_apply_projection
AFTER INSERT ON evaluation_event
WHEN NEW.sequence > 1
BEGIN
  UPDATE evaluation_job SET
    state = NEW.new_state,
    state_version = NEW.sequence,
    fence = NEW.fence,
    deadline_at = CASE
      WHEN NEW.new_state = 'QUEUED' THEN NEW.recorded_at + 86400000
      WHEN NEW.new_state IN ('BUILDING', 'CHECKING') THEN NEW.recorded_at + 2700000
      WHEN NEW.new_state IN ('MEASURING', 'REPRODUCING') THEN NEW.recorded_at + 5400000
      ELSE NEW.recorded_at
    END,
    lease_owner_digest = CASE
      WHEN NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
        OR (NEW.actor_kind = 'RECOVERY' AND NEW.new_state = 'QUEUED')
      THEN NULL ELSE lease_owner_digest END,
    lease_expires_at = CASE
      WHEN NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
        OR (NEW.actor_kind = 'RECOVERY' AND NEW.new_state = 'QUEUED')
      THEN NULL ELSE lease_expires_at END,
    next_retry_at = CASE
      WHEN NEW.actor_kind = 'RECOVERY' AND NEW.new_state = 'QUEUED'
      THEN NEW.recorded_at + 60000 ELSE NULL END,
    retry_count = CASE
      WHEN NEW.actor_kind = 'RECOVERY' AND NEW.new_state = 'QUEUED'
      THEN retry_count + 1 ELSE retry_count END,
    terminal_reason_code = CASE
      WHEN NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
      THEN NEW.reason_code ELSE NULL END,
    result_digest = CASE
      WHEN NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER',
        'REVIEW_REJECTED', 'REJECTED', 'INFRASTRUCTURE_FAILED')
      THEN NEW.output_digest ELSE NULL END,
    updated_at = NEW.recorded_at
  WHERE id = NEW.job_id;
END;
