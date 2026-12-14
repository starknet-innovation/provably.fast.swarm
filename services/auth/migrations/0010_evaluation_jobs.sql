-- Durable reviewed-fast-path evaluation control plane. Participant intake is
-- open; execution begins only after an explicit maintainer admission. Jobs and
-- events never grant promotion authority.

CREATE TABLE evaluation_job (
  id TEXT PRIMARY KEY NOT NULL,
  submission_id TEXT UNIQUE NOT NULL
    REFERENCES participation_submission(id) ON DELETE RESTRICT,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  campaign_id TEXT NOT NULL CHECK(length(campaign_id) BETWEEN 1 AND 128),
  campaign_digest TEXT NOT NULL
    CHECK(length(campaign_digest) = 64
      AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_version TEXT NOT NULL CHECK(length(policy_version) BETWEEN 1 AND 128),
  state TEXT NOT NULL CHECK(state IN (
    'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', 'REVIEW_REJECTED',
    'QUEUED', 'BUILDING', 'CHECKING',
    'MEASURING', 'REPRODUCING', 'RESEARCH_CANDIDATE',
    'VALID_NOT_FASTER', 'REJECTED', 'INFRASTRUCTURE_FAILED'
  )),
  state_version INTEGER NOT NULL CHECK(state_version >= 1),
  priority_class TEXT NOT NULL CHECK(priority_class IN ('STANDARD')),
  attempt_number INTEGER NOT NULL CHECK(attempt_number >= 0),
  lease_owner_digest TEXT CHECK(lease_owner_digest IS NULL OR
    (length(lease_owner_digest) = 64
      AND lease_owner_digest NOT GLOB '*[^0-9a-f]*')),
  fence INTEGER NOT NULL CHECK(fence >= 0),
  lease_expires_at INTEGER CHECK(lease_expires_at IS NULL OR lease_expires_at >= 0),
  deadline_at INTEGER NOT NULL CHECK(deadline_at >= 0),
  next_retry_at INTEGER CHECK(next_retry_at IS NULL OR next_retry_at >= 0),
  retry_count INTEGER NOT NULL CHECK(retry_count >= 0),
  max_retries INTEGER NOT NULL CHECK(max_retries >= 0),
  terminal_reason_code TEXT CHECK(terminal_reason_code IS NULL OR
    (length(terminal_reason_code) BETWEEN 3 AND 64
      AND terminal_reason_code NOT GLOB '*[^A-Z0-9_]*')),
  result_digest TEXT CHECK(result_digest IS NULL OR
    (length(result_digest) = 64 AND result_digest NOT GLOB '*[^0-9a-f]*')),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  updated_at INTEGER NOT NULL CHECK(updated_at >= created_at),
  CHECK ((lease_owner_digest IS NULL) = (lease_expires_at IS NULL)),
  CHECK (state NOT IN (
    'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REVIEW_REJECTED', 'REJECTED',
    'INFRASTRUCTURE_FAILED'
  ) OR (lease_owner_digest IS NULL AND lease_expires_at IS NULL
        AND next_retry_at IS NULL AND terminal_reason_code IS NOT NULL))
);

CREATE TRIGGER evaluation_job_initial_state_guard
BEFORE INSERT ON evaluation_job
WHEN NEW.state != 'MANUAL_REVIEW_REQUIRED' OR NEW.state_version != 1
  OR NEW.priority_class != 'STANDARD' OR NEW.attempt_number != 0
  OR NEW.lease_owner_digest IS NOT NULL OR NEW.lease_expires_at IS NOT NULL
  OR NEW.fence != 0 OR NEW.next_retry_at IS NOT NULL OR NEW.retry_count != 0
  OR NEW.max_retries != 2 OR NEW.terminal_reason_code IS NOT NULL
  OR NEW.result_digest IS NOT NULL OR NEW.updated_at != NEW.created_at
  OR NEW.deadline_at != NEW.created_at + 86400000
BEGIN
  SELECT RAISE(ABORT, 'invalid initial evaluation job');
END;

CREATE INDEX evaluation_job_poll
  ON evaluation_job(state, next_retry_at, created_at);
CREATE INDEX evaluation_job_recovery
  ON evaluation_job(lease_expires_at, state);
CREATE INDEX evaluation_job_owner
  ON evaluation_job(user_id, state, created_at);

CREATE TABLE evaluation_event (
  job_id TEXT NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  sequence INTEGER NOT NULL CHECK(sequence >= 1),
  prior_state TEXT CHECK(prior_state IS NULL OR prior_state IN (
    'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', 'REVIEW_REJECTED',
    'QUEUED', 'BUILDING', 'CHECKING',
    'MEASURING', 'REPRODUCING', 'RESEARCH_CANDIDATE',
    'VALID_NOT_FASTER', 'REJECTED', 'INFRASTRUCTURE_FAILED'
  )),
  new_state TEXT NOT NULL CHECK(new_state IN (
    'MANUAL_REVIEW_REQUIRED', 'ADMISSION_RECORDED', 'REVIEW_REJECTED',
    'QUEUED', 'BUILDING', 'CHECKING',
    'MEASURING', 'REPRODUCING', 'RESEARCH_CANDIDATE',
    'VALID_NOT_FASTER', 'REJECTED', 'INFRASTRUCTURE_FAILED'
  )),
  actor_kind TEXT NOT NULL
    CHECK(actor_kind IN ('INTAKE', 'MAINTAINER', 'EVALUATOR', 'RECOVERY')),
  actor_digest TEXT NOT NULL
    CHECK(length(actor_digest) = 64 AND actor_digest NOT GLOB '*[^0-9a-f]*'),
  fence INTEGER NOT NULL CHECK(fence >= 0),
  reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 3 AND 64
    AND reason_code NOT GLOB '*[^A-Z0-9_]*'),
  retryable INTEGER NOT NULL CHECK(retryable IN (0, 1)),
  input_digest TEXT NOT NULL
    CHECK(length(input_digest) = 64 AND input_digest NOT GLOB '*[^0-9a-f]*'),
  output_digest TEXT CHECK(output_digest IS NULL OR
    (length(output_digest) = 64 AND output_digest NOT GLOB '*[^0-9a-f]*')),
  signature_reference TEXT CHECK(signature_reference IS NULL OR
    length(signature_reference) BETWEEN 1 AND 256),
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
  PRIMARY KEY (job_id, sequence)
);

CREATE INDEX evaluation_event_order
  ON evaluation_event(job_id, sequence);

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
      AND NEW.fence >= j.fence AND NEW.recorded_at >= j.updated_at
      AND (NEW.new_state NOT IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER')
        OR (NEW.output_digest IS NOT NULL AND EXISTS (
          SELECT 1 FROM evaluation_artifact a
          WHERE a.job_id = j.id AND a.attempt_number = j.attempt_number
            AND a.fence = NEW.fence AND a.digest = NEW.output_digest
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
        OR (j.state = 'QUEUED'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state = 'BUILDING')
            OR (NEW.actor_kind = 'RECOVERY'
              AND NEW.new_state = 'INFRASTRUCTURE_FAILED')))
        OR (j.state = 'BUILDING'
          AND ((NEW.actor_kind = 'EVALUATOR'
            AND NEW.new_state IN ('CHECKING', 'REJECTED'))
            OR (NEW.actor_kind = 'RECOVERY'
              AND NEW.new_state = 'INFRASTRUCTURE_FAILED')))
        OR (j.state = 'CHECKING'
          AND ((NEW.actor_kind = 'EVALUATOR'
            AND NEW.new_state IN ('MEASURING', 'REJECTED'))
            OR (NEW.actor_kind = 'RECOVERY'
              AND NEW.new_state = 'INFRASTRUCTURE_FAILED')))
        OR (j.state = 'MEASURING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'REPRODUCING', 'VALID_NOT_FASTER', 'REJECTED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state = 'INFRASTRUCTURE_FAILED')))
        OR (j.state = 'REPRODUCING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state = 'INFRASTRUCTURE_FAILED')))
      ))
  )
)
BEGIN
  SELECT RAISE(ABORT, 'invalid evaluation transition');
END;

CREATE TRIGGER evaluation_global_capacity_guard
BEFORE UPDATE OF state ON evaluation_job
WHEN NEW.state = 'ADMISSION_RECORDED' AND OLD.state != 'ADMISSION_RECORDED'
  AND (SELECT COUNT(*) FROM evaluation_job WHERE state IN (
    'ADMISSION_RECORDED', 'QUEUED', 'BUILDING', 'CHECKING',
    'MEASURING', 'REPRODUCING'
  )) >= 20
BEGIN
  SELECT RAISE(ABORT, 'evaluation global capacity exceeded');
END;

CREATE TRIGGER evaluation_owner_capacity_guard
BEFORE UPDATE OF state ON evaluation_job
WHEN NEW.state = 'ADMISSION_RECORDED' AND OLD.state != 'ADMISSION_RECORDED'
  AND (SELECT COUNT(*) FROM evaluation_job
    WHERE user_id = NEW.user_id AND state IN (
      'ADMISSION_RECORDED', 'QUEUED', 'BUILDING', 'CHECKING',
      'MEASURING', 'REPRODUCING'
    )) >= 2
BEGIN
  SELECT RAISE(ABORT, 'evaluation owner capacity exceeded');
END;

CREATE TRIGGER evaluation_job_transition_guard
BEFORE UPDATE OF state, state_version, fence, deadline_at,
  terminal_reason_code, result_digest, updated_at ON evaluation_job
WHEN (OLD.state != NEW.state OR OLD.state_version != NEW.state_version
  OR OLD.fence != NEW.fence OR OLD.deadline_at != NEW.deadline_at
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
      WHEN e.new_state IN (
        'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REVIEW_REJECTED', 'REJECTED',
        'INFRASTRUCTURE_FAILED'
      ) THEN e.reason_code ELSE NULL
    END
    AND NEW.result_digest IS CASE
      WHEN e.new_state IN (
        'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REVIEW_REJECTED', 'REJECTED',
        'INFRASTRUCTURE_FAILED'
      ) THEN e.output_digest ELSE NULL
    END
)
BEGIN
  SELECT RAISE(ABORT, 'evaluation event required');
END;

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
    terminal_reason_code = CASE
      WHEN NEW.new_state IN (
        'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REVIEW_REJECTED', 'REJECTED',
        'INFRASTRUCTURE_FAILED'
      ) THEN NEW.reason_code ELSE NULL
    END,
    result_digest = CASE
      WHEN NEW.new_state IN (
        'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REVIEW_REJECTED', 'REJECTED',
        'INFRASTRUCTURE_FAILED'
      ) THEN NEW.output_digest ELSE NULL
    END,
    updated_at = NEW.recorded_at
  WHERE id = NEW.job_id;
END;

CREATE TRIGGER evaluation_job_identity_immutable
BEFORE UPDATE OF id, submission_id, user_id, campaign_id, campaign_digest,
  policy_version, priority_class, max_retries, created_at ON evaluation_job
BEGIN
  SELECT RAISE(ABORT, 'immutable evaluation identity');
END;

CREATE TRIGGER evaluation_job_runtime_reserved
BEFORE UPDATE OF attempt_number, lease_owner_digest, lease_expires_at,
  next_retry_at, retry_count ON evaluation_job
BEGIN
  SELECT RAISE(ABORT, 'evaluation dispatcher not enabled');
END;

CREATE TRIGGER evaluation_job_no_delete
BEFORE DELETE ON evaluation_job BEGIN SELECT RAISE(ABORT, 'immutable'); END;

CREATE TABLE evaluation_artifact (
  job_id TEXT NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
  fence INTEGER NOT NULL CHECK(fence >= 1),
  producer_digest TEXT NOT NULL
    CHECK(length(producer_digest) = 64
      AND producer_digest NOT GLOB '*[^0-9a-f]*'),
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128
    AND name NOT GLOB '*[^A-Za-z0-9._-]*'),
  media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 3 AND 128
    AND media_type LIKE '%/%' AND media_type NOT GLOB '*[^a-z0-9.+/-]*'),
  byte_length INTEGER NOT NULL CHECK(byte_length BETWEEN 0 AND 10737418240),
  digest TEXT NOT NULL CHECK(length(digest) = 64
    AND digest NOT GLOB '*[^0-9a-f]*'),
  storage_class TEXT NOT NULL CHECK(storage_class IN (
    'EVALUATOR_PRIVATE', 'PUBLIC_SANITIZED'
  )),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  PRIMARY KEY (job_id, attempt_number, fence, name)
);

CREATE TRIGGER evaluation_artifact_active_lease_guard
BEFORE INSERT ON evaluation_artifact
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j
  WHERE j.id = NEW.job_id AND j.attempt_number = NEW.attempt_number
    AND j.fence = NEW.fence AND j.lease_owner_digest = NEW.producer_digest
    AND j.lease_expires_at IS NOT NULL AND j.lease_expires_at >= NEW.created_at
    AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
)
BEGIN
  SELECT RAISE(ABORT, 'artifact requires active evaluation lease');
END;

CREATE TRIGGER evaluation_event_no_update
BEFORE UPDATE ON evaluation_event BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_event_no_delete
BEFORE DELETE ON evaluation_event BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_artifact_no_update
BEFORE UPDATE ON evaluation_artifact BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_artifact_no_delete
BEFORE DELETE ON evaluation_artifact BEGIN SELECT RAISE(ABORT, 'append only'); END;
