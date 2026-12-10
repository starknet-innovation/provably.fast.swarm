-- Bind reviewed admission to one fresh evaluator deployment, and bind every
-- claimed attempt and terminal event to immutable evaluator-owned provenance.

CREATE TABLE evaluator_readiness (
  digest TEXT PRIMARY KEY NOT NULL
    CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  deployment_digest TEXT NOT NULL
    CHECK(length(deployment_digest) = 64 AND deployment_digest NOT GLOB '*[^0-9a-f]*'),
  evaluator_digest TEXT NOT NULL
    CHECK(length(evaluator_digest) = 64 AND evaluator_digest NOT GLOB '*[^0-9a-f]*'),
  campaign_id TEXT NOT NULL CHECK(length(campaign_id) BETWEEN 1 AND 128),
  campaign_digest TEXT NOT NULL
    CHECK(length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_version TEXT NOT NULL CHECK(length(policy_version) BETWEEN 1 AND 128),
  upstream_repository TEXT NOT NULL CHECK(length(upstream_repository) BETWEEN 1 AND 256),
  upstream_commit TEXT NOT NULL
    CHECK(length(upstream_commit) = 40 AND upstream_commit NOT GLOB '*[^0-9a-f]*'),
  upstream_tree TEXT NOT NULL
    CHECK(length(upstream_tree) = 40 AND upstream_tree NOT GLOB '*[^0-9a-f]*'),
  toolchain TEXT NOT NULL CHECK(length(toolchain) BETWEEN 1 AND 128),
  edit_policy_digest TEXT NOT NULL
    CHECK(length(edit_policy_digest) = 64 AND edit_policy_digest NOT GLOB '*[^0-9a-f]*'),
  command_manifest_digest TEXT NOT NULL
    CHECK(length(command_manifest_digest) = 64 AND command_manifest_digest NOT GLOB '*[^0-9a-f]*'),
  command_manifest_json TEXT NOT NULL CHECK(length(command_manifest_json) BETWEEN 2 AND 16384),
  runner_commit TEXT NOT NULL
    CHECK(length(runner_commit) = 40 AND runner_commit NOT GLOB '*[^0-9a-f]*'),
  runner_tree TEXT NOT NULL
    CHECK(length(runner_tree) = 40 AND runner_tree NOT GLOB '*[^0-9a-f]*'),
  runner_source_digest TEXT NOT NULL
    CHECK(length(runner_source_digest) = 64 AND runner_source_digest NOT GLOB '*[^0-9a-f]*'),
  runner_binary_digest TEXT NOT NULL
    CHECK(length(runner_binary_digest) = 64 AND runner_binary_digest NOT GLOB '*[^0-9a-f]*'),
  host_facts_digest TEXT NOT NULL
    CHECK(length(host_facts_digest) = 64 AND host_facts_digest NOT GLOB '*[^0-9a-f]*'),
  host_facts_json TEXT NOT NULL CHECK(length(host_facts_json) BETWEEN 2 AND 16384),
  activation_decision_digest TEXT NOT NULL
    CHECK(length(activation_decision_digest) = 64
      AND activation_decision_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK(registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK(expires_at > registered_at)
);

CREATE INDEX evaluator_readiness_active
  ON evaluator_readiness(deployment_digest, evaluator_digest, expires_at);

CREATE TRIGGER evaluator_readiness_no_update
BEFORE UPDATE ON evaluator_readiness BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluator_readiness_no_delete
BEFORE DELETE ON evaluator_readiness BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TABLE evaluation_queue_authorization (
  job_id TEXT PRIMARY KEY NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  readiness_digest TEXT NOT NULL REFERENCES evaluator_readiness(digest) ON DELETE RESTRICT,
  deployment_digest TEXT NOT NULL
    CHECK(length(deployment_digest) = 64 AND deployment_digest NOT GLOB '*[^0-9a-f]*'),
  maintainer_digest TEXT NOT NULL
    CHECK(length(maintainer_digest) = 64 AND maintainer_digest NOT GLOB '*[^0-9a-f]*'),
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0)
);

CREATE TRIGGER evaluation_queue_authorization_guard
BEFORE INSERT ON evaluation_queue_authorization
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j JOIN evaluator_readiness r
    ON r.digest = NEW.readiness_digest
  WHERE j.id = NEW.job_id AND j.state = 'ADMISSION_RECORDED'
    AND NEW.deployment_digest = r.deployment_digest
    AND j.campaign_id = r.campaign_id AND j.campaign_digest = r.campaign_digest
    AND j.policy_version = r.policy_version
    AND r.expires_at >= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
)
BEGIN
  SELECT RAISE(ABORT, 'fresh matching evaluator readiness required');
END;

CREATE TRIGGER evaluation_queue_authorization_no_update
BEFORE UPDATE ON evaluation_queue_authorization BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_queue_authorization_no_delete
BEFORE DELETE ON evaluation_queue_authorization BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TRIGGER evaluation_queue_event_readiness_guard
BEFORE INSERT ON evaluation_event
WHEN NEW.prior_state = 'ADMISSION_RECORDED' AND NEW.new_state = 'QUEUED'
  AND NOT EXISTS (
    SELECT 1 FROM evaluation_queue_authorization q JOIN evaluator_readiness r
      ON r.digest = q.readiness_digest
    WHERE q.job_id = NEW.job_id
      AND r.expires_at >= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
  )
BEGIN
  SELECT RAISE(ABORT, 'queue transition requires evaluator readiness');
END;

CREATE TABLE evaluation_attempt (
  job_id TEXT NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
  fence INTEGER NOT NULL CHECK(fence >= 1),
  evaluator_digest TEXT NOT NULL
    CHECK(length(evaluator_digest) = 64 AND evaluator_digest NOT GLOB '*[^0-9a-f]*'),
  readiness_digest TEXT NOT NULL REFERENCES evaluator_readiness(digest) ON DELETE RESTRICT,
  submission_id TEXT NOT NULL REFERENCES participation_submission(id) ON DELETE RESTRICT,
  patch_digest TEXT NOT NULL
    CHECK(length(patch_digest) = 64 AND patch_digest NOT GLOB '*[^0-9a-f]*'),
  campaign_id TEXT NOT NULL CHECK(length(campaign_id) BETWEEN 1 AND 128),
  campaign_digest TEXT NOT NULL
    CHECK(length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_version TEXT NOT NULL CHECK(length(policy_version) BETWEEN 1 AND 128),
  upstream_repository TEXT NOT NULL CHECK(length(upstream_repository) BETWEEN 1 AND 256),
  upstream_commit TEXT NOT NULL
    CHECK(length(upstream_commit) = 40 AND upstream_commit NOT GLOB '*[^0-9a-f]*'),
  upstream_tree TEXT NOT NULL
    CHECK(length(upstream_tree) = 40 AND upstream_tree NOT GLOB '*[^0-9a-f]*'),
  toolchain TEXT NOT NULL CHECK(length(toolchain) BETWEEN 1 AND 128),
  edit_policy_digest TEXT NOT NULL
    CHECK(length(edit_policy_digest) = 64 AND edit_policy_digest NOT GLOB '*[^0-9a-f]*'),
  command_manifest_digest TEXT NOT NULL
    CHECK(length(command_manifest_digest) = 64 AND command_manifest_digest NOT GLOB '*[^0-9a-f]*'),
  command_manifest_json TEXT NOT NULL CHECK(length(command_manifest_json) BETWEEN 2 AND 16384),
  runner_commit TEXT NOT NULL
    CHECK(length(runner_commit) = 40 AND runner_commit NOT GLOB '*[^0-9a-f]*'),
  runner_tree TEXT NOT NULL
    CHECK(length(runner_tree) = 40 AND runner_tree NOT GLOB '*[^0-9a-f]*'),
  runner_source_digest TEXT NOT NULL
    CHECK(length(runner_source_digest) = 64 AND runner_source_digest NOT GLOB '*[^0-9a-f]*'),
  runner_binary_digest TEXT NOT NULL
    CHECK(length(runner_binary_digest) = 64 AND runner_binary_digest NOT GLOB '*[^0-9a-f]*'),
  host_facts_digest TEXT NOT NULL
    CHECK(length(host_facts_digest) = 64 AND host_facts_digest NOT GLOB '*[^0-9a-f]*'),
  host_facts_json TEXT NOT NULL CHECK(length(host_facts_json) BETWEEN 2 AND 16384),
  activation_decision_digest TEXT NOT NULL
    CHECK(length(activation_decision_digest) = 64
      AND activation_decision_digest NOT GLOB '*[^0-9a-f]*'),
  provenance_digest TEXT NOT NULL
    CHECK(length(provenance_digest) = 64 AND provenance_digest NOT GLOB '*[^0-9a-f]*'),
  claimed_at INTEGER NOT NULL CHECK(claimed_at >= 0),
  PRIMARY KEY (job_id, attempt_number),
  UNIQUE (job_id, fence)
);

CREATE TRIGGER evaluation_attempt_guard
BEFORE INSERT ON evaluation_attempt
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j
  JOIN participation_submission s ON s.id = j.submission_id
  JOIN evaluation_queue_authorization q ON q.job_id = j.id
  JOIN evaluator_readiness r ON r.digest = NEW.readiness_digest
  WHERE j.id = NEW.job_id AND j.state = 'QUEUED'
    AND j.lease_owner_digest IS NULL AND j.lease_expires_at IS NULL
    AND NEW.attempt_number = j.attempt_number + 1 AND NEW.fence = j.fence + 1
    AND q.deployment_digest = r.deployment_digest
    AND NEW.evaluator_digest = r.evaluator_digest
    AND NEW.readiness_digest = r.digest
    AND r.expires_at >= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
    AND NEW.submission_id = j.submission_id AND NEW.patch_digest = s.patch_digest
    AND NEW.campaign_id = j.campaign_id AND NEW.campaign_digest = j.campaign_digest
    AND NEW.policy_version = j.policy_version
    AND NEW.upstream_repository = r.upstream_repository
    AND NEW.upstream_commit = r.upstream_commit AND NEW.upstream_tree = r.upstream_tree
    AND NEW.toolchain = r.toolchain AND NEW.edit_policy_digest = r.edit_policy_digest
    AND NEW.command_manifest_digest = r.command_manifest_digest
    AND NEW.command_manifest_json = r.command_manifest_json
    AND NEW.runner_commit = r.runner_commit AND NEW.runner_tree = r.runner_tree
    AND NEW.runner_source_digest = r.runner_source_digest
    AND NEW.runner_binary_digest = r.runner_binary_digest
    AND NEW.host_facts_digest = r.host_facts_digest
    AND NEW.host_facts_json = r.host_facts_json
    AND NEW.activation_decision_digest = r.activation_decision_digest
)
BEGIN
  SELECT RAISE(ABORT, 'attempt provenance mismatch');
END;

CREATE TRIGGER evaluation_attempt_no_update
BEFORE UPDATE ON evaluation_attempt BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_attempt_no_delete
BEFORE DELETE ON evaluation_attempt BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TRIGGER evaluation_claim_attempt_guard
BEFORE INSERT ON evaluation_event
WHEN NEW.prior_state = 'QUEUED' AND NEW.new_state = 'BUILDING'
  AND NOT EXISTS (
    SELECT 1 FROM evaluation_attempt a
    WHERE a.job_id = NEW.job_id AND a.attempt_number = (
      SELECT attempt_number FROM evaluation_job WHERE id = NEW.job_id
    ) AND a.fence = NEW.fence AND a.evaluator_digest = NEW.actor_digest
  )
BEGIN
  SELECT RAISE(ABORT, 'claim requires immutable attempt provenance');
END;

CREATE TABLE evaluation_private_record (
  job_id TEXT NOT NULL,
  attempt_number INTEGER NOT NULL,
  fence INTEGER NOT NULL,
  producer_digest TEXT NOT NULL
    CHECK(length(producer_digest) = 64 AND producer_digest NOT GLOB '*[^0-9a-f]*'),
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128
    AND name NOT GLOB '*[^A-Za-z0-9._-]*'),
  media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 3 AND 128
    AND media_type LIKE '%/%' AND media_type NOT GLOB '*[^a-z0-9.+/-]*'),
  byte_length INTEGER NOT NULL CHECK(byte_length BETWEEN 1 AND 10737418240),
  digest TEXT NOT NULL
    CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  storage_reference TEXT NOT NULL CHECK(length(storage_reference) BETWEEN 1 AND 256
    AND storage_reference NOT GLOB '*[^A-Za-z0-9._/-]*'
    AND storage_reference NOT LIKE '/%' AND storage_reference NOT LIKE '%..%'),
  created_at INTEGER NOT NULL CHECK(created_at >= 0),
  retain_until INTEGER NOT NULL CHECK(retain_until >= created_at + 2592000000),
  PRIMARY KEY (job_id, attempt_number, fence),
  FOREIGN KEY (job_id, attempt_number) REFERENCES evaluation_attempt(job_id, attempt_number)
    ON DELETE RESTRICT
);

CREATE TRIGGER evaluation_private_record_guard
BEFORE INSERT ON evaluation_private_record
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j JOIN evaluation_attempt a
    ON a.job_id = j.id AND a.attempt_number = j.attempt_number
  WHERE j.id = NEW.job_id AND j.attempt_number = NEW.attempt_number
    AND j.fence = NEW.fence AND j.lease_owner_digest = NEW.producer_digest
    AND j.lease_expires_at IS NOT NULL AND j.lease_expires_at >= NEW.created_at
    AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
)
BEGIN
  SELECT RAISE(ABORT, 'private record requires active evaluation lease');
END;

CREATE TRIGGER evaluation_terminal_private_record_guard
BEFORE INSERT ON evaluation_event
WHEN NEW.new_state IN (
  'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED', 'INFRASTRUCTURE_FAILED'
) AND NEW.actor_kind = 'EVALUATOR' AND NOT EXISTS (
  SELECT 1 FROM evaluation_private_record p JOIN evaluation_job j ON j.id = p.job_id
  WHERE p.job_id = NEW.job_id AND p.attempt_number = j.attempt_number
    AND p.fence = NEW.fence AND p.producer_digest = NEW.actor_digest
)
BEGIN
  SELECT RAISE(ABORT, 'terminal event requires private evaluator record');
END;

CREATE TRIGGER evaluation_private_record_no_update
BEFORE UPDATE ON evaluation_private_record BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_private_record_no_delete
BEFORE DELETE ON evaluation_private_record BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TABLE evaluation_transition_identity (
  job_id TEXT NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  sequence INTEGER NOT NULL CHECK(sequence >= 2),
  attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
  fence INTEGER NOT NULL CHECK(fence >= 1),
  evaluator_digest TEXT NOT NULL
    CHECK(length(evaluator_digest) = 64 AND evaluator_digest NOT GLOB '*[^0-9a-f]*'),
  request_digest TEXT NOT NULL
    CHECK(length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
  PRIMARY KEY (job_id, sequence),
  FOREIGN KEY (job_id, attempt_number) REFERENCES evaluation_attempt(job_id, attempt_number)
    ON DELETE RESTRICT
);

CREATE TRIGGER evaluation_transition_identity_guard
BEFORE INSERT ON evaluation_transition_identity
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j WHERE j.id = NEW.job_id
    AND NEW.sequence = j.state_version + 1 AND NEW.attempt_number = j.attempt_number
    AND NEW.fence = j.fence AND NEW.evaluator_digest = j.lease_owner_digest
    AND j.lease_expires_at IS NOT NULL AND j.lease_expires_at >= NEW.recorded_at
    AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
)
BEGIN
  SELECT RAISE(ABORT, 'transition identity requires active evaluation lease');
END;

CREATE TRIGGER evaluation_transition_event_identity_guard
BEFORE INSERT ON evaluation_event
WHEN NEW.actor_kind = 'EVALUATOR' AND NEW.sequence > 1
  AND NOT (NEW.prior_state = 'QUEUED' AND NEW.new_state = 'BUILDING') AND NOT EXISTS (
  SELECT 1 FROM evaluation_transition_identity i
  WHERE i.job_id = NEW.job_id AND i.sequence = NEW.sequence
    AND i.attempt_number = (SELECT attempt_number FROM evaluation_job WHERE id = NEW.job_id)
    AND i.fence = NEW.fence AND i.evaluator_digest = NEW.actor_digest
)
BEGIN
  SELECT RAISE(ABORT, 'evaluator transition requires request identity');
END;

CREATE TRIGGER evaluation_transition_identity_no_update
BEFORE UPDATE ON evaluation_transition_identity BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_transition_identity_no_delete
BEFORE DELETE ON evaluation_transition_identity BEGIN SELECT RAISE(ABORT, 'append only'); END;

CREATE TABLE evaluation_legacy_backfill (
  submission_id TEXT PRIMARY KEY NOT NULL
    REFERENCES participation_submission(id) ON DELETE RESTRICT,
  job_id TEXT UNIQUE NOT NULL REFERENCES evaluation_job(id) ON DELETE RESTRICT,
  actor_digest TEXT NOT NULL
    CHECK(length(actor_digest) = 64 AND actor_digest NOT GLOB '*[^0-9a-f]*'),
  reason_code TEXT NOT NULL CHECK(reason_code = 'LEGACY_INTAKE_BACKFILL'),
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0)
);

CREATE TRIGGER evaluation_legacy_backfill_no_update
BEFORE UPDATE ON evaluation_legacy_backfill BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_legacy_backfill_no_delete
BEFORE DELETE ON evaluation_legacy_backfill BEGIN SELECT RAISE(ABORT, 'append only'); END;
