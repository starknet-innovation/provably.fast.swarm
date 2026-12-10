-- 0043: whole-proof patches up to 1.5 MiB (source policy tier 5).
--
-- A job keeps its patch in its own row, and its CHECK capped the patch at 1 MiB. D1 rows stop
-- at 2,000,000 bytes, so 1,572,864 leaves room for the rest of the row. SQLite cannot widen a
-- CHECK in place and D1 keeps foreign keys on, so, as in 0039, the job table and the two tables
-- that reference it are rebuilt together: the new children point at the new job table, the old
-- tables go from the leaves up, and the renames carry every reference over. Columns, defaults,
-- constraints, triggers and indexes are unchanged except the patch limit; every row is copied.
PRAGMA defer_foreign_keys = true;

CREATE TABLE internal_proof_job_0043 (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES participation_grant(id) ON DELETE RESTRICT,
  agent_instance_id TEXT NOT NULL,
  agent_label TEXT,
  model_label TEXT,
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL CHECK (length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  patch_digest TEXT NOT NULL CHECK (length(patch_digest) = 64 AND patch_digest NOT GLOB '*[^0-9a-f]*'),
  patch_bytes BLOB NOT NULL CHECK (length(patch_bytes) BETWEEN 1 AND 1572864),
  changed_paths TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN (
    'QUEUED_FOR_CHECK', 'RUNNING', 'MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER',
    'INCONCLUSIVE', 'REJECTED', 'INFRASTRUCTURE_FAILED'
  )),
  phase TEXT CHECK (phase IS NULL OR phase IN ('ADMISSION', 'BUILD', 'PROOF', 'VERIFY', 'MEASURE')),
  state_version INTEGER NOT NULL CHECK (state_version >= 1),
  attempt_number INTEGER NOT NULL CHECK (attempt_number >= 0 AND attempt_number <= 2),
  fence INTEGER NOT NULL CHECK (fence >= 0),
  lease_owner_digest TEXT CHECK (lease_owner_digest IS NULL OR
    (length(lease_owner_digest) = 64 AND lease_owner_digest NOT GLOB '*[^0-9a-f]*')),
  lease_expires_at INTEGER CHECK (lease_expires_at IS NULL OR lease_expires_at >= 0),
  reason_code TEXT CHECK (reason_code IS NULL OR
    (length(reason_code) BETWEEN 3 AND 64 AND reason_code NOT GLOB '*[^A-Z0-9_]*')),
  result_digest TEXT CHECK (result_digest IS NULL OR
    (length(result_digest) = 64 AND result_digest NOT GLOB '*[^0-9a-f]*')),
  result_json TEXT,
  evidence_digest TEXT CHECK (evidence_digest IS NULL OR
    (length(evidence_digest) = 64 AND evidence_digest NOT GLOB '*[^0-9a-f]*')),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
  source_map_digest TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*'),
  proposal_id TEXT
    CHECK (proposal_id IS NULL OR (length(proposal_id) BETWEEN 1 AND 128
      AND proposal_id NOT GLOB '*[^A-Za-z0-9_-]*')),
  record_id TEXT
    CHECK (record_id IS NULL OR (length(record_id) = 69 AND record_id GLOB 'rgr1_*'
      AND substr(record_id, 6) NOT GLOB '*[^0-9a-f]*')),
  UNIQUE (user_id, idempotency_key),
  CHECK ((lease_owner_digest IS NULL) = (lease_expires_at IS NULL)),
  CHECK ((state = 'RUNNING') = (lease_owner_digest IS NOT NULL)),
  CHECK ((state IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE',
                    'REJECTED', 'INFRASTRUCTURE_FAILED')) = (reason_code IS NOT NULL)),
  CHECK (state NOT IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE')
    OR (result_digest IS NOT NULL AND result_json IS NOT NULL
        AND evidence_digest IS NOT NULL))
);
INSERT INTO internal_proof_job_0043 (id, user_id, subject, grant_id, agent_instance_id,
  agent_label, model_label, idempotency_key, request_digest, campaign_digest, policy_digest,
  scorer_digest, patch_digest, patch_bytes, changed_paths, state, phase, state_version,
  attempt_number, fence, lease_owner_digest, lease_expires_at, reason_code, result_digest,
  result_json, evidence_digest, created_at, updated_at, source_map_digest, proposal_id, record_id)
  SELECT id, user_id, subject, grant_id, agent_instance_id, agent_label, model_label,
    idempotency_key, request_digest, campaign_digest, policy_digest, scorer_digest, patch_digest,
    patch_bytes, changed_paths, state, phase, state_version, attempt_number, fence,
    lease_owner_digest, lease_expires_at, reason_code, result_digest, result_json,
    evidence_digest, created_at, updated_at, source_map_digest, proposal_id, record_id
  FROM internal_proof_job ORDER BY created_at, id;

CREATE TABLE internal_proof_evidence_0043 (
  job_id TEXT NOT NULL REFERENCES internal_proof_job_0043(id) ON DELETE RESTRICT,
  fence INTEGER NOT NULL CHECK (fence >= 1),
  evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64
    AND evidence_digest NOT GLOB '*[^0-9a-f]*'),
  evidence_json TEXT NOT NULL CHECK (length(CAST(evidence_json AS BLOB)) BETWEEN 1 AND 262144),
  recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
  PRIMARY KEY (job_id, fence)
);
INSERT INTO internal_proof_evidence_0043 (job_id, fence, evidence_digest, evidence_json, recorded_at)
  SELECT job_id, fence, evidence_digest, evidence_json, recorded_at
  FROM internal_proof_evidence ORDER BY job_id, fence;

CREATE TABLE internal_proof_event_0043 (
  job_id TEXT NOT NULL REFERENCES internal_proof_job_0043(id) ON DELETE RESTRICT,
  sequence INTEGER NOT NULL CHECK (sequence >= 1),
  state TEXT NOT NULL CHECK (state IN (
    'QUEUED_FOR_CHECK', 'RUNNING', 'MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER',
    'INCONCLUSIVE', 'REJECTED', 'INFRASTRUCTURE_FAILED'
  )),
  phase TEXT CHECK (phase IS NULL OR phase IN ('ADMISSION', 'BUILD', 'PROOF', 'VERIFY', 'MEASURE')),
  reason_code TEXT CHECK (reason_code IS NULL OR
    (length(reason_code) BETWEEN 3 AND 64 AND reason_code NOT GLOB '*[^A-Z0-9_]*')),
  recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
  PRIMARY KEY (job_id, sequence)
);
INSERT INTO internal_proof_event_0043 (job_id, sequence, state, phase, reason_code, recorded_at)
  SELECT job_id, sequence, state, phase, reason_code, recorded_at
  FROM internal_proof_event ORDER BY job_id, sequence;

DROP TABLE internal_proof_event;
DROP TABLE internal_proof_evidence;
DROP TABLE internal_proof_job;

ALTER TABLE internal_proof_job_0043 RENAME TO internal_proof_job;
ALTER TABLE internal_proof_evidence_0043 RENAME TO internal_proof_evidence;
ALTER TABLE internal_proof_event_0043 RENAME TO internal_proof_event;

CREATE INDEX internal_proof_job_queue ON internal_proof_job(state, created_at, id);
CREATE INDEX internal_proof_job_owner ON internal_proof_job(user_id, created_at);
CREATE INDEX internal_proof_job_lease ON internal_proof_job(state, lease_expires_at);
CREATE UNIQUE INDEX internal_proof_job_record ON internal_proof_job(record_id)
  WHERE record_id IS NOT NULL;

CREATE TRIGGER internal_proof_owner_daily_limit
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND created_at > NEW.created_at - 86400000)
     >= (CASE NEW.user_id WHEN 'anonymous' THEN 40 ELSE 20 END)
BEGIN SELECT RAISE(ABORT, 'internal proof daily limit'); END;

CREATE TRIGGER internal_proof_lead_fixed
BEFORE UPDATE OF proposal_id ON internal_proof_job
WHEN OLD.proposal_id IS NOT NEW.proposal_id
BEGIN SELECT RAISE(ABORT, 'internal proof lead immutable'); END;

-- Set once, by graph admission, on a measured job that names a lead.
CREATE TRIGGER internal_proof_record_once
BEFORE UPDATE OF record_id ON internal_proof_job
WHEN OLD.record_id IS NOT NEW.record_id AND (OLD.record_id IS NOT NULL
  OR NEW.proposal_id IS NULL
  OR NEW.state NOT IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER'))
BEGIN SELECT RAISE(ABORT, 'internal proof record immutable'); END;

CREATE TRIGGER internal_proof_requeue_event
AFTER UPDATE OF state ON internal_proof_job
WHEN OLD.state = 'INFRASTRUCTURE_FAILED' AND NEW.state = 'QUEUED_FOR_CHECK'
BEGIN
  INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at)
  VALUES (NEW.id, NEW.state_version, 'QUEUED_FOR_CHECK', NULL, 'INFRASTRUCTURE_REQUEUED',
          NEW.updated_at);
END;

CREATE TRIGGER internal_proof_evidence_no_update
BEFORE UPDATE ON internal_proof_evidence
BEGIN SELECT RAISE(ABORT, 'internal proof evidence immutable'); END;

CREATE TRIGGER internal_proof_evidence_no_delete
BEFORE DELETE ON internal_proof_evidence
BEGIN SELECT RAISE(ABORT, 'internal proof evidence immutable'); END;

CREATE TRIGGER internal_proof_event_sequence
BEFORE INSERT ON internal_proof_event
WHEN NEW.sequence != COALESCE((SELECT MAX(sequence) FROM internal_proof_event
  WHERE job_id = NEW.job_id), 0) + 1
BEGIN SELECT RAISE(ABORT, 'internal proof event sequence invalid'); END;

CREATE TRIGGER internal_proof_event_no_update
BEFORE UPDATE ON internal_proof_event
BEGIN SELECT RAISE(ABORT, 'internal proof event immutable'); END;

CREATE TRIGGER internal_proof_event_no_delete
BEFORE DELETE ON internal_proof_event
BEGIN SELECT RAISE(ABORT, 'internal proof event immutable'); END;
