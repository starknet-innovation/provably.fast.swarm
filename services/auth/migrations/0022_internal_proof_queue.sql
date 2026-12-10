-- Separate, unsigned internal whole-proof lane. Public evaluation tables and
-- publication projections never read these rows.
CREATE TABLE internal_proof_readiness (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id = 'stwo-privacy-whole-proof-internal-v1'),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK (registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > registered_at AND expires_at <= registered_at + 120000)
);

CREATE TABLE internal_proof_job (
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
  patch_bytes BLOB NOT NULL CHECK (length(patch_bytes) BETWEEN 1 AND 1048576),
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
  UNIQUE (user_id, idempotency_key),
  CHECK ((lease_owner_digest IS NULL) = (lease_expires_at IS NULL)),
  CHECK ((state = 'RUNNING') = (lease_owner_digest IS NOT NULL)),
  CHECK ((state IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE',
                    'REJECTED', 'INFRASTRUCTURE_FAILED')) = (reason_code IS NOT NULL)),
  CHECK (state NOT IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE')
    OR (result_digest IS NOT NULL AND result_json IS NOT NULL
        AND evidence_digest IS NOT NULL))
);
CREATE INDEX internal_proof_job_queue ON internal_proof_job(state, created_at, id);
CREATE INDEX internal_proof_job_owner ON internal_proof_job(user_id, created_at);
CREATE INDEX internal_proof_job_lease ON internal_proof_job(state, lease_expires_at);

CREATE TABLE internal_proof_evidence (
  job_id TEXT NOT NULL REFERENCES internal_proof_job(id) ON DELETE RESTRICT,
  fence INTEGER NOT NULL CHECK (fence >= 1),
  evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64
    AND evidence_digest NOT GLOB '*[^0-9a-f]*'),
  evidence_json TEXT NOT NULL CHECK (length(CAST(evidence_json AS BLOB)) BETWEEN 1 AND 262144),
  recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
  PRIMARY KEY (job_id, fence)
);

CREATE TRIGGER internal_proof_evidence_no_update
BEFORE UPDATE ON internal_proof_evidence
BEGIN SELECT RAISE(ABORT, 'internal proof evidence immutable'); END;

CREATE TRIGGER internal_proof_evidence_no_delete
BEFORE DELETE ON internal_proof_evidence
BEGIN SELECT RAISE(ABORT, 'internal proof evidence immutable'); END;

CREATE TABLE internal_proof_owner_service (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  last_claimed_at INTEGER NOT NULL CHECK (last_claimed_at >= 0)
);

CREATE TABLE internal_proof_event (
  job_id TEXT NOT NULL REFERENCES internal_proof_job(id) ON DELETE RESTRICT,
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

CREATE TRIGGER internal_proof_intake_ready
BEFORE INSERT ON internal_proof_job
WHEN NOT EXISTS (
  SELECT 1 FROM internal_proof_readiness r WHERE r.id = 1
    AND r.campaign_digest = NEW.campaign_digest
    AND r.policy_digest = NEW.policy_digest
    AND r.scorer_digest = NEW.scorer_digest
    AND r.registered_at <= NEW.created_at AND r.expires_at > NEW.created_at
)
BEGIN SELECT RAISE(ABORT, 'internal proof evaluator not ready'); END;

CREATE TRIGGER internal_proof_global_capacity
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE state IN ('QUEUED_FOR_CHECK', 'RUNNING')) >= 20
BEGIN SELECT RAISE(ABORT, 'internal proof queue full'); END;

CREATE TRIGGER internal_proof_owner_capacity
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND state IN ('QUEUED_FOR_CHECK', 'RUNNING')) >= 2
BEGIN SELECT RAISE(ABORT, 'internal proof owner capacity'); END;

CREATE TRIGGER internal_proof_owner_daily_limit
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND created_at > NEW.created_at - 86400000) >= 20
BEGIN SELECT RAISE(ABORT, 'internal proof daily limit'); END;
