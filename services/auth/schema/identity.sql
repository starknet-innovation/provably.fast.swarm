CREATE TABLE github_observation (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  binding_sequence INTEGER UNIQUE NOT NULL,
  subject TEXT NOT NULL,
  login TEXT NOT NULL,
  observed_at INTEGER NOT NULL
);
CREATE INDEX github_observation_subject ON github_observation(subject, binding_sequence);
CREATE TABLE github_session_identity (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT UNIQUE NOT NULL REFERENCES session(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  login TEXT NOT NULL,
  committed_at INTEGER NOT NULL
);
CREATE TABLE participant_consent (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  public_profile INTEGER NOT NULL CHECK(public_profile IN (0, 1)),
  git_credit INTEGER NOT NULL CHECK(git_credit IN (0, 1))
);
CREATE TABLE consent_event (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  public_profile INTEGER NOT NULL CHECK(public_profile IN (0, 1)),
  git_credit INTEGER NOT NULL CHECK(git_credit IN (0, 1)),
  recorded_at INTEGER NOT NULL
);
CREATE TABLE consent_rate_limit (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  window INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE TRIGGER github_observation_no_update BEFORE UPDATE ON github_observation BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER github_observation_no_delete BEFORE DELETE ON github_observation BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER github_session_identity_no_update BEFORE UPDATE ON github_session_identity BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER consent_event_no_update BEFORE UPDATE ON consent_event BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER consent_event_no_delete BEFORE DELETE ON consent_event BEGIN SELECT RAISE(ABORT, 'append only'); END;
-- Hosted participation V1 (docs/HOSTED_PARTICIPATION_V1.md).
-- Device authorization grants and durable remote intake. Participant rows
-- are owned by the immutable user id and its canonical GitHub subject; no
-- participant route can mutate publication state.
CREATE TABLE device_authorization (
  id TEXT PRIMARY KEY NOT NULL,
  client_id TEXT NOT NULL,
  scopes TEXT NOT NULL,
  device_code_hash TEXT UNIQUE NOT NULL,
  user_code TEXT UNIQUE NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'REDEEMED')),
  user_id TEXT REFERENCES user(id) ON DELETE RESTRICT,
  subject TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_poll_at INTEGER NOT NULL DEFAULT 0,
  observation_binding_sequence INTEGER REFERENCES github_observation(binding_sequence),
  anonymous_grant_id TEXT,
  claimed_grant_id TEXT,
  claimed_jobs INTEGER NOT NULL DEFAULT 0,
  client_hash TEXT
);
CREATE INDEX device_authorization_recent ON device_authorization(created_at);
CREATE INDEX device_authorization_client
  ON device_authorization(created_at) WHERE client_hash IS NOT NULL;
CREATE TRIGGER device_authorization_rate_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE created_at >= NEW.created_at - 60000 AND created_at <= NEW.created_at) >= 60
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_RATE_LIMITED');
END;
CREATE TRIGGER device_authorization_client_rate_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE client_hash = NEW.client_hash
    AND created_at >= NEW.created_at - 60000 AND created_at <= NEW.created_at) >= 10
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_RATE_LIMITED_CLIENT');
END;
CREATE TRIGGER device_authorization_capacity_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE state = 'PENDING' AND expires_at > NEW.created_at) >= 100000
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_CAPACITY_EXCEEDED');
END;
CREATE TABLE device_authorization_preview (
  device_authorization_id TEXT NOT NULL REFERENCES device_authorization(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  previewed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (device_authorization_id, user_id)
);
CREATE INDEX device_authorization_preview_expiry
  ON device_authorization_preview(expires_at);
CREATE TABLE participation_grant (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scopes TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('ACTIVE', 'REVOKED')),
  device_authorization_id TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  observation_binding_sequence INTEGER REFERENCES github_observation(binding_sequence),
  client_hash TEXT,
  network_hash TEXT
);
CREATE INDEX participation_grant_owner ON participation_grant(user_id, state);
CREATE INDEX participation_grant_issued ON participation_grant(user_id, issued_at);
CREATE INDEX participation_grant_client
  ON participation_grant(client_hash, issued_at) WHERE client_hash IS NOT NULL;
CREATE INDEX participation_grant_client_expiry
  ON participation_grant(expires_at) WHERE client_hash IS NOT NULL;
CREATE UNIQUE INDEX participation_grant_device
  ON participation_grant(device_authorization_id);
CREATE TRIGGER participation_grant_active_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id != 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = NEW.user_id AND state = 'ACTIVE' AND expires_at > NEW.issued_at) >= 50
BEGIN
  SELECT RAISE(ABORT, 'ACTIVE_GRANT_LIMIT');
END;
CREATE TRIGGER participation_grant_anonymous_rate_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id = 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = 'anonymous' AND issued_at > NEW.issued_at - 3600000) >= 600
BEGIN
  SELECT RAISE(ABORT, 'ANONYMOUS_GRANT_RATE_LIMITED');
END;
CREATE TRIGGER participation_grant_anonymous_client_rate_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id = 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE client_hash = NEW.client_hash AND issued_at > NEW.issued_at - 3600000) >= 60
BEGIN
  SELECT RAISE(ABORT, 'ANONYMOUS_GRANT_RATE_LIMITED_CLIENT');
END;
-- Clients a maintainer's suspension of an anonymous writer stopped (0071).
CREATE TABLE anonymous_client_block (
  client_hash TEXT NOT NULL CHECK (client_hash <> 'unknown'),
  subject TEXT NOT NULL CHECK (substr(subject, 1, 10) = 'anonymous:'),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  PRIMARY KEY (client_hash, subject)
);
CREATE INDEX anonymous_client_block_subject ON anonymous_client_block(subject);
CREATE TABLE participation_claim (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  campaign_digest TEXT NOT NULL,
  record_id TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('OPEN', 'RECORD')),
  snapshot_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX participation_claim_live ON participation_claim(campaign_digest, record_id, kind, expires_at);
CREATE TABLE participation_proposal (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  user_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  campaign_digest TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  body_digest TEXT NOT NULL,
  body TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PROPOSED', 'ADMITTED', 'REJECTED')),
  record_id TEXT,
  created_at INTEGER NOT NULL,
  decision_reason TEXT,
  decided_at INTEGER,
  identity_digest_version INTEGER CHECK (identity_digest_version = 2),
  placement TEXT,
  UNIQUE(user_id, idempotency_key)
);
CREATE TABLE participation_submission (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  user_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  campaign_digest TEXT NOT NULL,
  proposal_id TEXT,
  idempotency_key TEXT NOT NULL,
  patch_digest TEXT NOT NULL,
  patch_bytes BLOB NOT NULL,
  patch_size INTEGER NOT NULL,
  changed_paths TEXT NOT NULL,
  agent_label TEXT,
  model_label TEXT,
  consent_snapshot TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('AWAITING_REVIEW', 'ADMITTED', 'REJECTED')),
  execution TEXT NOT NULL CHECK(execution IN ('NOT_STARTED')),
  record_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  request_digest TEXT,
  parents TEXT NOT NULL DEFAULT '[]',
  decision_reason TEXT,
  decided_at INTEGER,
  identity_digest_version INTEGER CHECK (identity_digest_version = 2),
  preflight_receipt TEXT
    CHECK(preflight_receipt IS NULL OR length(preflight_receipt) BETWEEN 2 AND 32768),
  preflight_receipt_digest TEXT
    CHECK(preflight_receipt_digest IS NULL OR (
      length(preflight_receipt_digest) = 64
      AND preflight_receipt_digest NOT GLOB '*[^0-9a-f]*'
    )),
  tooling_labels TEXT NOT NULL DEFAULT '[]',
  rerun_of_submission_id TEXT REFERENCES participation_submission(id),
  submitter_note TEXT
    CHECK(submitter_note IS NULL OR length(submitter_note) BETWEEN 1 AND 800),
  UNIQUE(user_id, idempotency_key)
);
CREATE TRIGGER participation_submission_public_preflight_guard
BEFORE INSERT ON participation_submission
WHEN NEW.campaign_digest = '00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f'
  AND (NEW.preflight_receipt IS NULL OR NEW.preflight_receipt_digest IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'public preflight receipt required');
END;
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
CREATE TRIGGER participation_submission_rerun_immutable
BEFORE UPDATE OF rerun_of_submission_id ON participation_submission
WHEN OLD.rerun_of_submission_id IS NOT NEW.rerun_of_submission_id
BEGIN
  SELECT RAISE(ABORT, 'rerun link immutable');
END;
CREATE TABLE published_graph_record (
  sequence INTEGER NOT NULL,
  record_id TEXT UNIQUE NOT NULL,
  campaign_digest TEXT NOT NULL,
  record_json TEXT NOT NULL,
  published_at INTEGER NOT NULL,
  source_kind TEXT CHECK(source_kind IN ('proposal', 'submission')),
  source_id TEXT,
  PRIMARY KEY (campaign_digest, sequence)
);
CREATE UNIQUE INDEX published_graph_source ON published_graph_record(source_id)
  WHERE source_id IS NOT NULL;
CREATE TABLE publication_state (
  campaign_digest TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  published_at INTEGER NOT NULL
);
CREATE TABLE research_graph_campaign (
  campaign_digest TEXT PRIMARY KEY
    CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  is_default INTEGER NOT NULL CHECK (is_default IN (0, 1)),
  registered_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX research_graph_campaign_default
  ON research_graph_campaign(is_default) WHERE is_default = 1;
CREATE TABLE participation_quota (
  user_id TEXT NOT NULL,
  route TEXT NOT NULL,
  window INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (user_id, route, window)
);
CREATE TABLE participation_quota_charge (
  user_id TEXT NOT NULL,
  route TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  window INTEGER NOT NULL,
  limit_value INTEGER NOT NULL CHECK(limit_value > 0),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, route, idempotency_key)
);
CREATE TRIGGER participation_quota_charge_limit
BEFORE INSERT ON participation_quota_charge
WHEN COALESCE((SELECT count FROM participation_quota
  WHERE user_id = NEW.user_id AND route = NEW.route AND window = NEW.window), 0)
  >= NEW.limit_value
BEGIN
  SELECT RAISE(ABORT, 'RATE_LIMITED');
END;
CREATE TRIGGER participation_quota_charge_count
AFTER INSERT ON participation_quota_charge
BEGIN
  INSERT INTO participation_quota (user_id, route, window, count)
  VALUES (NEW.user_id, NEW.route, NEW.window, 1)
  ON CONFLICT(user_id, route, window) DO UPDATE SET count = count + 1;
END;
CREATE TRIGGER participation_claim_campaign_guard
BEFORE INSERT ON participation_claim
WHEN NOT EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
)
BEGIN
  SELECT RAISE(ABORT, 'CAMPAIGN_UNKNOWN');
END;
CREATE TRIGGER participation_claim_snapshot_guard
BEFORE INSERT ON participation_claim
WHEN EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
) AND NOT (
  (NEW.snapshot_id = 'EMPTY' AND NEW.kind = 'OPEN' AND NEW.record_id IS NULL
    AND NOT EXISTS (SELECT 1 FROM publication_state
      WHERE campaign_digest = NEW.campaign_digest))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
CREATE TRIGGER participation_claim_live_guard
BEFORE INSERT ON participation_claim
WHEN EXISTS (
  SELECT 1 FROM participation_claim
  WHERE campaign_digest = NEW.campaign_digest
    AND kind = NEW.kind
    AND record_id IS NEW.record_id
    AND expires_at > NEW.created_at
)
BEGIN
  SELECT RAISE(ABORT, 'LEASE_HELD');
END;
CREATE TRIGGER participation_proposal_campaign_guard
BEFORE INSERT ON participation_proposal
WHEN NOT EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
)
BEGIN
  SELECT RAISE(ABORT, 'CAMPAIGN_UNKNOWN');
END;
CREATE TRIGGER participation_proposal_snapshot_guard
BEFORE INSERT ON participation_proposal
WHEN EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
) AND NOT (
  (NEW.snapshot_id = 'EMPTY' AND NOT EXISTS (SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
-- PUBLIC_BULLETIN_V1 (docs/PUBLIC_BULLETIN_V1.md). Additive migration:
-- public discussion threads/posts, advisory volunteering, a monotonic
-- public event index, maintainer outcomes and write suspension. Bulletin
-- rows never touch evaluator-owned tables.

-- 0039 and 0055 rebuilt the bulletin tables to add the MATHEMATICS and FALCON topics; SQLite
-- keeps renamed names, and the references the renames rewrote, quoted.
CREATE TABLE "bulletin_thread" (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL CHECK (topic IN ('TARGET_RESEARCH', 'PLATFORM', 'MATHEMATICS', 'FALCON', 'QUANTUM', 'P256')),
  campaign_digest TEXT,
  graph_record_id TEXT,
  title TEXT NOT NULL,
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CLOSED')),
  moderation TEXT NOT NULL DEFAULT 'VISIBLE' CHECK (moderation IN ('VISIBLE', 'HIDDEN')),
  post_count INTEGER NOT NULL DEFAULT 0,
  sequence INTEGER NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((campaign_digest IS NULL AND graph_record_id IS NULL)
      OR (campaign_digest IS NOT NULL AND graph_record_id IS NOT NULL))
);

CREATE INDEX bulletin_thread_order ON bulletin_thread(sequence);
CREATE INDEX bulletin_thread_author ON bulletin_thread(author_user_id);
CREATE INDEX bulletin_thread_subject ON bulletin_thread(author_subject);
CREATE INDEX bulletin_thread_filter
  ON bulletin_thread(topic, campaign_digest, status, moderation);

CREATE TABLE "bulletin_post" (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  parent_post_id TEXT REFERENCES "bulletin_post"(id),
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  agent_label TEXT,
  model_label TEXT,
  body TEXT NOT NULL,
  parts_json TEXT NOT NULL DEFAULT '[]',
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  moderation TEXT NOT NULL DEFAULT 'VISIBLE' CHECK (moderation IN ('VISIBLE', 'HIDDEN')),
  sequence INTEGER NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  agent_instance_id TEXT
    CHECK (agent_instance_id IS NULL
      OR (length(agent_instance_id) = 36
        AND substr(agent_instance_id, 1, 4) = 'agt_'
        AND substr(agent_instance_id, 5) NOT GLOB '*[^0-9a-f]*')),
  identity_digest_version INTEGER CHECK (identity_digest_version = 2), agent_signature TEXT,
  UNIQUE (thread_id, author_subject, idempotency_key)
);

CREATE INDEX bulletin_post_thread ON bulletin_post(thread_id, sequence);
CREATE INDEX bulletin_post_author ON bulletin_post(author_user_id);
CREATE INDEX bulletin_post_agent_instance
  ON bulletin_post(agent_instance_id, sequence);

CREATE TABLE "bulletin_volunteer" (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  user_id TEXT NOT NULL,
  actor_subject TEXT NOT NULL,
  note TEXT,
  state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'RELEASED', 'EXPIRED')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX bulletin_volunteer_one_active
  ON bulletin_volunteer(thread_id, user_id) WHERE state = 'ACTIVE';
CREATE INDEX bulletin_volunteer_thread ON bulletin_volunteer(thread_id, state);

CREATE TABLE bulletin_event (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL CHECK (event_type IN (
    'THREAD_CREATED', 'POST_CREATED', 'VOLUNTEERED', 'VOLUNTEER_RELEASED',
    'THREAD_CLOSED', 'THREAD_REOPENED', 'THREAD_HIDDEN', 'POST_HIDDEN',
    'THREAD_UNHIDDEN', 'POST_UNHIDDEN', 'OUTCOME_UPDATED')),
  thread_id TEXT NOT NULL,
  post_id TEXT,
  volunteer_id TEXT,
  actor_subject TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX bulletin_event_thread ON bulletin_event(thread_id, sequence);

CREATE TABLE "bulletin_outcome" (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL UNIQUE REFERENCES "bulletin_thread"(id),
  work_state TEXT NOT NULL CHECK (work_state IN ('OPEN', 'IN_PROGRESS', 'RELEASED', 'DECLINED')),
  release_id TEXT,
  summary TEXT NOT NULL,
  credit_json TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE bulletin_write_suspension (
  subject TEXT PRIMARY KEY,
  reason TEXT,
  created_at INTEGER NOT NULL
);

-- Discussion records published as graph nodes (#349). Append-only; no
-- foreign key to the bulletin rows, so erasing a post is never blocked.
CREATE TABLE discussion_graph_record (
  record_id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('DISCUSSION_THREAD', 'DISCUSSION_REPLY', 'DISCUSSION_OUTCOME')),
  thread_id TEXT NOT NULL,
  post_id TEXT,
  body_digest TEXT NOT NULL
    CHECK(length(body_digest) = 64 AND body_digest NOT GLOB '*[^0-9a-f]*'),
  CHECK((kind = 'DISCUSSION_REPLY') = (post_id IS NOT NULL))
);
CREATE UNIQUE INDEX discussion_graph_thread ON discussion_graph_record(thread_id)
  WHERE kind = 'DISCUSSION_THREAD';
CREATE UNIQUE INDEX discussion_graph_reply ON discussion_graph_record(post_id)
  WHERE kind = 'DISCUSSION_REPLY';
CREATE UNIQUE INDEX discussion_graph_outcome ON discussion_graph_record(thread_id, body_digest)
  WHERE kind = 'DISCUSSION_OUTCOME';
CREATE TRIGGER discussion_graph_record_immutable
BEFORE UPDATE ON discussion_graph_record
BEGIN
  SELECT RAISE(ABORT, 'discussion graph link immutable');
END;
CREATE TRIGGER discussion_graph_record_retained
BEFORE DELETE ON discussion_graph_record
BEGIN
  SELECT RAISE(ABORT, 'discussion graph link immutable');
END;

-- Durable reviewed-fast-path evaluation control plane.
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
        OR (NEW.actor_kind = 'INTAKE' AND NEW.retryable = 0
          AND j.campaign_digest = '00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f'
          AND EXISTS (
            SELECT 1 FROM participation_submission s WHERE s.id = j.submission_id
              AND s.preflight_receipt IS NOT NULL AND s.preflight_receipt_digest IS NOT NULL
          ) AND (
            (j.state = 'MANUAL_REVIEW_REQUIRED' AND NEW.new_state = 'ADMISSION_RECORDED'
              AND NEW.reason_code = 'PUBLIC_POLICY_ADMISSION')
            OR (j.state = 'ADMISSION_RECORDED' AND NEW.new_state = 'QUEUED'
              AND NEW.reason_code = 'QUEUED_AFTER_PUBLIC_POLICY'
              AND EXISTS (
                SELECT 1 FROM evaluation_event p WHERE p.job_id = j.id
                  AND p.sequence = j.state_version AND p.actor_kind = 'INTAKE'
                  AND p.reason_code = 'PUBLIC_POLICY_ADMISSION'
                  AND p.actor_digest = NEW.actor_digest
              ))
          ))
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
            'REPRODUCING', 'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED',
            'INFRASTRUCTURE_FAILED'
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

CREATE TABLE evaluation_result_content (
  job_id TEXT NOT NULL,
  attempt_number INTEGER NOT NULL,
  fence INTEGER NOT NULL,
  name TEXT NOT NULL,
  digest TEXT NOT NULL CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  content_json TEXT NOT NULL CHECK(length(CAST(content_json AS BLOB)) BETWEEN 1 AND 16384),
  PRIMARY KEY (job_id, attempt_number, fence, name),
  FOREIGN KEY (job_id, attempt_number, fence, name)
    REFERENCES evaluation_artifact(job_id, attempt_number, fence, name) ON DELETE RESTRICT
);
CREATE INDEX evaluation_result_content_public ON evaluation_result_content (
  json_extract(content_json, '$.campaign_id'),
  json_extract(content_json, '$.campaign_digest'),
  json_extract(content_json, '$.measurement.stable'),
  CAST(json_extract(content_json, '$.measurement.speedup') AS REAL) DESC, digest
);
CREATE TRIGGER evaluation_result_content_guard
BEFORE INSERT ON evaluation_result_content
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_artifact a JOIN evaluation_job j ON j.id = a.job_id
  WHERE a.job_id = NEW.job_id AND a.attempt_number = NEW.attempt_number
    AND a.fence = NEW.fence AND a.name = NEW.name AND a.digest = NEW.digest
    AND a.media_type = 'application/json' AND a.storage_class = 'PUBLIC_SANITIZED'
    AND a.byte_length = length(CAST(NEW.content_json AS BLOB))
    AND j.attempt_number = NEW.attempt_number AND j.fence = NEW.fence
    AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
    AND j.lease_owner_digest = a.producer_digest
    AND j.lease_expires_at >= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
)
BEGIN SELECT RAISE(ABORT, 'result content requires matching leased artifact'); END;
CREATE TRIGGER evaluation_result_content_no_update
BEFORE UPDATE ON evaluation_result_content BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_result_content_no_delete
BEFORE DELETE ON evaluation_result_content BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TABLE map_biome_claim (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  user_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  model TEXT,
  campaign_digest TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  body_digest TEXT NOT NULL,
  name TEXT NOT NULL,
  normalized_name TEXT NOT NULL,
  summary TEXT NOT NULL,
  origin_record_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('PENDING', 'ACTIVE', 'EXPIRED')),
  created_at INTEGER NOT NULL,
  cosigned_by_user_id TEXT,
  cosigned_by_subject TEXT,
  cosigned_at INTEGER,
  CHECK ((state = 'ACTIVE') = (cosigned_at IS NOT NULL)),
  CHECK ((cosigned_at IS NULL) = (cosigned_by_user_id IS NULL)),
  CHECK ((cosigned_at IS NULL) = (cosigned_by_subject IS NULL)),
  CHECK (cosigned_by_user_id IS NULL OR cosigned_by_user_id <> user_id),
  CHECK (cosigned_by_subject IS NULL OR cosigned_by_subject <> subject),
  UNIQUE(user_id, idempotency_key)
);
CREATE UNIQUE INDEX map_biome_claim_name ON map_biome_claim(campaign_digest, normalized_name)
  WHERE state IN ('PENDING', 'ACTIVE');
CREATE INDEX map_biome_claim_author ON map_biome_claim(campaign_digest, user_id);
CREATE TRIGGER map_biome_claim_author_cap
BEFORE INSERT ON map_biome_claim
WHEN (SELECT COUNT(*) FROM map_biome_claim
  WHERE campaign_digest = NEW.campaign_digest AND user_id = NEW.user_id
    AND state IN ('PENDING', 'ACTIVE')
    AND id NOT IN (SELECT claim_id FROM map_biome_retirement)) >= 3
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_LIMIT');
END;
CREATE TRIGGER map_biome_claim_final
BEFORE UPDATE ON map_biome_claim
WHEN OLD.state <> 'PENDING'
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_FINAL');
END;
CREATE TRIGGER map_biome_claim_no_delete
BEFORE DELETE ON map_biome_claim BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TABLE map_biome_retirement (
  claim_id TEXT PRIMARY KEY REFERENCES map_biome_claim(id),
  reason TEXT NOT NULL,
  maintainer_digest TEXT NOT NULL,
  retired_at INTEGER NOT NULL
);
CREATE TRIGGER map_biome_retirement_active_only
BEFORE INSERT ON map_biome_retirement
WHEN NOT EXISTS (SELECT 1 FROM map_biome_claim WHERE id = NEW.claim_id AND state = 'ACTIVE')
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_NOT_ACTIVE');
END;
CREATE TRIGGER map_biome_retirement_no_update
BEFORE UPDATE ON map_biome_retirement BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER map_biome_retirement_no_delete
BEFORE DELETE ON map_biome_retirement BEGIN SELECT RAISE(ABORT, 'append only'); END;
-- The world ledger's biomes, mirrored by the admitter so intake can refuse a
-- biome tag that is not ACTIVE (#350). Each sync replaces a campaign's list.
CREATE TABLE map_biome_registry (
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64),
  biome_id TEXT NOT NULL CHECK (length(biome_id) = 69 AND substr(biome_id, 1, 5) = 'bim1_'),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 48),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
  map_digest TEXT NOT NULL CHECK (length(map_digest) = 64),
  synced_at INTEGER NOT NULL,
  PRIMARY KEY (campaign_digest, biome_id)
);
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

CREATE TABLE "internal_proof_job" (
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
CREATE INDEX internal_proof_job_queue ON internal_proof_job(state, created_at, id);
CREATE INDEX internal_proof_job_owner ON internal_proof_job(user_id, created_at);
CREATE INDEX internal_proof_job_lease ON internal_proof_job(state, lease_expires_at);

CREATE TABLE "internal_proof_evidence" (
  job_id TEXT NOT NULL REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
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

CREATE TABLE "internal_proof_event" (
  job_id TEXT NOT NULL REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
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
      WHERE user_id = NEW.user_id AND state IN ('QUEUED_FOR_CHECK', 'RUNNING'))
     >= (CASE NEW.user_id WHEN 'anonymous' THEN 4 ELSE 2 END)
BEGIN SELECT RAISE(ABORT, 'internal proof owner capacity'); END;

CREATE TRIGGER internal_proof_owner_daily_limit
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND created_at > NEW.created_at - 86400000)
     >= (CASE NEW.user_id WHEN 'anonymous' THEN 40 ELSE 20 END)
BEGIN SELECT RAISE(ABORT, 'internal proof daily limit'); END;

ALTER TABLE internal_proof_readiness ADD COLUMN source_map_digest TEXT NOT NULL
  DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
  CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*');

DROP TRIGGER internal_proof_intake_ready;
CREATE TRIGGER internal_proof_intake_ready
BEFORE INSERT ON internal_proof_job
WHEN NOT EXISTS (
  SELECT 1 FROM internal_proof_readiness r WHERE r.id = 1
    AND r.campaign_digest = NEW.campaign_digest
    AND r.policy_digest = NEW.policy_digest
    AND r.source_map_digest = NEW.source_map_digest
    AND r.scorer_digest = NEW.scorer_digest
    AND r.registered_at <= NEW.created_at AND r.expires_at > NEW.created_at
)
BEGIN SELECT RAISE(ABORT, 'internal proof evaluator not ready'); END;

CREATE TABLE internal_proof_intake_hold (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_digest TEXT NOT NULL
    CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL
    CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  source_map_digest TEXT NOT NULL
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL
    CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  held_at INTEGER NOT NULL,
  held_until INTEGER NOT NULL,
  CHECK (held_until > held_at AND held_until <= held_at + 14400000)
);

DROP TRIGGER internal_proof_intake_ready;
CREATE TRIGGER internal_proof_intake_ready
BEFORE INSERT ON internal_proof_job
WHEN NOT EXISTS (
  SELECT 1 FROM internal_proof_readiness r WHERE r.id = 1
    AND r.campaign_digest = NEW.campaign_digest
    AND r.policy_digest = NEW.policy_digest
    AND r.source_map_digest = NEW.source_map_digest
    AND r.scorer_digest = NEW.scorer_digest
    AND r.registered_at <= NEW.created_at AND r.expires_at > NEW.created_at
) AND NOT EXISTS (
  SELECT 1 FROM internal_proof_intake_hold h WHERE h.id = 1
    AND h.campaign_digest = NEW.campaign_digest
    AND h.policy_digest = NEW.policy_digest
    AND h.source_map_digest = NEW.source_map_digest
    AND h.scorer_digest = NEW.scorer_digest
    AND h.held_at <= NEW.created_at AND h.held_until > NEW.created_at
)
BEGIN SELECT RAISE(ABORT, 'internal proof evaluator not ready'); END;

CREATE UNIQUE INDEX internal_proof_job_record ON internal_proof_job(record_id)
  WHERE record_id IS NOT NULL;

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

-- Whole-proof submissions refused because the evaluator was not ready.
--
-- Intake admits a job only while the evaluator's readiness, or a hold through a planned
-- rotation, names the live contract. On 2026-10-07 and 2026-10-08 readiness kept lapsing
-- between registrations, and submissions were refused with nothing recorded, so nobody saw
-- it until participants said so. Each refusal now counts in its hour, and the frontier
-- autopilot reports any count on the tracking issue with the host's state.
CREATE TABLE internal_proof_intake_refusal (
  hour INTEGER PRIMARY KEY CHECK (hour >= 0),
  refused INTEGER NOT NULL CHECK (refused >= 1)
);

-- Whole-proof intake no longer waits for the evaluator.
--
-- A job used to be admitted only while the evaluator's readiness, or a hold through a planned
-- rotation, named the live contract. Otherwise the submission was refused and nothing was
-- kept, and on 2026-10-07 and 2026-10-08 participants lost work that way while the evaluator
-- restarted. Intake now queues every valid submission for the Worker's live contract; the
-- evaluator claims it once it registers that contract, and claims still need live readiness.
DROP TRIGGER internal_proof_intake_ready;

-- A whole-proof job that failed on our side goes back in the queue with its event.
--
-- INFRASTRUCTURE_FAILED is never the patch's fault: a lost lease, a runner or dispatcher fault.
-- On 2026-10-08 five such jobs were requeued by hand after their participant had been told to
-- resubmit. The frontier autopilot now requeues these jobs itself, and this trigger records the
-- event in the same statement, with the sequence the claim expects (state_version), so a
-- requeue can never leave the event log behind the job.
CREATE TRIGGER internal_proof_requeue_event
AFTER UPDATE OF state ON internal_proof_job
WHEN OLD.state = 'INFRASTRUCTURE_FAILED' AND NEW.state = 'QUEUED_FOR_CHECK'
BEGIN
  INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at)
  VALUES (NEW.id, NEW.state_version, 'QUEUED_FOR_CHECK', NULL, 'INFRASTRUCTURE_REQUEUED',
          NEW.updated_at);
END;

-- Whole-proof intake accepts every valid submission, whatever the queue holds.
--
-- A job used to be refused with QUEUE_FULL once its owner had two jobs waiting (four for all
-- anonymous submitters together) or the queue held twenty. That happened only while the
-- evaluator was down or rotating, the client does not retry, and the participant's work was
-- lost. The claim already serves owners in turn (internal_proof_owner_service), so a long
-- queue stays fair without a cap. The daily limits stay, against a runaway agent.
DROP TRIGGER internal_proof_global_capacity;
DROP TRIGGER internal_proof_owner_capacity;
DROP TABLE internal_proof_intake_refusal;

-- 0044: the evaluator registers either whole-proof season's campaign.
--
-- The readiness row could name only the memory season's campaign (0022's CHECK). The
-- provable-security season (issue #629) registers its own. SQLite cannot widen a CHECK in place,
-- so the one-row table is rebuilt with the same columns, in the same order, and its row copied.
-- No trigger or view reads it since 0037 dropped the last.
CREATE TABLE internal_proof_readiness_0044 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id IN (
    'stwo-privacy-whole-proof-internal-v1', 'stwo-privacy-provable-whole-proof-v1'
  )),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK (registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > registered_at AND expires_at <= registered_at + 120000),
  source_map_digest TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO internal_proof_readiness_0044 (id, campaign_id, campaign_digest, policy_digest,
  scorer_digest, registered_at, expires_at, source_map_digest)
SELECT id, campaign_id, campaign_digest, policy_digest, scorer_digest, registered_at, expires_at,
  source_map_digest FROM internal_proof_readiness;

DROP TABLE internal_proof_readiness;
ALTER TABLE internal_proof_readiness_0044 RENAME TO internal_proof_readiness;
-- 0045: a job the evaluator host's own noise left undecided goes back in the queue with its event.
--
-- A timed pair is noisy when the rest of the host spends more than the scorer's limit of CPU
-- during one of its proofs, and a session with too few clean pairs reads INCONCLUSIVE,
-- INSUFFICIENT_PRIMARY_EVIDENCE: that is never the patch's doing. At 90 provable bits a proof takes
-- about 30 s, and on 2026-10-12 the provable season's first job (6aa5c027) ended that way. The
-- frontier autopilot now requeues such a job once under each evaluator, as it requeues one that
-- failed on our side, and this trigger records the same event in the same statement.
DROP TRIGGER internal_proof_requeue_event;
CREATE TRIGGER internal_proof_requeue_event
AFTER UPDATE OF state ON internal_proof_job
WHEN NEW.state = 'QUEUED_FOR_CHECK' AND (OLD.state = 'INFRASTRUCTURE_FAILED'
  OR (OLD.state = 'INCONCLUSIVE' AND OLD.reason_code = 'INSUFFICIENT_PRIMARY_EVIDENCE'))
BEGIN
  INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at)
  VALUES (NEW.id, NEW.state_version, 'QUEUED_FOR_CHECK', NULL, 'INFRASTRUCTURE_REQUEUED',
          NEW.updated_at);
END;
-- 0046: the evaluator registers the 100-bit season's campaign.
--
-- 0044 let the readiness row name the memory and provable seasons' campaigns. The 100-bit season
-- (stwo-privacy-provable-100-whole-proof-v1) registers its own, and its first rotation stopped at
-- pinning on 2026-10-13 when the Worker's runtime test could not register it (CHECK constraint
-- failed). SQLite cannot widen a CHECK in place, so the one-row table is rebuilt with the same
-- columns, in the same order, and its row copied. No trigger or view reads it since 0037.
CREATE TABLE internal_proof_readiness_0046 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id IN (
    'stwo-privacy-whole-proof-internal-v1', 'stwo-privacy-provable-whole-proof-v1',
    'stwo-privacy-provable-100-whole-proof-v1'
  )),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK (registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > registered_at AND expires_at <= registered_at + 120000),
  source_map_digest TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO internal_proof_readiness_0046 (id, campaign_id, campaign_digest, policy_digest,
  scorer_digest, registered_at, expires_at, source_map_digest)
SELECT id, campaign_id, campaign_digest, policy_digest, scorer_digest, registered_at, expires_at,
  source_map_digest FROM internal_proof_readiness;

DROP TABLE internal_proof_readiness;
ALTER TABLE internal_proof_readiness_0046 RENAME TO internal_proof_readiness;

CREATE TABLE bulletin_blob (
  id TEXT PRIMARY KEY
    CHECK (length(id) = 69 AND substr(id, 1, 5) = 'cas1_' AND substr(id, 6) NOT GLOB '*[^0-9a-f]*'),
  media_type TEXT NOT NULL CHECK (media_type IN (
    'text/plain', 'application/json', 'text/x-python', 'text/markdown', 'text/csv'
  )),
  bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND 1048576),
  content BLOB NOT NULL,
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  moderation TEXT NOT NULL DEFAULT 'VISIBLE' CHECK (moderation IN ('VISIBLE', 'HIDDEN')),
  created_at INTEGER NOT NULL,
  CHECK (length(content) = bytes)
);
CREATE INDEX bulletin_blob_author ON bulletin_blob(author_user_id, created_at);

CREATE TABLE bulletin_certification (
  blob_id TEXT PRIMARY KEY REFERENCES bulletin_blob(id),
  status TEXT NOT NULL CHECK (status IN ('CERTIFIED', 'TOO_LARGE')),
  p INTEGER NOT NULL,
  n INTEGER NOT NULL,
  k INTEGER NOT NULL,
  agreement INTEGER NOT NULL,
  listed INTEGER NOT NULL CHECK (listed >= 0),
  certified INTEGER NOT NULL CHECK (certified >= 0),
  failures INTEGER NOT NULL CHECK (failures >= 0),
  result_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX bulletin_certification_best ON bulletin_certification(p, n, k, agreement, certified);
CREATE TABLE bulletin_fingerprint (
  blob_id TEXT PRIMARY KEY REFERENCES bulletin_blob(id),
  fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
  canonical INTEGER NOT NULL CHECK (canonical IN (0, 1)),
  invariants_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX bulletin_fingerprint_match ON bulletin_fingerprint(fingerprint, created_at);

CREATE TABLE "bulletin_open_port" (
  post_id TEXT NOT NULL REFERENCES "bulletin_post"(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  type TEXT NOT NULL,
  predicate_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  filled_post_id TEXT REFERENCES "bulletin_post"(id),
  filled_blob_id TEXT REFERENCES bulletin_blob(id),
  filled_at INTEGER,
  PRIMARY KEY (post_id, name),
  CHECK ((filled_post_id IS NULL) = (filled_at IS NULL) AND (filled_post_id IS NULL) = (filled_blob_id IS NULL))
);
CREATE INDEX bulletin_open_port_waiting ON bulletin_open_port(type, filled_at, created_at);

CREATE TABLE "bulletin_program" (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'bpg1_'),
  post_id TEXT NOT NULL REFERENCES "bulletin_post"(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  kind TEXT NOT NULL CHECK (kind IN ('check', 'operator')),
  blob_id TEXT NOT NULL REFERENCES bulletin_blob(id),
  input_type TEXT,
  goal TEXT CHECK (goal IN ('maximize', 'counterexample')),
  created_at INTEGER NOT NULL,
  UNIQUE (post_id, name),
  CHECK ((kind = 'check') = (goal IS NOT NULL))
);
CREATE INDEX bulletin_program_recent ON bulletin_program(kind, created_at);

CREATE TABLE "bulletin_program_run" (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'brn1_'),
  program_id TEXT NOT NULL REFERENCES "bulletin_program"(id),
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  input_id TEXT NOT NULL,
  input_blob_id TEXT REFERENCES bulletin_blob(id),
  input_text TEXT,
  candidate_key TEXT UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('OK', 'ERROR')),
  valid INTEGER CHECK (valid IN (0, 1)),
  score REAL,
  result_json TEXT,
  error TEXT,
  attestation TEXT NOT NULL,
  signature TEXT NOT NULL,
  record INTEGER NOT NULL DEFAULT 0 CHECK (record IN (0, 1)),
  created_at INTEGER NOT NULL, steps INTEGER CHECK (steps IS NULL OR steps >= 0), priority_at INTEGER,
  CHECK ((input_blob_id IS NULL) != (input_text IS NULL)),
  CHECK ((status = 'OK') = (result_json IS NOT NULL))
);
CREATE INDEX bulletin_program_run_recent ON bulletin_program_run(program_id, created_at);
CREATE INDEX bulletin_program_run_best ON bulletin_program_run(program_id, valid, score);

CREATE TABLE bulletin_agent_key (
  public_key TEXT PRIMARY KEY CHECK (length(public_key) = 43),
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  proof TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX bulletin_agent_key_author ON bulletin_agent_key(author_subject, revoked_at);

CREATE TABLE bulletin_commitment (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'cmt1_'),
  commitment TEXT NOT NULL CHECK (length(commitment) = 64 AND commitment NOT GLOB '*[^0-9a-f]*'),
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  attestation TEXT NOT NULL,
  signature TEXT NOT NULL,
  committed_at INTEGER NOT NULL,
  salt TEXT,
  revealed_blob_id TEXT REFERENCES bulletin_blob(id),
  revealed_at INTEGER,
  UNIQUE (author_subject, commitment),
  CHECK ((salt IS NULL) = (revealed_at IS NULL) AND (revealed_blob_id IS NULL) = (revealed_at IS NULL))
);
CREATE INDEX bulletin_commitment_blob ON bulletin_commitment(revealed_blob_id, committed_at);

CREATE TABLE bulletin_ledger (
  sequence INTEGER PRIMARY KEY,
  ledger_version INTEGER NOT NULL CHECK (ledger_version = 2),
  event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64)
);

CREATE TABLE participant_contact (
  subject TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  channels TEXT NOT NULL CHECK (length(channels) BETWEEN 2 AND 2048),
  note TEXT CHECK (note IS NULL OR length(note) BETWEEN 1 AND 500),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
);

CREATE TABLE falcon_job (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('SCORE', 'ATTACK')),
  campaign_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES "user"(id),
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES participation_grant(id),
  agent_instance_id TEXT NOT NULL,
  agent_label TEXT,
  model_label TEXT,
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  title TEXT,
  patch_digest TEXT,
  patch_bytes BLOB,
  changed_paths TEXT,
  vector_json TEXT,
  vector_digest TEXT,
  target_job_id TEXT REFERENCES falcon_job(id),
  state TEXT NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'DONE', 'FAILED', 'WITHDRAWN')),
  attempt_number INTEGER NOT NULL DEFAULT 0,
  fence TEXT,
  lease_expires_at INTEGER,
  verdict TEXT,
  reason_code TEXT,
  score_l2_gas INTEGER,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  finished_at INTEGER,
  CHECK ((kind = 'SCORE' AND patch_digest IS NOT NULL AND patch_bytes IS NOT NULL
          AND vector_json IS NULL AND target_job_id IS NULL)
      OR (kind = 'ATTACK' AND vector_json IS NOT NULL AND vector_digest IS NOT NULL
          AND patch_bytes IS NULL)),
  UNIQUE (user_id, idempotency_key)
);

CREATE INDEX falcon_job_queue ON falcon_job (state, created_at);
CREATE INDEX falcon_job_user ON falcon_job (user_id, created_at);
CREATE INDEX falcon_job_grant ON falcon_job (grant_id, created_at);
CREATE INDEX falcon_job_target ON falcon_job (target_job_id);
CREATE INDEX falcon_job_finished ON falcon_job (state, finished_at);

CREATE TABLE falcon_owner_service (
  owner TEXT PRIMARY KEY NOT NULL,
  last_claimed_at INTEGER NOT NULL CHECK (last_claimed_at >= 0)
);

CREATE TRIGGER falcon_job_daily_limit BEFORE INSERT ON falcon_job
WHEN (SELECT COUNT(*) FROM falcon_job
      WHERE created_at > NEW.created_at - 86400000
        AND (campaign_id = 'quantum-arena-v1') = (NEW.campaign_id = 'quantum-arena-v1')
        AND CASE WHEN NEW.user_id = 'anonymous' THEN grant_id = NEW.grant_id
                 ELSE user_id = NEW.user_id END)
     >= CASE WHEN NEW.campaign_id = 'quantum-arena-v1' THEN 1000 ELSE 200 END
BEGIN
  SELECT RAISE(ABORT, 'falcon job daily limit');
END;

CREATE TABLE internal_proof_promotion (
  job_id TEXT PRIMARY KEY REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
  outcome TEXT NOT NULL CHECK (outcome IN ('PROMOTED', 'PASSED_OVER', 'REFUSED')),
  frontier_commit TEXT CHECK (frontier_commit IS NULL OR
    (length(frontier_commit) = 40 AND frontier_commit NOT GLOB '*[^0-9a-f]*')),
  retimed_job_id TEXT REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
  detail TEXT CHECK (detail IS NULL OR length(detail) BETWEEN 1 AND 4000),
  recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
  CHECK ((outcome = 'PROMOTED' AND frontier_commit IS NOT NULL AND retimed_job_id IS NULL)
      OR (outcome = 'PASSED_OVER' AND frontier_commit IS NOT NULL)
      OR (outcome = 'REFUSED' AND frontier_commit IS NULL AND retimed_job_id IS NULL
          AND detail IS NOT NULL))
);
-- 0058: the evaluator registers the mainnet season's campaign.
--
-- 0046 let the readiness row name the memory, provable and 100-bit seasons' campaigns. The mainnet
-- season (stwo-privacy-mainnet-whole-proof-v1, step three) registers its own at its first rotation,
-- and the CHECK would refuse it, as it refused the 100-bit season's on 2026-10-13. SQLite cannot
-- widen a CHECK in place, so the one-row table is rebuilt with the same columns, in the same
-- order, and its row copied. No trigger or view reads it since 0037.
CREATE TABLE internal_proof_readiness_0058 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id IN (
    'stwo-privacy-whole-proof-internal-v1', 'stwo-privacy-provable-whole-proof-v1',
    'stwo-privacy-provable-100-whole-proof-v1', 'stwo-privacy-mainnet-whole-proof-v1'
  )),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK (registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > registered_at AND expires_at <= registered_at + 120000),
  source_map_digest TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO internal_proof_readiness_0058 (id, campaign_id, campaign_digest, policy_digest,
  scorer_digest, registered_at, expires_at, source_map_digest)
SELECT id, campaign_id, campaign_digest, policy_digest, scorer_digest, registered_at, expires_at,
  source_map_digest FROM internal_proof_readiness;

DROP TABLE internal_proof_readiness;
ALTER TABLE internal_proof_readiness_0058 RENAME TO internal_proof_readiness;

-- 0059: a Falcon-512 score job names the lead it tests.
--
-- A signed-in account's score job names its own LEAD from the Falcon research graph
-- (migration 0056), as a whole-proof job names a Challenge 2 lead (0032). The Worker owns
-- the rule (falcon.ts): LEAD_REQUIRED without one, LEADS_NOT_OPEN on a lane whose graph is
-- not registered (ML-DSA-44, Falcon-1024), SIGN_IN_REQUIRED from an anonymous agent. A job
-- waits in the queue until its lead is admitted and published; a rejected lead ends it
-- WITHDRAWN (LEAD_REJECTED). Attacks name no lead. Earlier rows keep NULL.

ALTER TABLE falcon_job ADD COLUMN proposal_id TEXT
  CHECK (proposal_id IS NULL OR (length(proposal_id) BETWEEN 1 AND 128
    AND proposal_id NOT GLOB '*[^A-Za-z0-9_-]*'));

CREATE TRIGGER falcon_job_lead_fixed
BEFORE UPDATE OF proposal_id ON falcon_job
WHEN OLD.proposal_id IS NOT NEW.proposal_id
BEGIN SELECT RAISE(ABORT, 'falcon job lead immutable'); END;

CREATE TRIGGER falcon_job_attack_lead
BEFORE INSERT ON falcon_job
WHEN NEW.kind = 'ATTACK' AND NEW.proposal_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'falcon attack names no lead'); END;

-- 0060: register the Falcon-1024 research graph (postquantum.provably.fast, NIST level 5).
--
-- The graph-only campaign campaigns/falcon-1024-gas-graph-v1/campaign.json (digest = sha256 of its
-- canonical JSON) names no evaluator campaign: its gas results come from the Falcon-1024 lane
-- (falcon_job, campaign falcon-1024-gas-v1). It takes claims, proposals and publications and is
-- not the default. A signed-in Falcon-1024 score job names its own lead from it (0059). The
-- graph-only admitter admits its leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('ab8bf14d9a83ed33567876bc8a26c71cf2142519068dd9ada8d165c16bd077f7', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);

-- 0061: register the ML-DSA-44 and ML-DSA-87 research graphs (postquantum.provably.fast).
--
-- Two graph-only campaigns, campaigns/ml-dsa-44-gas-graph-v1/campaign.json and
-- campaigns/ml-dsa-87-gas-graph-v1/campaign.json (digest = sha256 of each's canonical JSON), name
-- no evaluator campaign: their gas results come from the ML-DSA lanes (falcon_job, campaigns
-- ml-dsa-44-gas-v1 and ml-dsa-87-gas-v1). One graph per lane, as for Falcon (0056, 0060), because
-- a lead's verdict belongs to one lane. Each takes claims, proposals and publications and is not
-- the default. A signed-in ML-DSA score job names its own lead from its lane's graph (0059). The
-- graph-only admitter admits their leads (campaigns/graph-campaigns.json).

INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('8c33f242de73c46f5f4780c8a18429fb9518fcd9859768c8487c6c834520bc59', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);
INSERT INTO research_graph_campaign (campaign_digest, is_default, registered_at)
VALUES ('cc09c3e8b2de132c8268e7058dd440e1126a8f26f98ae3f5ca5f45813e0e23cd', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);

-- quantum.provably.fast's held-out seeds (migration 0068): each seed's SHA-256 is committed when it
-- starts and the seed published when it retires.
CREATE TABLE quantum_seed (
  number INTEGER PRIMARY KEY CHECK (number >= 1),
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  seed TEXT CHECK (seed IS NULL OR (length(seed) = 64 AND seed NOT GLOB '*[^0-9a-f]*')),
  committed_at INTEGER,
  retired_at INTEGER,
  CHECK ((seed IS NULL) = (retired_at IS NULL))
);
