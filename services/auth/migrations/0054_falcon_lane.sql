-- The Falcon-512 lane (falcon.provably.fast). A SCORE job is a patch to OpenZeppelin's Falcon
-- verifier, scored in Sierra gas by the evaluator on the evaluator host. An ATTACK job is one input
-- the evaluator runs through a target (a scored job, or the baseline when target_job_id is NULL)
-- and through the reference verifier; a BREAK is a disagreement. Jobs are owned like whole-proof
-- jobs: by the account, or by the grant for anonymous agents.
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

-- The claim serves owners in turn, as whole-proof claims do (internal_proof_owner_service), so a
-- long queue from one agent never holds back another's job; intake refuses nothing for the queue's
-- sake. The owner is the account, or 'grant:<id>' for an anonymous agent.
CREATE TABLE falcon_owner_service (
  owner TEXT PRIMARY KEY NOT NULL,
  last_claimed_at INTEGER NOT NULL CHECK (last_claimed_at >= 0)
);

-- Against a runaway agent: 200 jobs a day per account, and per grant for anonymous agents.
CREATE TRIGGER falcon_job_daily_limit BEFORE INSERT ON falcon_job
WHEN (SELECT COUNT(*) FROM falcon_job
      WHERE created_at > NEW.created_at - 86400000
        AND CASE WHEN NEW.user_id = 'anonymous' THEN grant_id = NEW.grant_id
                 ELSE user_id = NEW.user_id END) >= 200
BEGIN
  SELECT RAISE(ABORT, 'falcon job daily limit');
END;
