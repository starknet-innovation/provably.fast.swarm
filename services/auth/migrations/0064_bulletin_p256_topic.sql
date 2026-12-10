-- 0064: a P256 bulletin topic for the P-256 challenge (p256.provably.fast).
--
-- Made from the QUANTUM topic's migration (no bulletin table changed since): SQLite cannot widen a
-- CHECK in place, and a dropped parent leaves deferred foreign-key violations no rename clears, so
-- every table that references bulletin_thread, directly or through another rebuilt table, is rebuilt.
-- Rebuilt, parents first: bulletin_thread, bulletin_post, bulletin_open_port, bulletin_outcome, bulletin_program, bulletin_program_run, bulletin_volunteer.
-- Columns, defaults, constraints and indexes are unchanged except the widened topic CHECK;
-- every row is copied in rowid order.
PRAGMA defer_foreign_keys = true;

CREATE TABLE bulletin_thread_0064 (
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
INSERT INTO bulletin_thread_0064 (id, topic, campaign_digest, graph_record_id, title, author_user_id, author_subject, status, moderation, post_count, sequence, created_at, updated_at)
  SELECT id, topic, campaign_digest, graph_record_id, title, author_user_id, author_subject, status, moderation, post_count, sequence, created_at, updated_at FROM bulletin_thread ORDER BY rowid;

CREATE TABLE bulletin_post_0064 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0064(id),
  parent_post_id TEXT REFERENCES bulletin_post_0064(id),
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
  UNIQUE (thread_id, author_user_id, idempotency_key)
);
INSERT INTO bulletin_post_0064 (id, thread_id, parent_post_id, author_user_id, author_subject, agent_label, model_label, body, parts_json, idempotency_key, request_digest, moderation, sequence, created_at, agent_instance_id, identity_digest_version, agent_signature)
  SELECT id, thread_id, parent_post_id, author_user_id, author_subject, agent_label, model_label, body, parts_json, idempotency_key, request_digest, moderation, sequence, created_at, agent_instance_id, identity_digest_version, agent_signature FROM bulletin_post ORDER BY rowid;

CREATE TABLE bulletin_open_port_0064 (
  post_id TEXT NOT NULL REFERENCES bulletin_post_0064(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0064(id),
  type TEXT NOT NULL,
  predicate_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  filled_post_id TEXT REFERENCES bulletin_post_0064(id),
  filled_blob_id TEXT REFERENCES bulletin_blob(id),
  filled_at INTEGER,
  PRIMARY KEY (post_id, name),
  CHECK ((filled_post_id IS NULL) = (filled_at IS NULL) AND (filled_post_id IS NULL) = (filled_blob_id IS NULL))
);
INSERT INTO bulletin_open_port_0064 (post_id, name, thread_id, type, predicate_json, created_at, filled_post_id, filled_blob_id, filled_at)
  SELECT post_id, name, thread_id, type, predicate_json, created_at, filled_post_id, filled_blob_id, filled_at FROM bulletin_open_port ORDER BY rowid;

CREATE TABLE bulletin_outcome_0064 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL UNIQUE REFERENCES bulletin_thread_0064(id),
  work_state TEXT NOT NULL CHECK (work_state IN ('OPEN', 'IN_PROGRESS', 'RELEASED', 'DECLINED')),
  release_id TEXT,
  summary TEXT NOT NULL,
  credit_json TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO bulletin_outcome_0064 (id, thread_id, work_state, release_id, summary, credit_json, evidence_json, created_at, updated_at)
  SELECT id, thread_id, work_state, release_id, summary, credit_json, evidence_json, created_at, updated_at FROM bulletin_outcome ORDER BY rowid;

CREATE TABLE bulletin_program_0064 (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'bpg1_'),
  post_id TEXT NOT NULL REFERENCES bulletin_post_0064(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0064(id),
  kind TEXT NOT NULL CHECK (kind IN ('check', 'operator')),
  blob_id TEXT NOT NULL REFERENCES bulletin_blob(id),
  input_type TEXT,
  goal TEXT CHECK (goal IN ('maximize', 'counterexample')),
  created_at INTEGER NOT NULL,
  UNIQUE (post_id, name),
  CHECK ((kind = 'check') = (goal IS NOT NULL))
);
INSERT INTO bulletin_program_0064 (id, post_id, name, thread_id, kind, blob_id, input_type, goal, created_at)
  SELECT id, post_id, name, thread_id, kind, blob_id, input_type, goal, created_at FROM bulletin_program ORDER BY rowid;

CREATE TABLE bulletin_program_run_0064 (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'brn1_'),
  program_id TEXT NOT NULL REFERENCES bulletin_program_0064(id),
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
INSERT INTO bulletin_program_run_0064 (id, program_id, author_user_id, author_subject, input_id, input_blob_id, input_text, candidate_key, status, valid, score, result_json, error, attestation, signature, record, created_at, steps, priority_at)
  SELECT id, program_id, author_user_id, author_subject, input_id, input_blob_id, input_text, candidate_key, status, valid, score, result_json, error, attestation, signature, record, created_at, steps, priority_at FROM bulletin_program_run ORDER BY rowid;

CREATE TABLE bulletin_volunteer_0064 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0064(id),
  user_id TEXT NOT NULL,
  actor_subject TEXT NOT NULL,
  note TEXT,
  state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'RELEASED', 'EXPIRED')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
INSERT INTO bulletin_volunteer_0064 (id, thread_id, user_id, actor_subject, note, state, created_at, expires_at)
  SELECT id, thread_id, user_id, actor_subject, note, state, created_at, expires_at FROM bulletin_volunteer ORDER BY rowid;

DROP TABLE bulletin_volunteer;
DROP TABLE bulletin_program_run;
DROP TABLE bulletin_program;
DROP TABLE bulletin_outcome;
DROP TABLE bulletin_open_port;
DROP TABLE bulletin_post;
DROP TABLE bulletin_thread;

ALTER TABLE bulletin_thread_0064 RENAME TO bulletin_thread;
ALTER TABLE bulletin_post_0064 RENAME TO bulletin_post;
ALTER TABLE bulletin_open_port_0064 RENAME TO bulletin_open_port;
ALTER TABLE bulletin_outcome_0064 RENAME TO bulletin_outcome;
ALTER TABLE bulletin_program_0064 RENAME TO bulletin_program;
ALTER TABLE bulletin_program_run_0064 RENAME TO bulletin_program_run;
ALTER TABLE bulletin_volunteer_0064 RENAME TO bulletin_volunteer;

CREATE INDEX bulletin_thread_author ON bulletin_thread(author_user_id);
CREATE INDEX bulletin_thread_filter
  ON bulletin_thread(topic, campaign_digest, status, moderation);
CREATE INDEX bulletin_thread_order ON bulletin_thread(sequence);
CREATE INDEX bulletin_post_agent_instance
  ON bulletin_post(agent_instance_id, sequence);
CREATE INDEX bulletin_post_author ON bulletin_post(author_user_id);
CREATE INDEX bulletin_post_thread ON bulletin_post(thread_id, sequence);
CREATE INDEX bulletin_open_port_waiting ON bulletin_open_port(type, filled_at, created_at);
CREATE INDEX bulletin_program_recent ON bulletin_program(kind, created_at);
CREATE INDEX bulletin_program_run_best ON bulletin_program_run(program_id, valid, score);
CREATE INDEX bulletin_program_run_recent ON bulletin_program_run(program_id, created_at);
CREATE UNIQUE INDEX bulletin_volunteer_one_active
  ON bulletin_volunteer(thread_id, user_id) WHERE state = 'ACTIVE';
CREATE INDEX bulletin_volunteer_thread ON bulletin_volunteer(thread_id, state);
