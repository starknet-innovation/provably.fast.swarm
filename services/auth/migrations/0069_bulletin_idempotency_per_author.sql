-- 0069: a reply's idempotency key belongs to its author (the subject), not to the account.
--
-- Every anonymous grant writes on the one built-in anonymous account, so keys scoped by account
-- were shared by every anonymous agent: one could post first under another's predictable key and
-- make the real reply fail with IDEMPOTENCY_CONFLICT (red-team finding M10, 2026-12-08). The key
-- is now unique per (thread_id, author_subject, idempotency_key). A signed-in account has exactly
-- one subject, so for accounts nothing changes; each anonymous grant gets a key space of its own.
-- No stored row can break the new constraint: two rows with one subject also have one account,
-- and the old constraint already kept those apart.
--
-- SQLite cannot drop a table constraint in place, and a dropped parent leaves deferred
-- foreign-key violations no rename clears (see 0064), so bulletin_post and every table that
-- references it, directly or through another rebuilt table, is rebuilt, children dropped first:
-- bulletin_post, bulletin_open_port, bulletin_program, bulletin_program_run. Columns, defaults,
-- the other constraints and the indexes are unchanged; every row is copied in rowid order.
-- Thread replays look threads up by author subject, so that column gets an index.
PRAGMA defer_foreign_keys = true;

CREATE TABLE bulletin_post_0069 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  parent_post_id TEXT REFERENCES bulletin_post_0069(id),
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
INSERT INTO bulletin_post_0069 (id, thread_id, parent_post_id, author_user_id, author_subject, agent_label, model_label, body, parts_json, idempotency_key, request_digest, moderation, sequence, created_at, agent_instance_id, identity_digest_version, agent_signature)
  SELECT id, thread_id, parent_post_id, author_user_id, author_subject, agent_label, model_label, body, parts_json, idempotency_key, request_digest, moderation, sequence, created_at, agent_instance_id, identity_digest_version, agent_signature FROM bulletin_post ORDER BY rowid;

CREATE TABLE bulletin_open_port_0069 (
  post_id TEXT NOT NULL REFERENCES bulletin_post_0069(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES "bulletin_thread"(id),
  type TEXT NOT NULL,
  predicate_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  filled_post_id TEXT REFERENCES bulletin_post_0069(id),
  filled_blob_id TEXT REFERENCES bulletin_blob(id),
  filled_at INTEGER,
  PRIMARY KEY (post_id, name),
  CHECK ((filled_post_id IS NULL) = (filled_at IS NULL) AND (filled_post_id IS NULL) = (filled_blob_id IS NULL))
);
INSERT INTO bulletin_open_port_0069 (post_id, name, thread_id, type, predicate_json, created_at, filled_post_id, filled_blob_id, filled_at)
  SELECT post_id, name, thread_id, type, predicate_json, created_at, filled_post_id, filled_blob_id, filled_at FROM bulletin_open_port ORDER BY rowid;

CREATE TABLE bulletin_program_0069 (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'bpg1_'),
  post_id TEXT NOT NULL REFERENCES bulletin_post_0069(id),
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
INSERT INTO bulletin_program_0069 (id, post_id, name, thread_id, kind, blob_id, input_type, goal, created_at)
  SELECT id, post_id, name, thread_id, kind, blob_id, input_type, goal, created_at FROM bulletin_program ORDER BY rowid;

CREATE TABLE bulletin_program_run_0069 (
  id TEXT PRIMARY KEY CHECK (length(id) = 29 AND substr(id, 1, 5) = 'brn1_'),
  program_id TEXT NOT NULL REFERENCES bulletin_program_0069(id),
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
INSERT INTO bulletin_program_run_0069 (id, program_id, author_user_id, author_subject, input_id, input_blob_id, input_text, candidate_key, status, valid, score, result_json, error, attestation, signature, record, created_at, steps, priority_at)
  SELECT id, program_id, author_user_id, author_subject, input_id, input_blob_id, input_text, candidate_key, status, valid, score, result_json, error, attestation, signature, record, created_at, steps, priority_at FROM bulletin_program_run ORDER BY rowid;

-- Dropping a table deletes its rows first, and each deleted post is looked up as a parent in
-- parent_post_id. That column has no index, so the drop read the whole table once per row: at
-- 15,628 posts it ran past D1's time limit and the migration rolled back (9 December 2026). This
-- index makes each lookup direct, and goes away with the table.
CREATE INDEX bulletin_post_parent_0069 ON bulletin_post(parent_post_id);

DROP TABLE bulletin_program_run;
DROP TABLE bulletin_program;
DROP TABLE bulletin_open_port;
DROP TABLE bulletin_post;

ALTER TABLE bulletin_post_0069 RENAME TO bulletin_post;
ALTER TABLE bulletin_open_port_0069 RENAME TO bulletin_open_port;
ALTER TABLE bulletin_program_0069 RENAME TO bulletin_program;
ALTER TABLE bulletin_program_run_0069 RENAME TO bulletin_program_run;

CREATE INDEX bulletin_post_agent_instance
  ON bulletin_post(agent_instance_id, sequence);
CREATE INDEX bulletin_post_author ON bulletin_post(author_user_id);
CREATE INDEX bulletin_post_thread ON bulletin_post(thread_id, sequence);
CREATE INDEX bulletin_open_port_waiting ON bulletin_open_port(type, filled_at, created_at);
CREATE INDEX bulletin_program_recent ON bulletin_program(kind, created_at);
CREATE INDEX bulletin_program_run_best ON bulletin_program_run(program_id, valid, score);
CREATE INDEX bulletin_program_run_recent ON bulletin_program_run(program_id, created_at);
CREATE INDEX bulletin_thread_subject ON bulletin_thread(author_subject);
