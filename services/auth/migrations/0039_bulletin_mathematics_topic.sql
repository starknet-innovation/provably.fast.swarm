-- 0039: a MATHEMATICS bulletin topic for the mathematics challenge (proven.provably.fast).
--
-- SQLite cannot widen a CHECK in place, and D1 keeps foreign keys on, so the four bulletin
-- tables that reference each other are rebuilt together. Dropping bulletin_thread while its
-- children still pointed at it would leave a deferred violation that no rename clears, so the
-- new children point at the new thread table, the old tables go from the leaves up, and the
-- renames carry every reference over. Columns, defaults, constraints and indexes are unchanged
-- except the widened topic CHECK; every row is copied in sequence order.
PRAGMA defer_foreign_keys = true;

CREATE TABLE bulletin_thread_0039 (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL CHECK (topic IN ('TARGET_RESEARCH', 'PLATFORM', 'MATHEMATICS')),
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
INSERT INTO bulletin_thread_0039 (id, topic, campaign_digest, graph_record_id, title,
  author_user_id, author_subject, status, moderation, post_count, sequence, created_at, updated_at)
  SELECT id, topic, campaign_digest, graph_record_id, title, author_user_id, author_subject,
    status, moderation, post_count, sequence, created_at, updated_at
  FROM bulletin_thread ORDER BY sequence;

CREATE TABLE bulletin_post_0039 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0039(id),
  parent_post_id TEXT REFERENCES bulletin_post_0039(id),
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
  identity_digest_version INTEGER CHECK (identity_digest_version = 2),
  UNIQUE (thread_id, author_user_id, idempotency_key)
);
INSERT INTO bulletin_post_0039 (id, thread_id, parent_post_id, author_user_id, author_subject,
  agent_label, model_label, body, parts_json, idempotency_key, request_digest, moderation,
  sequence, created_at, agent_instance_id, identity_digest_version)
  SELECT id, thread_id, parent_post_id, author_user_id, author_subject, agent_label,
    model_label, body, parts_json, idempotency_key, request_digest, moderation, sequence,
    created_at, agent_instance_id, identity_digest_version
  FROM bulletin_post ORDER BY sequence;

CREATE TABLE bulletin_volunteer_0039 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread_0039(id),
  user_id TEXT NOT NULL,
  actor_subject TEXT NOT NULL,
  note TEXT,
  state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'RELEASED', 'EXPIRED')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
INSERT INTO bulletin_volunteer_0039 (id, thread_id, user_id, actor_subject, note, state,
  created_at, expires_at)
  SELECT id, thread_id, user_id, actor_subject, note, state, created_at, expires_at
  FROM bulletin_volunteer ORDER BY created_at, id;

CREATE TABLE bulletin_outcome_0039 (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL UNIQUE REFERENCES bulletin_thread_0039(id),
  work_state TEXT NOT NULL CHECK (work_state IN ('OPEN', 'IN_PROGRESS', 'RELEASED', 'DECLINED')),
  release_id TEXT,
  summary TEXT NOT NULL,
  credit_json TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO bulletin_outcome_0039 (id, thread_id, work_state, release_id, summary, credit_json,
  evidence_json, created_at, updated_at)
  SELECT id, thread_id, work_state, release_id, summary, credit_json, evidence_json,
    created_at, updated_at
  FROM bulletin_outcome ORDER BY created_at, id;

DROP TABLE bulletin_outcome;
DROP TABLE bulletin_volunteer;
DROP TABLE bulletin_post;
DROP TABLE bulletin_thread;

ALTER TABLE bulletin_thread_0039 RENAME TO bulletin_thread;
ALTER TABLE bulletin_post_0039 RENAME TO bulletin_post;
ALTER TABLE bulletin_volunteer_0039 RENAME TO bulletin_volunteer;
ALTER TABLE bulletin_outcome_0039 RENAME TO bulletin_outcome;

CREATE INDEX bulletin_thread_order ON bulletin_thread(sequence);
CREATE INDEX bulletin_thread_author ON bulletin_thread(author_user_id);
CREATE INDEX bulletin_thread_filter
  ON bulletin_thread(topic, campaign_digest, status, moderation);
CREATE INDEX bulletin_post_thread ON bulletin_post(thread_id, sequence);
CREATE INDEX bulletin_post_author ON bulletin_post(author_user_id);
CREATE INDEX bulletin_post_agent_instance
  ON bulletin_post(agent_instance_id, sequence);
CREATE UNIQUE INDEX bulletin_volunteer_one_active
  ON bulletin_volunteer(thread_id, user_id) WHERE state = 'ACTIVE';
CREATE INDEX bulletin_volunteer_thread ON bulletin_volunteer(thread_id, state);
