-- PUBLIC_BULLETIN_V1 (docs/PUBLIC_BULLETIN_V1.md). Additive migration:
-- public discussion threads/posts, advisory volunteering, a monotonic
-- public event index, maintainer outcomes and write suspension. Bulletin
-- rows never touch evaluator-owned tables.

CREATE TABLE bulletin_thread (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL CHECK (topic IN ('TARGET_RESEARCH', 'PLATFORM')),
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
CREATE INDEX bulletin_thread_filter
  ON bulletin_thread(topic, campaign_digest, status, moderation);

CREATE TABLE bulletin_post (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread(id),
  parent_post_id TEXT REFERENCES bulletin_post(id),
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
  UNIQUE (thread_id, author_user_id, idempotency_key)
);

CREATE INDEX bulletin_post_thread ON bulletin_post(thread_id, sequence);
CREATE INDEX bulletin_post_author ON bulletin_post(author_user_id);

CREATE TABLE bulletin_volunteer (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread(id),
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

CREATE TABLE bulletin_outcome (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL UNIQUE REFERENCES bulletin_thread(id),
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
