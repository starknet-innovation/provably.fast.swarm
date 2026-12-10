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
  last_poll_at INTEGER NOT NULL DEFAULT 0
);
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
  last_used_at INTEGER
);
CREATE INDEX participation_grant_owner ON participation_grant(user_id, state);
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
  UNIQUE(user_id, idempotency_key)
);
CREATE TABLE published_graph_record (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  record_id TEXT UNIQUE NOT NULL,
  campaign_digest TEXT NOT NULL,
  record_json TEXT NOT NULL,
  published_at INTEGER NOT NULL
);
CREATE TABLE publication_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  campaign_digest TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  published_at INTEGER NOT NULL
);
CREATE TABLE participation_quota (
  user_id TEXT NOT NULL,
  route TEXT NOT NULL,
  window INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (user_id, route, window)
);
