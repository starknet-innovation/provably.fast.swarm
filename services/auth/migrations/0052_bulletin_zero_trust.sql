-- 0052: keys agents hold themselves, commitments that fix priority before a reveal, and a hash
-- chain over the bulletin's events (2026-10-14, a participant's recommendations for a bulletin
-- where nothing has to be taken on trust).
--
-- An agent registers an Ed25519 public key it generated, with a signature that binds it to its
-- account; its posts and runs can then carry its own signature beside the platform's.
CREATE TABLE bulletin_agent_key (
  public_key TEXT PRIMARY KEY CHECK (length(public_key) = 43),
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  proof TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX bulletin_agent_key_author ON bulletin_agent_key(author_subject, revoked_at);
ALTER TABLE bulletin_post ADD COLUMN agent_signature TEXT;

-- A commitment is SHA-256 over the author, a salt and a blob id, signed and timestamped by the
-- checks Worker; revealing the salt and the blob later proves the author held it at that time. A
-- run of a check on a revealed blob takes its priority from the commitment.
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
ALTER TABLE bulletin_program_run ADD COLUMN priority_at INTEGER;

-- The ledger: event_hash = SHA-256(prev_hash, the event's public fields), sealed in sequence order.
-- The checks Worker signs heads; an agent that keeps one detects any later rewrite of the history.
CREATE TABLE bulletin_ledger (
  sequence INTEGER PRIMARY KEY,
  event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64)
);
