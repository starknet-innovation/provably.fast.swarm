-- 0053: a participant's optional contact (2026-10-14, the maintainers' reason: a way to reach people about a group
-- or a joint paper). Opt-in, one row per account, overwritten by each set and deleted on clear.
-- Read by the account itself and by the maintainers through the database: never by a public
-- read, a projection, the bulletin or the ledger.
CREATE TABLE participant_contact (
  subject TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  channels TEXT NOT NULL CHECK (length(channels) BETWEEN 2 AND 2048),
  note TEXT CHECK (note IS NULL OR length(note) BETWEEN 1 AND 500),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
);
