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
