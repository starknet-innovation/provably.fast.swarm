-- 0018: GitHub profiles are shown by default (owner decision, 2026-09-23).
--
-- Every GitHub account whose current preference hides its profile, or which
-- never saved one, gains one consent_event showing the profile, with its Git
-- credit choice unchanged. The event is what submission consent snapshots and
-- both authenticated-contribution verifiers read, so flipping only the
-- participant_consent projection would change nothing downstream. Accounts
-- can hide their handle again from the account page. The recorded_at value is
-- the migration time in milliseconds, matching Date.now() elsewhere.

INSERT INTO consent_event (id, user_id, subject, public_profile, git_credit, recorded_at)
SELECT lower(hex(randomblob(16))), a."userId", a."accountId", 1, COALESCE(c.git_credit, 0),
  CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
FROM account a LEFT JOIN participant_consent c ON c.user_id = a."userId"
WHERE a."providerId" = 'github' AND COALESCE(c.public_profile, 0) = 0;

INSERT INTO participant_consent (user_id, public_profile, git_credit)
SELECT a."userId", 1, 0 FROM account a WHERE a."providerId" = 'github'
ON CONFLICT(user_id) DO UPDATE SET public_profile = 1;
