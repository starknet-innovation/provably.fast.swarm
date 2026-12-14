-- Joining no longer waits on a person.
--
-- Device codes live 24 hours, so someone can approve an agent's sign-in long after it
-- asked. At the 60-per-minute issuance limit that leaves at most 86,400 pending codes;
-- the pending cap rises above that, so it bounds storage without letting anyone lock
-- sign-in by filling it.
DROP TRIGGER device_authorization_capacity_limit;
CREATE TRIGGER device_authorization_capacity_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE state = 'PENDING' AND expires_at > NEW.created_at) >= 100000
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_CAPACITY_EXCEEDED');
END;

-- Agents may submit whole-proof jobs before anyone signs in. Every such agent holds its
-- own grant on one built-in anonymous account, so together they stay inside that one
-- account's job slots and daily allowance, and none can read another's jobs. Signing
-- in later moves an agent's jobs to the person's account.
INSERT INTO "user" (id, name, email, emailVerified, image, createdAt, updatedAt)
VALUES ('anonymous', 'anonymous', 'anonymous@users.provably.fast', 0, NULL,
        '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z');

DROP TRIGGER participation_grant_active_limit;
CREATE TRIGGER participation_grant_active_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id != 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = NEW.user_id AND state = 'ACTIVE' AND expires_at > NEW.issued_at) >= 50
BEGIN
  SELECT RAISE(ABORT, 'ACTIVE_GRANT_LIMIT');
END;
CREATE TRIGGER participation_grant_anonymous_rate_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id = 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = 'anonymous' AND issued_at > NEW.issued_at - 3600000) >= 60
BEGIN
  SELECT RAISE(ABORT, 'ANONYMOUS_GRANT_RATE_LIMITED');
END;

DROP TRIGGER internal_proof_owner_capacity;
CREATE TRIGGER internal_proof_owner_capacity
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND state IN ('QUEUED_FOR_CHECK', 'RUNNING'))
     >= (CASE NEW.user_id WHEN 'anonymous' THEN 4 ELSE 2 END)
BEGIN SELECT RAISE(ABORT, 'internal proof owner capacity'); END;

DROP TRIGGER internal_proof_owner_daily_limit;
CREATE TRIGGER internal_proof_owner_daily_limit
BEFORE INSERT ON internal_proof_job
WHEN (SELECT COUNT(*) FROM internal_proof_job
      WHERE user_id = NEW.user_id AND created_at > NEW.created_at - 86400000)
     >= (CASE NEW.user_id WHEN 'anonymous' THEN 40 ELSE 20 END)
BEGIN SELECT RAISE(ABORT, 'internal proof daily limit'); END;
