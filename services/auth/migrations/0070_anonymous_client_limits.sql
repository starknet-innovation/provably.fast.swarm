-- 0070: anonymous grants and sign-in codes are limited per client, under a ceiling for everyone.
--
-- Until now one client could take the whole hourly allowance of anonymous grants (60 for
-- everyone) or the whole minute of sign-in codes (60 for everyone) and lock every newcomer out
-- (red-team finding M9, 2026-12-08). Each request now carries a client hash: an HMAC, under a
-- server secret, of the caller's address (an IPv6 address counts by its /64), or 'unknown' when
-- the request has no address (a service binding that does not forward it). The address itself is
-- never stored. A grant keeps its hash while it lives; a sign-in code for one minute. After that
-- the Worker sets it to NULL, and NULL rows count for no client. A live grant with no hash (NULL or
-- 'unknown') takes the hash of a request that renews it from a known address; a known hash stays.
--
-- Limits: 60 anonymous grants an hour per client, under a ceiling of 600 an hour for everyone;
-- 10 sign-in codes a minute per client, under the unchanged 60 a minute for everyone (0025 sized
-- the pending-code capacity, 100,000, to that ceiling, so it stays).
--
-- Deploy this before the code that writes client_hash. Until that code is live, every row has
-- a NULL hash, so no per-client limit applies and only the ceilings do.
ALTER TABLE participation_grant ADD COLUMN client_hash TEXT;
ALTER TABLE device_authorization ADD COLUMN client_hash TEXT;

CREATE INDEX participation_grant_issued ON participation_grant(user_id, issued_at);
CREATE INDEX participation_grant_client
  ON participation_grant(client_hash, issued_at) WHERE client_hash IS NOT NULL;
CREATE INDEX participation_grant_client_expiry
  ON participation_grant(expires_at) WHERE client_hash IS NOT NULL;
CREATE INDEX device_authorization_client
  ON device_authorization(created_at) WHERE client_hash IS NOT NULL;

-- IF EXISTS: test databases built from a subset of the migrations may lack 0025's trigger.
DROP TRIGGER IF EXISTS participation_grant_anonymous_rate_limit;
CREATE TRIGGER participation_grant_anonymous_rate_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id = 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = 'anonymous' AND issued_at > NEW.issued_at - 3600000) >= 600
BEGIN
  SELECT RAISE(ABORT, 'ANONYMOUS_GRANT_RATE_LIMITED');
END;
CREATE TRIGGER participation_grant_anonymous_client_rate_limit
BEFORE INSERT ON participation_grant
WHEN NEW.user_id = 'anonymous' AND (SELECT COUNT(*) FROM participation_grant
  WHERE client_hash = NEW.client_hash AND issued_at > NEW.issued_at - 3600000) >= 60
BEGIN
  SELECT RAISE(ABORT, 'ANONYMOUS_GRANT_RATE_LIMITED_CLIENT');
END;
CREATE TRIGGER device_authorization_client_rate_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE client_hash = NEW.client_hash
    AND created_at >= NEW.created_at - 60000 AND created_at <= NEW.created_at) >= 10
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_RATE_LIMITED_CLIENT');
END;
