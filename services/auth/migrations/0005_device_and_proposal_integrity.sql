-- Atomic device authorization and proposal snapshot integrity.
CREATE INDEX device_authorization_recent ON device_authorization(created_at);
CREATE TRIGGER device_authorization_rate_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE created_at >= NEW.created_at - 60000 AND created_at <= NEW.created_at) >= 60
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_RATE_LIMITED');
END;
CREATE TRIGGER device_authorization_capacity_limit
BEFORE INSERT ON device_authorization
WHEN (SELECT COUNT(*) FROM device_authorization
  WHERE state = 'PENDING' AND expires_at > NEW.created_at) >= 1000
BEGIN
  SELECT RAISE(ABORT, 'DEVICE_CAPACITY_EXCEEDED');
END;

CREATE TABLE device_authorization_preview (
  device_authorization_id TEXT NOT NULL REFERENCES device_authorization(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  previewed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (device_authorization_id, user_id)
);
CREATE INDEX device_authorization_preview_expiry
  ON device_authorization_preview(expires_at);

CREATE UNIQUE INDEX participation_grant_device
  ON participation_grant(device_authorization_id);
CREATE TRIGGER participation_grant_active_limit
BEFORE INSERT ON participation_grant
WHEN (SELECT COUNT(*) FROM participation_grant
  WHERE user_id = NEW.user_id AND state = 'ACTIVE' AND expires_at > NEW.issued_at) >= 50
BEGIN
  SELECT RAISE(ABORT, 'ACTIVE_GRANT_LIMIT');
END;

CREATE TRIGGER participation_claim_snapshot_guard
BEFORE INSERT ON participation_claim
WHEN NOT (
  (NEW.snapshot_id = 'EMPTY' AND NEW.kind = 'OPEN' AND NEW.record_id IS NULL
    AND NOT EXISTS (SELECT 1 FROM publication_state))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE id = 1
      AND campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
CREATE TRIGGER participation_claim_live_guard
BEFORE INSERT ON participation_claim
WHEN EXISTS (
  SELECT 1 FROM participation_claim
  WHERE campaign_digest = NEW.campaign_digest
    AND kind = NEW.kind
    AND record_id IS NEW.record_id
    AND expires_at > NEW.created_at
)
BEGIN
  SELECT RAISE(ABORT, 'LEASE_HELD');
END;

CREATE TRIGGER participation_proposal_snapshot_guard
BEFORE INSERT ON participation_proposal
WHEN NOT (
  (NEW.snapshot_id = 'EMPTY' AND NOT EXISTS (SELECT 1 FROM publication_state))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE id = 1
      AND campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
