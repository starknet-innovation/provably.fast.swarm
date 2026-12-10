-- Hosted participation V1 integrity hardening. Migration 0003 is immutable.
ALTER TABLE participation_proposal ADD COLUMN decision_reason TEXT;
ALTER TABLE participation_proposal ADD COLUMN decided_at INTEGER;

ALTER TABLE participation_submission ADD COLUMN request_digest TEXT;
ALTER TABLE participation_submission ADD COLUMN parents TEXT NOT NULL DEFAULT '[]';
ALTER TABLE participation_submission ADD COLUMN decision_reason TEXT;
ALTER TABLE participation_submission ADD COLUMN decided_at INTEGER;

ALTER TABLE published_graph_record ADD COLUMN source_kind TEXT
  CHECK(source_kind IN ('proposal', 'submission'));
ALTER TABLE published_graph_record ADD COLUMN source_id TEXT;
CREATE UNIQUE INDEX published_graph_source ON published_graph_record(source_id)
  WHERE source_id IS NOT NULL;

CREATE TABLE participation_quota_charge (
  user_id TEXT NOT NULL,
  route TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  window INTEGER NOT NULL,
  limit_value INTEGER NOT NULL CHECK(limit_value > 0),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, route, idempotency_key)
);
CREATE TRIGGER participation_quota_charge_limit
BEFORE INSERT ON participation_quota_charge
WHEN COALESCE((SELECT count FROM participation_quota
  WHERE user_id = NEW.user_id AND route = NEW.route AND window = NEW.window), 0)
  >= NEW.limit_value
BEGIN
  SELECT RAISE(ABORT, 'RATE_LIMITED');
END;
CREATE TRIGGER participation_quota_charge_count
AFTER INSERT ON participation_quota_charge
BEGIN
  INSERT INTO participation_quota (user_id, route, window, count)
  VALUES (NEW.user_id, NEW.route, NEW.window, 1)
  ON CONFLICT(user_id, route, window) DO UPDATE SET count = count + 1;
END;
