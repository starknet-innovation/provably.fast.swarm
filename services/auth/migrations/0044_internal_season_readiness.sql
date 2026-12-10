-- 0044: the evaluator registers either whole-proof season's campaign.
--
-- The readiness row could name only the memory season's campaign (0022's CHECK). The
-- provable-security season (issue #629) registers its own. SQLite cannot widen a CHECK in place,
-- so the one-row table is rebuilt with the same columns, in the same order, and its row copied.
-- No trigger or view reads it since 0037 dropped the last.
CREATE TABLE internal_proof_readiness_0044 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id IN (
    'stwo-privacy-whole-proof-internal-v1', 'stwo-privacy-provable-whole-proof-v1'
  )),
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  policy_digest TEXT NOT NULL CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
  scorer_digest TEXT NOT NULL CHECK (length(scorer_digest) = 64 AND scorer_digest NOT GLOB '*[^0-9a-f]*'),
  registered_at INTEGER NOT NULL CHECK (registered_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > registered_at AND expires_at <= registered_at + 120000),
  source_map_digest TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(source_map_digest) = 64 AND source_map_digest NOT GLOB '*[^0-9a-f]*')
);

INSERT INTO internal_proof_readiness_0044 (id, campaign_id, campaign_digest, policy_digest,
  scorer_digest, registered_at, expires_at, source_map_digest)
SELECT id, campaign_id, campaign_digest, policy_digest, scorer_digest, registered_at, expires_at,
  source_map_digest FROM internal_proof_readiness;

DROP TABLE internal_proof_readiness;
ALTER TABLE internal_proof_readiness_0044 RENAME TO internal_proof_readiness;
