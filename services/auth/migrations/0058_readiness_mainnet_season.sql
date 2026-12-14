-- 0058: the evaluator registers the mainnet season's campaign.
--
-- 0046 let the readiness row name the memory, provable and 100-bit seasons' campaigns. The mainnet
-- season (stwo-privacy-mainnet-whole-proof-v1, step three) registers its own at its first rotation,
-- and the CHECK would refuse it, as it refused the 100-bit season's on 2026-10-13. SQLite cannot
-- widen a CHECK in place, so the one-row table is rebuilt with the same columns, in the same
-- order, and its row copied. No trigger or view reads it since 0037.
CREATE TABLE internal_proof_readiness_0058 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  campaign_id TEXT NOT NULL CHECK (campaign_id IN (
    'stwo-privacy-whole-proof-internal-v1', 'stwo-privacy-provable-whole-proof-v1',
    'stwo-privacy-provable-100-whole-proof-v1', 'stwo-privacy-mainnet-whole-proof-v1'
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

INSERT INTO internal_proof_readiness_0058 (id, campaign_id, campaign_digest, policy_digest,
  scorer_digest, registered_at, expires_at, source_map_digest)
SELECT id, campaign_id, campaign_digest, policy_digest, scorer_digest, registered_at, expires_at,
  source_map_digest FROM internal_proof_readiness;

DROP TABLE internal_proof_readiness;
ALTER TABLE internal_proof_readiness_0058 RENAME TO internal_proof_readiness;
