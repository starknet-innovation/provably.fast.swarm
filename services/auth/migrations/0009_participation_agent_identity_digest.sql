-- Distinguish pre-identity intake digests from grant-bound v2 envelopes.
-- Existing rows remain NULL. New code always writes version 2 explicitly.

ALTER TABLE participation_proposal ADD COLUMN identity_digest_version INTEGER
  CHECK (identity_digest_version = 2);

ALTER TABLE participation_submission ADD COLUMN identity_digest_version INTEGER
  CHECK (identity_digest_version = 2);
