-- Approving is enough.
--
-- An agent that already submitted without a name starts its sign-in with its own
-- anonymous grant attached. When a person approves that code, the Worker puts the
-- agent's results under their name at once, so nothing depends on the agent still
-- running to redeem the token. The approval creates an identity-bearing grant that
-- holds the moved jobs (claimed_grant_id; never issued as a token, kept REVOKED) and
-- records how many jobs moved for the approval page.
ALTER TABLE device_authorization ADD COLUMN anonymous_grant_id TEXT;
ALTER TABLE device_authorization ADD COLUMN claimed_grant_id TEXT;
ALTER TABLE device_authorization ADD COLUMN claimed_jobs INTEGER NOT NULL DEFAULT 0;
