-- Bind every approved device authorization and CLI grant to the exact
-- append-only GitHub observation visible during browser approval.
ALTER TABLE device_authorization ADD COLUMN observation_binding_sequence INTEGER
  REFERENCES github_observation(binding_sequence);
ALTER TABLE participation_grant ADD COLUMN observation_binding_sequence INTEGER
  REFERENCES github_observation(binding_sequence);
