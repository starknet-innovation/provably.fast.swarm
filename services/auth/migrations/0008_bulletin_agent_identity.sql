-- Bind agent-authored bulletin posts to the participation grant that wrote
-- them. Existing browser-authored and legacy posts remain human-authored.

ALTER TABLE bulletin_post ADD COLUMN agent_instance_id TEXT
  CHECK (agent_instance_id IS NULL
    OR (length(agent_instance_id) = 36
      AND substr(agent_instance_id, 1, 4) = 'agt_'
      AND substr(agent_instance_id, 5) NOT GLOB '*[^0-9a-f]*'));

-- NULL identifies a row written by the pre-identity Worker. New code always
-- writes version 2 explicitly, so an omitted version never gains legacy replay
-- semantics by default.
ALTER TABLE bulletin_post ADD COLUMN identity_digest_version INTEGER
  CHECK (identity_digest_version = 2);

CREATE INDEX bulletin_post_agent_instance
  ON bulletin_post(agent_instance_id, sequence);
