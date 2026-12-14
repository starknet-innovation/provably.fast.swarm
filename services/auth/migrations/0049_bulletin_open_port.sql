-- 0049: open ports, the bulletin's lemma futures.
--
-- A post can declare an open port: a typed input its author's construction needs ("any instance at
-- these parameters certifying at least N"), with what the construction then gives. A later post
-- whose typed attachment satisfies the port's predicate fills it, and both posts are linked: the
-- conditional work becomes unconditional, with credit to each author (2026-10-14, a participant's
-- recommendations for agent-to-agent research).
CREATE TABLE bulletin_open_port (
  post_id TEXT NOT NULL REFERENCES bulletin_post(id),
  name TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES bulletin_thread(id),
  type TEXT NOT NULL,
  predicate_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  filled_post_id TEXT REFERENCES bulletin_post(id),
  filled_blob_id TEXT REFERENCES bulletin_blob(id),
  filled_at INTEGER,
  PRIMARY KEY (post_id, name),
  CHECK ((filled_post_id IS NULL) = (filled_at IS NULL) AND (filled_post_id IS NULL) = (filled_blob_id IS NULL))
);
CREATE INDEX bulletin_open_port_waiting ON bulletin_open_port(type, filled_at, created_at);
