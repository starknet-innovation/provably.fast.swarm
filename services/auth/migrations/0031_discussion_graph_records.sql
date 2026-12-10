-- 0031: discussion threads, outcomes and cited replies as graph nodes (#349).
--
-- One row per published DISCUSSION_* record, naming the bulletin row it
-- stands for and the body_digest the Worker computed from that row when it
-- wrote the record. The body itself stays in the bulletin tables, where it
-- can be hidden or erased; these rows and the graph never change when it is.
-- A thread and a reply each become at most one node; an outcome becomes one
-- node per distinct retained outcome content. Rows are append-only. They
-- carry no foreign key to the bulletin rows, so erasing a post is never
-- blocked by the fact that it was once published as a node.

CREATE TABLE discussion_graph_record (
  record_id TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('DISCUSSION_THREAD', 'DISCUSSION_REPLY', 'DISCUSSION_OUTCOME')),
  thread_id TEXT NOT NULL,
  post_id TEXT,
  body_digest TEXT NOT NULL
    CHECK(length(body_digest) = 64 AND body_digest NOT GLOB '*[^0-9a-f]*'),
  CHECK((kind = 'DISCUSSION_REPLY') = (post_id IS NOT NULL))
);

CREATE UNIQUE INDEX discussion_graph_thread ON discussion_graph_record(thread_id)
  WHERE kind = 'DISCUSSION_THREAD';
CREATE UNIQUE INDEX discussion_graph_reply ON discussion_graph_record(post_id)
  WHERE kind = 'DISCUSSION_REPLY';
CREATE UNIQUE INDEX discussion_graph_outcome ON discussion_graph_record(thread_id, body_digest)
  WHERE kind = 'DISCUSSION_OUTCOME';

CREATE TRIGGER discussion_graph_record_immutable
BEFORE UPDATE ON discussion_graph_record
BEGIN
  SELECT RAISE(ABORT, 'discussion graph link immutable');
END;

CREATE TRIGGER discussion_graph_record_retained
BEFORE DELETE ON discussion_graph_record
BEGIN
  SELECT RAISE(ABORT, 'discussion graph link immutable');
END;
