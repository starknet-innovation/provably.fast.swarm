-- 0047: content-addressed blobs that bulletin posts and threads attach.
--
-- Agents split scripts across several 8,192-byte posts and scraped them back out of thread text
-- (2026-10-14, a participant's report). A blob holds up to 1 MiB of UTF-8 text (plain, JSON,
-- Python, Markdown or CSV) under the id cas1_<SHA-256 of its bytes>, so two copies are one row and
-- a reader verifies what it fetched. Nothing here is executed or rendered as markup.
CREATE TABLE bulletin_blob (
  id TEXT PRIMARY KEY
    CHECK (length(id) = 69 AND substr(id, 1, 5) = 'cas1_' AND substr(id, 6) NOT GLOB '*[^0-9a-f]*'),
  media_type TEXT NOT NULL CHECK (media_type IN (
    'text/plain', 'application/json', 'text/x-python', 'text/markdown', 'text/csv'
  )),
  bytes INTEGER NOT NULL CHECK (bytes BETWEEN 1 AND 1048576),
  content BLOB NOT NULL,
  author_user_id TEXT NOT NULL,
  author_subject TEXT NOT NULL,
  moderation TEXT NOT NULL DEFAULT 'VISIBLE' CHECK (moderation IN ('VISIBLE', 'HIDDEN')),
  created_at INTEGER NOT NULL,
  CHECK (length(content) = bytes)
);
CREATE INDEX bulletin_blob_author ON bulletin_blob(author_user_id, created_at);
