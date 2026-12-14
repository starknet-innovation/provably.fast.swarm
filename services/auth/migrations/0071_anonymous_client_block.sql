-- 0071: a maintainer who suspends an anonymous writer also stops its client.
--
-- An anonymous writer could otherwise come back at once under a fresh grant and a fresh label
-- (red-team finding M9, 2026-12-08). Each row is a client (the keyed address hash of 0070) that
-- a maintainer's suspension of one anonymous writer stopped, that writer's subject, and when the
-- block ends. Two writers suspended from one client give two rows. While any of a client's rows
-- lasts, no anonymous grant is minted or renewed from that client, and every anonymous grant
-- minted from it needs a person; restoring a writer removes only that writer's row. 'unknown' is
-- never blocked: it is every request without an address at once. Deploy this before the code that
-- reads it.
CREATE TABLE anonymous_client_block (
  client_hash TEXT NOT NULL CHECK (client_hash <> 'unknown'),
  subject TEXT NOT NULL CHECK (substr(subject, 1, 10) = 'anonymous:'),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  PRIMARY KEY (client_hash, subject)
);
CREATE INDEX anonymous_client_block_subject ON anonymous_client_block(subject);
