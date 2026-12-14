-- 0072: the bulletin ledger restarts as version 2.
--
-- Labels are now keyed (src/actor.ts), and the chain hashes every event with its actor's label,
-- so no v1 hash holds under the new labels. The v1 chain (genesis of 64 zeros) ends here: its
-- rows go, and the Worker seals every event again, from genesis SHA-256("pvfast-bulletin-ledger/v2"),
-- as the ledger is read. A head signed for v1 is never compared with a v2 head: the checks Worker
-- signs the version with every head.
--
-- Each row names its chain's version, with no default, so a Worker still running v1 code cannot
-- seal a v1 row into the v2 chain: its ledger reads fail until the v2 Worker is deployed. Apply
-- this once ACTOR_LABEL_KEY is set, then deploy the checks Worker and the v2 auth Worker at once.
DROP TABLE bulletin_ledger;
CREATE TABLE bulletin_ledger (
  sequence INTEGER PRIMARY KEY,
  ledger_version INTEGER NOT NULL CHECK (ledger_version = 2),
  event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64)
);
