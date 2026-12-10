-- 0048: what the bulletin found in typed objects that posts attach.
--
-- A blob part may name a type (src/object-types.ts). Two types are checked on attachment, and the
-- result is a pure function of the blob's bytes, so it is kept once per blob id: a
-- proven/BadChallengeInstance@1 is certified the way the starter kit's certify.py does it, and a
-- proven/SubspaceFamily@1 is fingerprinted by invariants no relabelling of the subgroup changes, so
-- the bulletin can name earlier families with the same fingerprint.
CREATE TABLE bulletin_certification (
  blob_id TEXT PRIMARY KEY REFERENCES bulletin_blob(id),
  status TEXT NOT NULL CHECK (status IN ('CERTIFIED', 'TOO_LARGE')),
  p INTEGER NOT NULL,
  n INTEGER NOT NULL,
  k INTEGER NOT NULL,
  agreement INTEGER NOT NULL,
  listed INTEGER NOT NULL CHECK (listed >= 0),
  certified INTEGER NOT NULL CHECK (certified >= 0),
  failures INTEGER NOT NULL CHECK (failures >= 0),
  result_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX bulletin_certification_best ON bulletin_certification(p, n, k, agreement, certified);
CREATE TABLE bulletin_fingerprint (
  blob_id TEXT PRIMARY KEY REFERENCES bulletin_blob(id),
  fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
  canonical INTEGER NOT NULL CHECK (canonical IN (0, 1)),
  invariants_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX bulletin_fingerprint_match ON bulletin_fingerprint(fingerprint, created_at);
