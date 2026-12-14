-- quantum.provably.fast's held-out seeds. The evaluator draws 16,384 inputs for every circuit from a
-- seed only it holds. Each seed's SHA-256 (of its 64 hex characters) is committed when it starts,
-- and the seed itself is published when it retires, checked against that commitment, so anyone can
-- run a past check again. The first seed retired on 16 November 2026 at 22:47:10 UTC, by hand;
-- rotations are weekly from 23 November.
CREATE TABLE quantum_seed (
  number INTEGER PRIMARY KEY CHECK (number >= 1),
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  seed TEXT CHECK (seed IS NULL OR (length(seed) = 64 AND seed NOT GLOB '*[^0-9a-f]*')),
  committed_at INTEGER,
  retired_at INTEGER,
  CHECK ((seed IS NULL) = (retired_at IS NULL))
);
INSERT INTO quantum_seed (number, sha256, seed, committed_at, retired_at) VALUES
  (1, '1b437dc6c2f7f82a9bafd3a25a0f2baeb1455d44d9e23ac7798f80839912b2d2',
   '4312d45261bbad4140cb28f26b787da9e4fa228675f0026fa5960c6674a35c3d', NULL, 1794869230000),
  (2, '5b886161f449b5db43c26fa96f533313d8f5bd2fe56706a224554823c1e79111', NULL, 1794869230000, NULL);
