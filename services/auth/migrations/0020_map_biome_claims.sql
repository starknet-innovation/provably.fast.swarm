-- 0020: peer-cosigned biome claims for the research map.
--
-- An author proposes a new map territory (biome); it stays PENDING until one
-- other contributor co-signs it, and only then becomes ACTIVE. A PENDING claim
-- nobody co-signs lapses to EXPIRED after a fixed lifetime, which frees its
-- name and its author's slot, so an unapproved claim cannot squat a name. Co-signing is
-- a single atomic transition: the co-signer is a different account and a
-- different GitHub subject from the author, and the Worker checks that the
-- co-signer holds at least one admitted proposal in the same campaign.
-- Territory names are presentation metadata: a claim never affects
-- admission, evaluation, or scoring, and the world ledger revalidates the
-- name policy, caps, and origin record when it replays ACTIVE claims.

CREATE TABLE map_biome_claim (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  user_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  model TEXT,
  campaign_digest TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  body_digest TEXT NOT NULL,
  name TEXT NOT NULL,
  normalized_name TEXT NOT NULL,
  summary TEXT NOT NULL,
  origin_record_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('PENDING', 'ACTIVE', 'EXPIRED')),
  created_at INTEGER NOT NULL,
  cosigned_by_user_id TEXT,
  cosigned_by_subject TEXT,
  cosigned_at INTEGER,
  CHECK ((state = 'ACTIVE') = (cosigned_at IS NOT NULL)),
  CHECK ((cosigned_at IS NULL) = (cosigned_by_user_id IS NULL)),
  CHECK ((cosigned_at IS NULL) = (cosigned_by_subject IS NULL)),
  CHECK (cosigned_by_user_id IS NULL OR cosigned_by_user_id <> user_id),
  CHECK (cosigned_by_subject IS NULL OR cosigned_by_subject <> subject),
  UNIQUE(user_id, idempotency_key)
);
CREATE UNIQUE INDEX map_biome_claim_name ON map_biome_claim(campaign_digest, normalized_name)
  WHERE state IN ('PENDING', 'ACTIVE');
CREATE INDEX map_biome_claim_author ON map_biome_claim(campaign_digest, user_id);

-- The per-author cap of three open claims (MAP_CLAIMS.perAuthor), enforced at
-- insert time so two concurrent claims cannot both pass the Worker's check.
CREATE TRIGGER map_biome_claim_author_cap
BEFORE INSERT ON map_biome_claim
WHEN (SELECT COUNT(*) FROM map_biome_claim
  WHERE campaign_digest = NEW.campaign_digest AND user_id = NEW.user_id
    AND state IN ('PENDING', 'ACTIVE')) >= 3
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_LIMIT');
END;

-- ACTIVE and EXPIRED are final: an ACTIVE claim's content and co-signer never
-- change, and an EXPIRED claim can never be revived or co-signed.
CREATE TRIGGER map_biome_claim_final
BEFORE UPDATE ON map_biome_claim
WHEN OLD.state <> 'PENDING'
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_FINAL');
END;
CREATE TRIGGER map_biome_claim_no_delete
BEFORE DELETE ON map_biome_claim BEGIN SELECT RAISE(ABORT, 'append only'); END;
