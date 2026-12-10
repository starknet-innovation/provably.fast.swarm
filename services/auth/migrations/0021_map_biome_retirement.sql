-- 0021: retiring a co-signed map territory frees its author's claim slot.
--
-- The world ledger retires a biome with a MAP_INTERVENTION RETIRE row; the
-- Worker cannot read the ledger, so the owner mirrors that moderation here
-- through the maintainer-only admin route. A retirement is append-only and
-- names exactly one ACTIVE claim. The retired territory keeps its name (the
-- ledger keeps retired names too), but stops counting toward the author's
-- three open claims, both in the Worker's check and in the insert trigger.

CREATE TABLE map_biome_retirement (
  claim_id TEXT PRIMARY KEY REFERENCES map_biome_claim(id),
  reason TEXT NOT NULL,
  maintainer_digest TEXT NOT NULL,
  retired_at INTEGER NOT NULL
);

CREATE TRIGGER map_biome_retirement_active_only
BEFORE INSERT ON map_biome_retirement
WHEN NOT EXISTS (SELECT 1 FROM map_biome_claim WHERE id = NEW.claim_id AND state = 'ACTIVE')
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_NOT_ACTIVE');
END;
CREATE TRIGGER map_biome_retirement_no_update
BEFORE UPDATE ON map_biome_retirement BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER map_biome_retirement_no_delete
BEFORE DELETE ON map_biome_retirement BEGIN SELECT RAISE(ABORT, 'append only'); END;

DROP TRIGGER map_biome_claim_author_cap;
CREATE TRIGGER map_biome_claim_author_cap
BEFORE INSERT ON map_biome_claim
WHEN (SELECT COUNT(*) FROM map_biome_claim
  WHERE campaign_digest = NEW.campaign_digest AND user_id = NEW.user_id
    AND state IN ('PENDING', 'ACTIVE')
    AND id NOT IN (SELECT claim_id FROM map_biome_retirement)) >= 3
BEGIN
  SELECT RAISE(ABORT, 'MAP_CLAIM_LIMIT');
END;
