-- 0030: the world ledger's biomes, mirrored for intake (#350).
--
-- A v2 record's biome tags must name ACTIVE biomes. The ledger (and the bim1_
-- IDs it derives) lives with the owner, not the Worker, so the admitter
-- mirrors every biome here through the maintainer-only admin route, replacing
-- a campaign's list on each sync. Intake refuses a tag whose biome is absent
-- or RETIRED; the admitter repeats the check against the ledger, which stays
-- the authority. Tags are navigation metadata, never evidence.

CREATE TABLE map_biome_registry (
  campaign_digest TEXT NOT NULL CHECK (length(campaign_digest) = 64),
  biome_id TEXT NOT NULL CHECK (length(biome_id) = 69 AND substr(biome_id, 1, 5) = 'bim1_'),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 48),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
  map_digest TEXT NOT NULL CHECK (length(map_digest) = 64),
  synced_at INTEGER NOT NULL,
  PRIMARY KEY (campaign_digest, biome_id)
);
