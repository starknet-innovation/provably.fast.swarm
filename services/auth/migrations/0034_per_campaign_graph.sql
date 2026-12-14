-- Per-campaign research graph (#461 step 2). The published graph and its
-- publication head are keyed by campaign_digest, and only campaigns in the
-- evaluator-owned registry may publish or take claims/proposals. Production
-- registers the campaign it already publishes (Challenge 1) as the default; a
-- fresh database registers nothing. Sequences stay exactly as stored, so every
-- existing snapshot id, page and cursor is unchanged.
CREATE TABLE research_graph_campaign (
  campaign_digest TEXT PRIMARY KEY
    CHECK (length(campaign_digest) = 64 AND campaign_digest NOT GLOB '*[^0-9a-f]*'),
  is_default INTEGER NOT NULL CHECK (is_default IN (0, 1)),
  registered_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX research_graph_campaign_default
  ON research_graph_campaign(is_default) WHERE is_default = 1;
INSERT INTO research_graph_campaign
  SELECT campaign_digest, 1, published_at FROM publication_state;

-- The 0005 guards read publication_state; drop them before the rebuild.
DROP TRIGGER participation_claim_snapshot_guard;
DROP TRIGGER participation_proposal_snapshot_guard;
DROP INDEX published_graph_source;

ALTER TABLE publication_state RENAME TO publication_state_0033;
CREATE TABLE publication_state (
  campaign_digest TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  published_at INTEGER NOT NULL
);
INSERT INTO publication_state (campaign_digest, snapshot_id, sequence, published_at)
  SELECT campaign_digest, snapshot_id, sequence, published_at FROM publication_state_0033;
DROP TABLE publication_state_0033;

ALTER TABLE published_graph_record RENAME TO published_graph_record_0033;
CREATE TABLE published_graph_record (
  sequence INTEGER NOT NULL,
  record_id TEXT UNIQUE NOT NULL,
  campaign_digest TEXT NOT NULL,
  record_json TEXT NOT NULL,
  published_at INTEGER NOT NULL,
  source_kind TEXT CHECK(source_kind IN ('proposal', 'submission')),
  source_id TEXT,
  PRIMARY KEY (campaign_digest, sequence)
);
INSERT INTO published_graph_record
  (sequence, record_id, campaign_digest, record_json, published_at, source_kind, source_id)
  SELECT sequence, record_id, campaign_digest, record_json, published_at, source_kind, source_id
  FROM published_graph_record_0033 ORDER BY sequence;
DROP TABLE published_graph_record_0033;
CREATE UNIQUE INDEX published_graph_source ON published_graph_record(source_id)
  WHERE source_id IS NOT NULL;

-- Claims and proposals name a registered campaign, and their snapshot is that
-- campaign's head (EMPTY only while that campaign has published nothing).
CREATE TRIGGER participation_claim_campaign_guard
BEFORE INSERT ON participation_claim
WHEN NOT EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
)
BEGIN
  SELECT RAISE(ABORT, 'CAMPAIGN_UNKNOWN');
END;
CREATE TRIGGER participation_claim_snapshot_guard
BEFORE INSERT ON participation_claim
WHEN EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
) AND NOT (
  (NEW.snapshot_id = 'EMPTY' AND NEW.kind = 'OPEN' AND NEW.record_id IS NULL
    AND NOT EXISTS (SELECT 1 FROM publication_state
      WHERE campaign_digest = NEW.campaign_digest))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
CREATE TRIGGER participation_proposal_campaign_guard
BEFORE INSERT ON participation_proposal
WHEN NOT EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
)
BEGIN
  SELECT RAISE(ABORT, 'CAMPAIGN_UNKNOWN');
END;
CREATE TRIGGER participation_proposal_snapshot_guard
BEFORE INSERT ON participation_proposal
WHEN EXISTS (
  SELECT 1 FROM research_graph_campaign WHERE campaign_digest = NEW.campaign_digest
) AND NOT (
  (NEW.snapshot_id = 'EMPTY' AND NOT EXISTS (SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest))
  OR EXISTS (
    SELECT 1 FROM publication_state
    WHERE campaign_digest = NEW.campaign_digest
      AND snapshot_id = NEW.snapshot_id
  )
)
BEGIN
  SELECT RAISE(ABORT, 'SNAPSHOT_STALE');
END;
