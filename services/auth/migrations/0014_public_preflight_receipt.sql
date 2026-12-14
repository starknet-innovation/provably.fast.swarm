-- Retain the exact participant preflight receipt bound to every automatically
-- admitted public-campaign submission. Older retained submissions remain NULL.

ALTER TABLE participation_submission ADD COLUMN preflight_receipt TEXT
  CHECK(preflight_receipt IS NULL OR length(preflight_receipt) BETWEEN 2 AND 32768);

ALTER TABLE participation_submission ADD COLUMN preflight_receipt_digest TEXT
  CHECK(preflight_receipt_digest IS NULL OR (
    length(preflight_receipt_digest) = 64
    AND preflight_receipt_digest NOT GLOB '*[^0-9a-f]*'
  ));

CREATE TRIGGER participation_submission_public_preflight_guard
BEFORE INSERT ON participation_submission
WHEN NEW.campaign_digest = '00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f'
  AND (NEW.preflight_receipt IS NULL OR NEW.preflight_receipt_digest IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'public preflight receipt required');
END;
