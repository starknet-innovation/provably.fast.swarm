-- Owner-visible sanitized bytes, retained atomically with the terminal event.
CREATE TABLE evaluation_result_content (
  job_id TEXT NOT NULL,
  attempt_number INTEGER NOT NULL,
  fence INTEGER NOT NULL,
  name TEXT NOT NULL,
  digest TEXT NOT NULL CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  content_json TEXT NOT NULL CHECK(length(CAST(content_json AS BLOB)) BETWEEN 1 AND 16384),
  PRIMARY KEY (job_id, attempt_number, fence, name),
  FOREIGN KEY (job_id, attempt_number, fence, name)
    REFERENCES evaluation_artifact(job_id, attempt_number, fence, name) ON DELETE RESTRICT
);
CREATE INDEX evaluation_result_content_public ON evaluation_result_content (
  json_extract(content_json, '$.campaign_id'),
  json_extract(content_json, '$.campaign_digest'),
  json_extract(content_json, '$.measurement.stable'),
  CAST(json_extract(content_json, '$.measurement.speedup') AS REAL) DESC, digest
);
CREATE TRIGGER evaluation_result_content_guard
BEFORE INSERT ON evaluation_result_content
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_artifact a JOIN evaluation_job j ON j.id = a.job_id
  WHERE a.job_id = NEW.job_id AND a.attempt_number = NEW.attempt_number
    AND a.fence = NEW.fence AND a.name = NEW.name AND a.digest = NEW.digest
    AND a.media_type = 'application/json' AND a.storage_class = 'PUBLIC_SANITIZED'
    AND a.byte_length = length(CAST(NEW.content_json AS BLOB))
    AND j.attempt_number = NEW.attempt_number AND j.fence = NEW.fence
    AND j.state IN ('BUILDING', 'CHECKING', 'MEASURING', 'REPRODUCING')
    AND j.lease_owner_digest = a.producer_digest
    AND j.lease_expires_at >= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
)
BEGIN SELECT RAISE(ABORT, 'result content requires matching leased artifact'); END;
CREATE TRIGGER evaluation_result_content_no_update
BEFORE UPDATE ON evaluation_result_content BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER evaluation_result_content_no_delete
BEFORE DELETE ON evaluation_result_content BEGIN SELECT RAISE(ABORT, 'append only'); END;
