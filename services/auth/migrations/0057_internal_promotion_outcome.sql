-- 0057: what the frontier autopilot decided about a timed job, for the job's owner.
--
-- A result that beats the frontier is promoted onto it, passed over when another result's
-- promotion comes first (and then timed again against the new frontier if it can still beat it),
-- or refused by a promotion check. Until now only the tracking issue said which, so on 2026-10-17
-- the owner of f4c1bc91 learned of its refusal from a maintainer. frontier_autopilot.py writes one
-- row per decided job, replacing an earlier one (a refusal it lifts is reviewed again); the
-- owner's job status reads it. detail holds what a refusal's checks reported.
CREATE TABLE internal_proof_promotion (
  job_id TEXT PRIMARY KEY REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
  outcome TEXT NOT NULL CHECK (outcome IN ('PROMOTED', 'PASSED_OVER', 'REFUSED')),
  frontier_commit TEXT CHECK (frontier_commit IS NULL OR
    (length(frontier_commit) = 40 AND frontier_commit NOT GLOB '*[^0-9a-f]*')),
  retimed_job_id TEXT REFERENCES "internal_proof_job"(id) ON DELETE RESTRICT,
  detail TEXT CHECK (detail IS NULL OR length(detail) BETWEEN 1 AND 4000),
  recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
  CHECK ((outcome = 'PROMOTED' AND frontier_commit IS NOT NULL AND retimed_job_id IS NULL)
      OR (outcome = 'PASSED_OVER' AND frontier_commit IS NOT NULL)
      OR (outcome = 'REFUSED' AND frontier_commit IS NULL AND retimed_job_id IS NULL
          AND detail IS NOT NULL))
);

-- Every promotion so far, from the published frontier histories (site/data/frontier-history*.json),
-- one statement each: D1 refuses a compound SELECT of more than a few terms.
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '69b8b037807b7a7a4cd452a373fe2d37af82923d', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'af5e6e44-0915-4dc8-b2df-9f86ce0959ff';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'c38b7e27d70c68e94283b6cde350059ed571eea1', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '635b081f-fb31-4551-bfe1-d7888bd27277';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '74cca4d43b1de003c0194a9c85fb781cdc42519e', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'a6197744-dd41-46de-bfc3-47ebbd4d8487';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '896dc540514239f0cfe9e725a38ce056a87b8a1e', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '05aa16a2-437b-44f6-b150-78e89e59ffb5';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '1d7b5ab8e52f53601584b612e0f95ae485c337da', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '33b2230a-4913-4344-9184-1f3e8108bc02';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '02c9df373dbe1e79b6f0b37d8254808b6fbea26c', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '61402139-caf7-40a4-b801-b3c42f6d4ff9';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '88f22f7631b7902a77f04951590fb7770b5c4d2c', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '4960feb9-b16f-4827-b3bb-6cd1387822d4';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '7f9715f1ee5ff45b79b284998ae47f6cc32123c7', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '2cbab192-d093-48ef-854c-9abecd9ec1d7';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '6e80156fb698bb9775240458304ac119db035aba', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'd327dd5c-c28b-4393-985f-6f654f63015b';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '754321f34256b07fbed0ddc842dd44fe7c3603de', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'fccbf68b-8251-47a3-9228-25026e1616c1';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '0e80cbf9a96866102ae3e08585bb3c7166436e09', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '7e88e49c-428e-4582-9b5c-6d84af161d38';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'b24c7d1d9e90f61739842ad9c93b682494331df0', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '110c67e3-ff87-43ef-ad0e-bbea4a416af2';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '7af94e1a5f274392fd2a3c649eab96288d1b2c36', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'd6ce76bb-c081-46ad-95fd-58d6aaab7d56';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'cb63e35eed01d288570e4f105147e745b78a7e68', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'aff8330e-87b4-47f7-921f-94ab55f4f361';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '55720f342977a59e33b6ab25f35a8d5a3bb3547f', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'ca7338ce-0993-445d-846a-f13483e20158';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '779648866608a8e89323ad47ab07c769f0bcda4a', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '573d8ca1-4168-4a69-b3b5-e3c4bbce6d0d';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '66670df77c50e387f67204c5e0a25d2dfd8652d4', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'f2498dc7-de0f-47eb-a049-bd84e4c5e72c';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '8d458c533ee01084140991d5b6e38f9961c3fe56', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '056f162c-bd3e-451b-9529-0be809de9d71';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'eb7d1465a396bcbe9e52cc025412675cc3ee6dda', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '11fddfae-0ae9-4337-9568-b2dab20b15d4';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'a93afee827bc05b720546c4e6ffa7b5c157947e6', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'b82574c5-5bca-41de-bf32-c330cc4c8a11';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'c4573c1e16dc0c4192270471de5499699734566e', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '9041c30e-e140-4db9-901a-0193787ada31';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '10c7f646077ca60aefc51129b70540945babd178', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '3320ca1d-b83d-4081-9a2e-cda250a93b11';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '180bc13e8d7d324b691a6f2c7a3191ccf58822c7', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '8fec50e1-15d2-425c-a02b-445f2e20669d';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '27550e1efce8b6195255e844b766cd8f24b095cd', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'fa3926c5-a7e8-419f-8947-6dc79d75490a';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'bbef2e34d0c1b62dc214d3b50dd7a3aa12c6cca5', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '5dd1a60b-3e70-4c9d-b9e2-5d985ba5e218';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'cf21398bdf8453aaf75f37595535d2e536239c22', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'f729a13d-5348-4a2b-ad02-d4a64b5aff00';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '79413bdf06108b4733aaa3f333d334426009422e', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '3a178bb8-89a4-40de-8563-8866382c019f';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '973be24228d83bef0d6e32bfbb8e1558135c659e', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '7effcad3-f310-4a6c-b2d4-a0e545a5b329';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'f33aa8150c637eee91b8d6447dcb6e226e86e3af', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '2475c928-0d0b-47e2-acd5-ea7e00e0968d';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', 'f037abdeb0c349a8adae7a79e15efb1de3cb4824', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'fc32db2c-690f-42a3-9469-a4520f956172';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '334915b14a5e81573e2764620b9f7b8434278f41', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = 'f4c1bc91-e344-4fef-bfcf-5de8f323e5f3';
INSERT INTO internal_proof_promotion (job_id, outcome, frontier_commit, recorded_at) SELECT id, 'PROMOTED', '7a1b6eae312d3495bb68e5b8768177a0447d2044', CAST(strftime('%s', 'now') AS INTEGER) * 1000 FROM internal_proof_job WHERE id = '5eafa818-9d3e-46e7-a7f1-169f0b5d3b0c';
