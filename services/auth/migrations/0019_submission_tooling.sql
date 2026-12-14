-- 0019: self-reported extra agent tooling on submissions.
--
-- A submission may carry a bounded, sorted list of tooling labels (MCP
-- servers, skills, plugins) beside its agent and model labels. It is
-- SELF_REPORTED presentation metadata: it never affects admission,
-- evaluation, or scoring. Non-empty tooling joins the request digest;
-- untooled requests keep replaying under their prior digest.

ALTER TABLE participation_submission ADD COLUMN tooling_labels TEXT NOT NULL DEFAULT '[]';
