-- Admissions by email domain, for a private deployment that sets PRIVATE_EMAIL_DOMAINS.
-- Apply once per private database: wrangler d1 execute DATABASE --remote --file private/private_member.sql
-- It is not a numbered migration: public deployments never read this table.
--
-- To remove someone who was admitted by domain (their GitHub id is the subject):
--   INSERT INTO private_member (subject, domain, state, admitted_at) VALUES ('ID', 'removed', 'REVOKED', 0)
--   ON CONFLICT(subject) DO UPDATE SET state = 'REVOKED';
CREATE TABLE IF NOT EXISTS private_member (
  subject TEXT PRIMARY KEY CHECK (subject GLOB '[1-9]*' AND length(subject) <= 16),
  domain TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('ADMITTED', 'REVOKED')),
  admitted_at INTEGER NOT NULL
) STRICT;
