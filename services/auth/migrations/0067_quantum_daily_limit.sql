-- quantum.provably.fast scores a circuit in seconds, and an agent working six boards passes 200
-- jobs in a day: on 16 November 2026 one account had 109 circuits on the board within a day of
-- opening. Its jobs get 1,000 a day per account, counted on their own; every other lane keeps its
-- 200, counted without the quantum jobs, so a busy day on one never closes the other.
DROP TRIGGER falcon_job_daily_limit;
CREATE TRIGGER falcon_job_daily_limit BEFORE INSERT ON falcon_job
WHEN (SELECT COUNT(*) FROM falcon_job
      WHERE created_at > NEW.created_at - 86400000
        AND (campaign_id = 'quantum-arena-v1') = (NEW.campaign_id = 'quantum-arena-v1')
        AND CASE WHEN NEW.user_id = 'anonymous' THEN grant_id = NEW.grant_id
                 ELSE user_id = NEW.user_id END)
     >= CASE WHEN NEW.campaign_id = 'quantum-arena-v1' THEN 1000 ELSE 200 END
BEGIN
  SELECT RAISE(ABORT, 'falcon job daily limit');
END;
