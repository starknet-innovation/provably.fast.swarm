-- Automated intake is not a maintainer decision. Preserve human admission
-- and all fenced evaluator transitions without rewriting retained history.
DROP TRIGGER evaluation_event_transition_guard;
CREATE TRIGGER evaluation_event_transition_guard
BEFORE INSERT ON evaluation_event
WHEN NOT EXISTS (
  SELECT 1 FROM evaluation_job j
  WHERE j.id = NEW.job_id AND (
    (NEW.sequence = 1 AND NEW.prior_state IS NULL
      AND j.state_version = 1 AND j.state = 'MANUAL_REVIEW_REQUIRED'
      AND NEW.new_state = 'MANUAL_REVIEW_REQUIRED' AND j.fence = NEW.fence
      AND NEW.actor_kind = 'INTAKE' AND NEW.reason_code = 'REVIEW_REQUIRED'
      AND NEW.retryable = 0 AND NEW.output_digest IS NULL
      AND NEW.signature_reference IS NULL AND NEW.recorded_at = j.created_at)
    OR
    (NEW.sequence = j.state_version + 1 AND NEW.prior_state = j.state
      AND ((NEW.actor_kind = 'RECOVERY' AND NEW.fence = j.fence + 1)
        OR (NEW.actor_kind != 'RECOVERY' AND NEW.fence = j.fence))
      AND NEW.recorded_at >= j.updated_at
      AND (NEW.actor_kind != 'EVALUATOR' OR (
        j.lease_owner_digest = NEW.actor_digest
        AND j.lease_expires_at IS NOT NULL
        AND j.lease_expires_at >= NEW.recorded_at))
      AND (NEW.new_state NOT IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER')
        OR (NEW.output_digest IS NOT NULL AND EXISTS (
          SELECT 1 FROM evaluation_artifact a
          WHERE a.job_id = j.id AND a.attempt_number = j.attempt_number
            AND a.fence = NEW.fence AND a.digest = NEW.output_digest
            AND a.producer_digest = NEW.actor_digest
            AND a.storage_class = 'PUBLIC_SANITIZED'
        )))
      AND (NEW.new_state IN ('RESEARCH_CANDIDATE', 'VALID_NOT_FASTER')
        OR (NEW.output_digest IS NULL AND NEW.signature_reference IS NULL))
      AND EXISTS (
        SELECT 1 FROM evaluation_event prior
        WHERE prior.job_id = j.id AND prior.sequence = j.state_version
          AND prior.new_state = j.state
      ) AND (
        (j.state = 'MANUAL_REVIEW_REQUIRED'
          AND NEW.actor_kind = 'MAINTAINER'
          AND NEW.new_state IN (
            'ADMISSION_RECORDED', 'REVIEW_REJECTED', 'INFRASTRUCTURE_FAILED'
          ))
        OR (j.state = 'ADMISSION_RECORDED' AND NEW.actor_kind = 'MAINTAINER'
          AND NEW.new_state = 'QUEUED' AND NEW.reason_code = 'QUEUED_AFTER_REVIEW'
          AND NEW.retryable = 0)
        OR (NEW.actor_kind = 'INTAKE' AND NEW.retryable = 0
          AND j.campaign_digest = '00f56afa78aa6ea49b5a687eda1ccbd1f383628817e3996241b04763f856a63f'
          AND EXISTS (
            SELECT 1 FROM participation_submission s WHERE s.id = j.submission_id
              AND s.preflight_receipt IS NOT NULL AND s.preflight_receipt_digest IS NOT NULL
          ) AND (
            (j.state = 'MANUAL_REVIEW_REQUIRED' AND NEW.new_state = 'ADMISSION_RECORDED'
              AND NEW.reason_code = 'PUBLIC_POLICY_ADMISSION')
            OR (j.state = 'ADMISSION_RECORDED' AND NEW.new_state = 'QUEUED'
              AND NEW.reason_code = 'QUEUED_AFTER_PUBLIC_POLICY'
              AND EXISTS (
                SELECT 1 FROM evaluation_event p WHERE p.job_id = j.id
                  AND p.sequence = j.state_version AND p.actor_kind = 'INTAKE'
                  AND p.reason_code = 'PUBLIC_POLICY_ADMISSION'
                  AND p.actor_digest = NEW.actor_digest
              ))
          ))
        OR (j.state = 'QUEUED' AND NEW.actor_kind = 'EVALUATOR'
          AND NEW.new_state = 'BUILDING' AND NEW.reason_code = 'EVALUATOR_CLAIMED'
          AND NEW.retryable = 0)
        OR (j.state = 'BUILDING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'CHECKING', 'REJECTED', 'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'CHECKING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'MEASURING', 'REJECTED', 'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'MEASURING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'REPRODUCING', 'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED',
            'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
        OR (j.state = 'REPRODUCING'
          AND ((NEW.actor_kind = 'EVALUATOR' AND NEW.new_state IN (
            'RESEARCH_CANDIDATE', 'VALID_NOT_FASTER', 'REJECTED',
            'INFRASTRUCTURE_FAILED'
          )) OR (NEW.actor_kind = 'RECOVERY'
            AND NEW.new_state IN ('QUEUED', 'INFRASTRUCTURE_FAILED'))))
      )
      AND (NEW.actor_kind != 'RECOVERY' OR (
        j.lease_expires_at IS NOT NULL AND j.lease_expires_at < NEW.recorded_at
        AND ((NEW.new_state = 'QUEUED' AND NEW.retryable = 1
          AND j.retry_count < j.max_retries)
          OR (NEW.new_state = 'INFRASTRUCTURE_FAILED' AND NEW.retryable = 0
            AND j.retry_count >= j.max_retries))))
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'invalid evaluation transition');
END;
