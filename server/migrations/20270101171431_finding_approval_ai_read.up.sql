-- What the AI application that asked for a false positive had read of the
-- finding's evidence. Empty on every other request and on earlier ones.
SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_status_approvals ADD COLUMN IF NOT EXISTS ai_read TEXT;

ALTER TABLE finding_status_approvals
    ADD CONSTRAINT finding_status_approvals_ai_read_check
    CHECK (ai_read IN ('read', 'read_suspicious', 'none_stored', 'not_available', 'unknown')) NOT VALID;
