SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_status_approvals DROP COLUMN IF EXISTS ai_read;
