-- The older code has no such kind: waiting re-checks are dropped. Their
-- findings stay fix_applied and can be re-checked by hand.
DELETE FROM durable_jobs WHERE kind = 'finding_recheck';

ALTER TABLE durable_jobs DROP CONSTRAINT IF EXISTS chk_durable_jobs_kind;
-- lock-ok(constraint): durable_jobs holds only unfinished jobs, a few rows
ALTER TABLE durable_jobs ADD CONSTRAINT chk_durable_jobs_kind
    CHECK (kind IN ('jira_status_sync', 'github_status_sync', 'invitation_email', 'ci_rejudge'));
