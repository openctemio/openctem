-- The durable job kind that marks a re-check of a fix report held back by a
-- retest limit (docs/architecture/durable-jobs.md). The retest scheduler takes
-- these rows; only the list of allowed kinds widens.

ALTER TABLE durable_jobs DROP CONSTRAINT IF EXISTS chk_durable_jobs_kind;
-- lock-ok(constraint): durable_jobs holds only unfinished jobs, a few rows, and the list only widens
ALTER TABLE durable_jobs ADD CONSTRAINT chk_durable_jobs_kind
    CHECK (kind IN ('jira_status_sync', 'github_status_sync', 'invitation_email', 'ci_rejudge', 'finding_recheck'));
