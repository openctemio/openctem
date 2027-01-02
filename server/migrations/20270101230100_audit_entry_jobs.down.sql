-- Waiting entries stay: a worker of the older version claims only the kinds it
-- knows, and the newer version writes them later. NOT VALID accepts those rows.
ALTER TABLE durable_jobs DROP CONSTRAINT IF EXISTS chk_durable_jobs_kind;
ALTER TABLE durable_jobs ADD CONSTRAINT chk_durable_jobs_kind
    CHECK (kind IN ('jira_status_sync', 'github_status_sync', 'invitation_email', 'ci_rejudge', 'finding_recheck')) NOT VALID;
