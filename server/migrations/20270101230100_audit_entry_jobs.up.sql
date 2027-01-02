-- A durable job that writes one audit entry (docs/specs/intake-audit-entries.md).
-- The new list contains the old one, so every stored row already satisfies it;
-- NOT VALID keeps the lock short.
ALTER TABLE durable_jobs DROP CONSTRAINT IF EXISTS chk_durable_jobs_kind;
ALTER TABLE durable_jobs ADD CONSTRAINT chk_durable_jobs_kind
    CHECK (kind IN ('jira_status_sync', 'github_status_sync', 'invitation_email', 'ci_rejudge', 'finding_recheck', 'audit_entry')) NOT VALID;

COMMENT ON TABLE durable_jobs IS
    'Background jobs that must not be lost (ticket status sync, invitation e-mail, CI re-judge, audit entries), written in the transaction of the change that needs them.';
