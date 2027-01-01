DROP TRIGGER IF EXISTS trg_findings_recount_on_truncate ON findings;
DROP TRIGGER IF EXISTS trg_finding_issue_links_recount_on_truncate ON finding_issue_links;
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_recount_on_truncate ON finding_remediation_keys;
DROP TRIGGER IF EXISTS trg_remediation_task_members_recount_on_truncate ON remediation_task_members;
DROP FUNCTION IF EXISTS figures_recount_on_truncate();
DROP FUNCTION IF EXISTS dash_request_full_recount();
