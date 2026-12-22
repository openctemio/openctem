-- Validates the foreign keys the migrations before it added NOT VALID. Every
-- via_id is null or was checked when written, so this only reads; it blocks
-- neither reads nor writes of the tables (SHARE UPDATE EXCLUSIVE).
ALTER TABLE finding_activities VALIDATE CONSTRAINT fk_finding_activities_via;
ALTER TABLE finding_comments VALIDATE CONSTRAINT fk_finding_comments_via;
ALTER TABLE finding_status_approvals VALIDATE CONSTRAINT fk_finding_status_approvals_via;
ALTER TABLE finding_severity_requests VALIDATE CONSTRAINT fk_finding_severity_requests_via;
ALTER TABLE finding_retests VALIDATE CONSTRAINT fk_finding_retests_via;
ALTER TABLE remediation_tasks VALIDATE CONSTRAINT fk_remediation_tasks_via;
ALTER TABLE remediation_task_events VALIDATE CONSTRAINT fk_remediation_task_events_via;
ALTER TABLE scan_approval_requests VALIDATE CONSTRAINT fk_scan_approval_requests_via;
ALTER TABLE pentest_retests VALIDATE CONSTRAINT fk_pentest_retests_via;
ALTER TABLE scan_runs VALIDATE CONSTRAINT fk_scan_runs_via;
ALTER TABLE notifications VALIDATE CONSTRAINT fk_notifications_via;
ALTER TABLE notification_outbox VALIDATE CONSTRAINT fk_notification_outbox_via;
