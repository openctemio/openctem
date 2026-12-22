-- Labels written since the upgrade remain only in the audit log's metadata.
DROP TRIGGER IF EXISTS zz_stamp_audit_via_label ON audit_logs;
DO $do$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['finding_activities', 'finding_comments', 'finding_status_approvals',
        'finding_severity_requests', 'finding_retests', 'remediation_tasks', 'remediation_task_events',
        'scan_runs', 'scan_approval_requests', 'pentest_retests', 'notifications', 'notification_outbox']
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS zz_stamp_via_label ON %I', t);
        EXECUTE format('DROP TRIGGER IF EXISTS zz_refuse_via_change ON %I', t);
        EXECUTE format('ALTER TABLE %I DROP COLUMN IF EXISTS via_id', t);
    END LOOP;
END
$do$;
DROP TABLE IF EXISTS via_labels;
DROP FUNCTION IF EXISTS stamp_audit_via_label();
DROP FUNCTION IF EXISTS refuse_via_change();
DROP FUNCTION IF EXISTS stamp_via_label();
DROP FUNCTION IF EXISTS begin_via_label(uuid, text, uuid, text, text, text, boolean, boolean);
DROP FUNCTION IF EXISTS refuse_via_label_change();
