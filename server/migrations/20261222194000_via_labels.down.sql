-- Labels written since the upgrade remain only in the audit log's metadata.
DROP TABLE IF EXISTS via_labels;
DROP FUNCTION IF EXISTS stamp_audit_via_label();
DROP FUNCTION IF EXISTS refuse_via_change();
DROP FUNCTION IF EXISTS stamp_via_label();
DROP FUNCTION IF EXISTS begin_via_label(uuid, text, uuid, text, text, text, boolean, boolean);
DROP FUNCTION IF EXISTS refuse_via_label_change();
