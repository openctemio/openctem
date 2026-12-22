-- The label inside new audit entries (docs/architecture/via-label.md). The
-- trigger runs before the entry is written, and the chain hashes the entry after
-- it is written, so the hash covers the label. Existing entries do not change.
-- An entry without a label only runs it when its writer used the label's key.
SET LOCAL lock_timeout = '2s';
CREATE TRIGGER zz_stamp_audit_via_label
    BEFORE INSERT ON audit_logs
    FOR EACH ROW
    WHEN (COALESCE(current_setting('openctem.via_label', true), '') <> '' OR NEW.metadata ? 'via_label')
    EXECUTE FUNCTION stamp_audit_via_label();
