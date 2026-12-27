-- A scope entry or exclusion is saved only over the row it was read from
-- (docs/specs/scope-concurrent-change.md). row_version counts the changes a
-- person could be deciding about. Additive with a constant default: no row is
-- rewritten.
ALTER TABLE scope_targets ADD COLUMN IF NOT EXISTS row_version bigint NOT NULL DEFAULT 1;
ALTER TABLE scope_exclusions ADD COLUMN IF NOT EXISTS row_version bigint NOT NULL DEFAULT 1;

COMMENT ON COLUMN scope_targets.row_version IS
    'Counts the changes of the entry and its approvals; a save is refused when it moved on since the read.';
COMMENT ON COLUMN scope_exclusions.row_version IS
    'Counts the changes of the exclusion; a save is refused when it moved on since the read.';

-- The arguments name the columns that do not count. Every other column does,
-- one added later included. A write that raises row_version itself (a save
-- that also replaces the approvals) is left as it is.
CREATE OR REPLACE FUNCTION scope_bump_row_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.row_version = OLD.row_version
       AND (to_jsonb(NEW) - TG_ARGV) IS DISTINCT FROM (to_jsonb(OLD) - TG_ARGV) THEN
        NEW.row_version := OLD.row_version + 1;
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION scope_bump_row_version() IS
    'Raises row_version of a scope entry or exclusion when a column other than the named ones changes.';

DROP TRIGGER IF EXISTS trg_scope_targets_row_version ON scope_targets;
CREATE TRIGGER trg_scope_targets_row_version BEFORE UPDATE ON scope_targets
    FOR EACH ROW EXECUTE FUNCTION scope_bump_row_version('updated_at', 'approval_reminded_at', 'attestation_requested_at');

DROP TRIGGER IF EXISTS trg_scope_exclusions_row_version ON scope_exclusions;
CREATE TRIGGER trg_scope_exclusions_row_version BEFORE UPDATE ON scope_exclusions
    FOR EACH ROW EXECUTE FUNCTION scope_bump_row_version('updated_at');
