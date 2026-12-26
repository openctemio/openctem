DROP TRIGGER IF EXISTS trg_scope_exclusions_row_version ON scope_exclusions;
DROP TRIGGER IF EXISTS trg_scope_targets_row_version ON scope_targets;
DROP FUNCTION IF EXISTS scope_bump_row_version();
ALTER TABLE scope_exclusions DROP COLUMN IF EXISTS row_version;
ALTER TABLE scope_targets DROP COLUMN IF EXISTS row_version;
