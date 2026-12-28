-- A mark that only a CI token gave goes with the column that says so.
-- lock-ok(dml): touches only the branches a CI token marked, and only when the migration is taken back.
UPDATE repository_branches SET is_protected = false WHERE protected_source = 'claim';
ALTER TABLE repository_branches DROP CONSTRAINT IF EXISTS chk_repo_branch_protected_source;
ALTER TABLE repository_branches DROP COLUMN IF EXISTS protected_source;
