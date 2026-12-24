-- An operation may end as 'stopped': the platform ended it before the last
-- item because its creator's access changed.
--
-- Live impact: the constraint is replaced in one transaction and not checked
-- against the rows here (they all satisfy the narrower one).
ALTER TABLE operations DROP CONSTRAINT IF EXISTS chk_operations_status;
ALTER TABLE operations ADD CONSTRAINT chk_operations_status
    CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted', 'stopped')) NOT VALID;
