-- Rows deleted by the soft delete are removed again: the older status set has
-- no value for them.
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS chk_suppression_rules_status;
DELETE FROM suppression_rules WHERE status = 'deleted';
ALTER TABLE suppression_rules
    ADD CONSTRAINT chk_suppression_rules_status
    CHECK (status::text = ANY (ARRAY['pending', 'approved', 'rejected', 'expired']::text[]));
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS suppression_rules_deleted_by_fkey;
ALTER TABLE suppression_rules DROP COLUMN IF EXISTS deleted_by;
ALTER TABLE suppression_rules DROP COLUMN IF EXISTS deleted_at;
