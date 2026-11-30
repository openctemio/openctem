-- A deleted suppression rule is kept: it stops matching at once but its
-- criteria stay readable. Additive: two nullable columns and a wider status
-- check. No row is rewritten.
ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS deleted_by uuid;
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS suppression_rules_deleted_by_fkey;
ALTER TABLE suppression_rules
    ADD CONSTRAINT suppression_rules_deleted_by_fkey
    FOREIGN KEY (deleted_by) REFERENCES users(id) ON DELETE SET NULL NOT VALID;
ALTER TABLE suppression_rules VALIDATE CONSTRAINT suppression_rules_deleted_by_fkey;

-- The status set grows by one value: a superset, added NOT VALID then
-- validated so the table is not locked for the scan.
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS chk_suppression_rules_status;
ALTER TABLE suppression_rules
    ADD CONSTRAINT chk_suppression_rules_status
    CHECK (status::text = ANY (ARRAY['pending', 'approved', 'rejected', 'expired', 'deleted']::text[])) NOT VALID;
ALTER TABLE suppression_rules VALIDATE CONSTRAINT chk_suppression_rules_status;

COMMENT ON COLUMN suppression_rules.deleted_at IS 'When the rule was deleted; its status is then deleted and it no longer matches findings';
COMMENT ON COLUMN suppression_rules.deleted_by IS 'The person who deleted the rule; NULL once that account was erased';
