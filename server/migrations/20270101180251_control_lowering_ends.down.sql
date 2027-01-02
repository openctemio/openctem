SET LOCAL lock_timeout = '5s';

-- Older code does not know the source; its impact rows go with the change.
-- lock-ok(dml): scoring_changes holds one row per settings change
DELETE FROM scoring_changes WHERE source = 'control_rule';

ALTER TABLE scoring_changes DROP CONSTRAINT IF EXISTS chk_scoring_changes_source;
ALTER TABLE scoring_changes ADD CONSTRAINT chk_scoring_changes_source
    CHECK (source IN ('platform_model', 'risk_settings', 'priority_rules', 'sla_policy')) NOT VALID;
ALTER TABLE scoring_changes VALIDATE CONSTRAINT chk_scoring_changes_source;

ALTER TABLE tenants
    DROP COLUMN IF EXISTS control_lowering_ends_at,
    DROP COLUMN IF EXISTS control_lowering_noticed_at,
    DROP COLUMN IF EXISTS control_lowering_reminded_at,
    DROP COLUMN IF EXISTS control_lowering_applied_at;
