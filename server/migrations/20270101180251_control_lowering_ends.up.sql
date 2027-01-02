-- Compensating controls stop lowering finding priority
-- (server/docs/specs/compensating-controls-and-priority.md).
--
-- An organization that has a control in effect today keeps the old rule for
-- 30 days; NULL (every other organization, and every new one) means a control
-- never lowers a priority. No finding, control or due date is changed here.
--
-- Live impact: four nullable columns (no table rewrite), one short UPDATE of
-- tenants and a CHECK constraint on scoring_changes, added NOT VALID and
-- validated by the next migration.
SET LOCAL lock_timeout = '5s';

ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS control_lowering_ends_at     timestamptz,
    ADD COLUMN IF NOT EXISTS control_lowering_noticed_at  timestamptz,
    ADD COLUMN IF NOT EXISTS control_lowering_reminded_at timestamptz,
    ADD COLUMN IF NOT EXISTS control_lowering_applied_at  timestamptz;

COMMENT ON COLUMN tenants.control_lowering_ends_at IS
    'Until when compensating controls still lower finding priority; NULL = never.';
COMMENT ON COLUMN tenants.control_lowering_noticed_at IS
    'When the owners and administrators were told that the rule ends.';
COMMENT ON COLUMN tenants.control_lowering_reminded_at IS
    'When they were reminded, 7 days before the end.';
COMMENT ON COLUMN tenants.control_lowering_applied_at IS
    'When the open findings were queued to be ranked without the old rule.';

-- The same condition as the control lookup of the priority engine
-- (CompensatingControlLookupRepo.GetEffectiveForAssets), with the smallest
-- reduction that ever lowered a class and at least one linked asset.
-- lock-ok(dml): tenants holds one row per organization and only organizations with a control in effect are written
UPDATE tenants t SET control_lowering_ends_at = now() + interval '30 days'
WHERE EXISTS (
    SELECT 1 FROM compensating_controls cc
    JOIN compensating_control_assets cca ON cca.control_id = cc.id
    WHERE cc.tenant_id = t.id
      AND cc.status = 'active'
      AND cc.test_result = 'pass'
      AND cc.last_tested_at IS NOT NULL
      AND cc.expires_at > now()
      AND cc.reduction_factor >= 0.25
);

ALTER TABLE scoring_changes DROP CONSTRAINT IF EXISTS chk_scoring_changes_source;
ALTER TABLE scoring_changes ADD CONSTRAINT chk_scoring_changes_source
    CHECK (source IN ('platform_model', 'risk_settings', 'priority_rules', 'sla_policy', 'control_rule')) NOT VALID;
