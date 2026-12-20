DROP INDEX IF EXISTS idx_sensor_pairings_open_org_hint;
ALTER TABLE sensor_pairings DROP COLUMN IF EXISTS org_hint_tenant_id;
