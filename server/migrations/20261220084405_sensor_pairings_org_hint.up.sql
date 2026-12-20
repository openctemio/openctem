-- The organization a codeless pairing request is for: named by the sensor's
-- join hint, or the installation's only organization. Only that
-- organization can look the request up by its code, and open requests are
-- counted per organization. NULL on a request with no organization (none
-- named, or one the installation does not have).
ALTER TABLE sensor_pairings ADD COLUMN IF NOT EXISTS org_hint_tenant_id uuid
    REFERENCES tenants(id) ON DELETE CASCADE;
-- lock-ok(index): sensor_pairings is small (finished rows are purged after 30 days), the build takes milliseconds
CREATE INDEX IF NOT EXISTS idx_sensor_pairings_open_org_hint
    ON sensor_pairings (org_hint_tenant_id, expires_at)
    WHERE status = 'pending' AND tenant_id IS NULL;
