-- =============================================================================
-- Migration: A shared sensor keeps its config report
-- Description: A shared sensor belongs to no organization, so its row in
-- sensor_config_reports has no tenant. Every read of the table for an
-- organization compares tenant_id with =, which never matches NULL.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE sensor_config_reports ALTER COLUMN tenant_id DROP NOT NULL;

COMMENT ON COLUMN sensor_config_reports.tenant_id IS 'The organization of the sensor; NULL for a shared sensor, whose report no organization reads.';
