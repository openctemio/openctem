SET LOCAL lock_timeout = '5s';

DELETE FROM sensor_config_reports WHERE tenant_id IS NULL;
ALTER TABLE sensor_config_reports ALTER COLUMN tenant_id SET NOT NULL;
