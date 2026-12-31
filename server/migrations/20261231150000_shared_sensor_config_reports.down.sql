SET LOCAL lock_timeout = '5s';

DELETE FROM sensor_config_reports WHERE tenant_id IS NULL;
ALTER TABLE sensor_config_reports ALTER COLUMN tenant_id SET NOT NULL;
-- A shared sensor stores its report again after the next upgrade: with the
-- digest left behind, the platform would not ask for it.
UPDATE sensors SET config_report_digest = NULL, config_health = NULL, config_heartbeat_digest = NULL
WHERE tenant_id IS NULL AND scope = 'instance';
