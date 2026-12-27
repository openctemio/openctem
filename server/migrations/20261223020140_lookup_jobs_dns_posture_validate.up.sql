-- Validate chk_sensor_lookup_jobs_capability, re-added NOT VALID by
-- lookup_jobs_dns_posture, in its own transaction.
ALTER TABLE sensor_lookup_jobs VALIDATE CONSTRAINT chk_sensor_lookup_jobs_capability;
