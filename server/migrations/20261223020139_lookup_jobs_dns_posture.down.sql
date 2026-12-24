-- Open DNS posture questions go: the earlier list does not admit them. The
-- asker times out and the checks conclude nothing.
-- lock-ok(dml): only open DNS posture questions, a few rows.
DELETE FROM sensor_lookup_jobs WHERE capability = 'check.dns_posture@1';
ALTER TABLE sensor_lookup_jobs DROP CONSTRAINT chk_sensor_lookup_jobs_capability;
ALTER TABLE sensor_lookup_jobs ADD CONSTRAINT chk_sensor_lookup_jobs_capability CHECK (capability IN ('lookup.ct@1')) NOT VALID;
COMMENT ON TABLE sensor_lookup_jobs IS
    'Open lookup questions (lookup.ct@1) the platform asks its instance-scope sensors for one organization; short-lived, deleted once answered.';
