-- Lookup jobs carry DNS posture (check.dns_posture@1,
-- docs/architecture/easm-dns-checks.md). The new list keeps the old value, so
-- every stored row already satisfies it, and the table holds only open
-- questions. NOT VALID keeps the lock short;
-- lookup_jobs_dns_posture_validate validates it.
ALTER TABLE sensor_lookup_jobs DROP CONSTRAINT chk_sensor_lookup_jobs_capability;
ALTER TABLE sensor_lookup_jobs ADD CONSTRAINT chk_sensor_lookup_jobs_capability
    CHECK (capability IN ('lookup.ct@1', 'check.dns_posture@1')) NOT VALID;
COMMENT ON TABLE sensor_lookup_jobs IS
    'Open lookup questions (lookup.ct@1, check.dns_posture@1) the platform asks its instance-scope sensors for one organization; short-lived, deleted once answered.';
