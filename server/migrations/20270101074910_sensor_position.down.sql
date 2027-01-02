SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_sightings DROP COLUMN IF EXISTS outside_seen_at, DROP COLUMN IF EXISTS inside_seen_at;
ALTER TABLE commands DROP COLUMN IF EXISTS sensor_position;
ALTER TABLE instance_enrollment_tokens DROP COLUMN IF EXISTS position;
ALTER TABLE sensors DROP COLUMN IF EXISTS position;
