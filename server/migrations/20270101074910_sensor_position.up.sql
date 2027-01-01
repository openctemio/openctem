-- Where a sensor stands: inside the network it scans, or outside it, on the
-- internet (docs/architecture/sensors.md, "Where a sensor stands").
--
-- Every existing row stays NULL, which reads as "not known" and never counts
-- as the view from outside. Nothing is guessed from an address or a name: a
-- person sets it, and only results that come in afterwards carry it.
--
-- commands.sensor_position is the value of the sensor that took the command,
-- written when it took it, so moving a sensor does not change what its
-- earlier jobs are labelled. finding_sightings keeps the last time the source
-- reported the finding from each side.
--
-- Live impact: nullable columns without a default (no table is rewritten);
-- the checks are NOT VALID and validated by the next migration.

SET LOCAL lock_timeout = '5s';

ALTER TABLE sensors ADD COLUMN IF NOT EXISTS position varchar(16);
ALTER TABLE sensors DROP CONSTRAINT IF EXISTS chk_sensors_position;
ALTER TABLE sensors ADD CONSTRAINT chk_sensors_position CHECK (position IN ('inside', 'outside')) NOT VALID;

ALTER TABLE instance_enrollment_tokens ADD COLUMN IF NOT EXISTS position varchar(16);
ALTER TABLE instance_enrollment_tokens DROP CONSTRAINT IF EXISTS chk_instance_enrollment_tokens_position;
ALTER TABLE instance_enrollment_tokens ADD CONSTRAINT chk_instance_enrollment_tokens_position
    CHECK (position IN ('inside', 'outside')) NOT VALID;

ALTER TABLE commands ADD COLUMN IF NOT EXISTS sensor_position varchar(16);
ALTER TABLE commands DROP CONSTRAINT IF EXISTS chk_commands_sensor_position;
ALTER TABLE commands ADD CONSTRAINT chk_commands_sensor_position
    CHECK (sensor_position IN ('inside', 'outside')) NOT VALID;

ALTER TABLE finding_sightings
    ADD COLUMN IF NOT EXISTS inside_seen_at  timestamptz,
    ADD COLUMN IF NOT EXISTS outside_seen_at timestamptz;

COMMENT ON COLUMN sensors.position IS
    'Where the sensor stands, set by a person who manages sensors: inside (in the network it scans), outside (on the internet) or NULL (not known). Never taken from what the sensor reports.';
COMMENT ON COLUMN instance_enrollment_tokens.position IS
    'The position the shared sensor that enrolls with this token gets; NULL leaves it not known.';
COMMENT ON COLUMN commands.sensor_position IS
    'sensors.position of the sensor that took the command, copied when it took it; NULL when it was not known then.';
COMMENT ON COLUMN finding_sightings.inside_seen_at IS
    'Last time this source reported the finding from inside the network; NULL when it never did or the position was not known.';
COMMENT ON COLUMN finding_sightings.outside_seen_at IS
    'Last time this source reported the finding from the internet (a sensor set to outside, or results brought in from a scanner on the internet); NULL when it never did or the position was not known.';
