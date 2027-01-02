SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS idx_sensors_paused;
ALTER TABLE sensors DROP CONSTRAINT IF EXISTS sensors_pause_reason_length;
ALTER TABLE sensors
    DROP COLUMN IF EXISTS paused_by,
    DROP COLUMN IF EXISTS pause_reason,
    DROP COLUMN IF EXISTS paused_until,
    DROP COLUMN IF EXISTS paused_at;
