-- =============================================================================
-- Migration: Pause a sensor
-- Description: a paused sensor takes no new job; the jobs it holds finish and
-- their results are accepted. status stays 'active': a sensor is paused while
-- paused_at is set and paused_until is empty or in the future.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE sensors
    ADD COLUMN IF NOT EXISTS paused_at timestamptz,
    ADD COLUMN IF NOT EXISTS paused_until timestamptz,
    ADD COLUMN IF NOT EXISTS pause_reason text,
    ADD COLUMN IF NOT EXISTS paused_by uuid REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE sensors DROP CONSTRAINT IF EXISTS sensors_pause_reason_length;
ALTER TABLE sensors
    ADD CONSTRAINT sensors_pause_reason_length CHECK (char_length(pause_reason) <= 200) NOT VALID;

-- lock-ok(index): sensors is a small table and no row has the new column yet
CREATE INDEX IF NOT EXISTS idx_sensors_paused ON sensors (paused_until) WHERE paused_at IS NOT NULL;
