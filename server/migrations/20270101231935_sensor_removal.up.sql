-- =============================================================================
-- Migration: Who removed a sensor, and when
-- Description: set when a sensor is revoked. Sensors revoked before this stay
-- without both; nothing is backfilled.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE sensors
    ADD COLUMN IF NOT EXISTS revoked_at timestamptz,
    ADD COLUMN IF NOT EXISTS revoked_by uuid REFERENCES users(id) ON DELETE SET NULL;
