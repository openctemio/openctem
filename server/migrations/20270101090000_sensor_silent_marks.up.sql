-- Who was told that a sensor has been silent for a day
-- (docs/specs/silent-sensor-notices.md): the organization's administrators
-- (silent_notice_at) and the platform administrators (silent_alarm_at). Each
-- is cleared when the sensor is heard from again. NULL means not told.
ALTER TABLE sensors
    ADD COLUMN IF NOT EXISTS silent_notice_at timestamptz,
    ADD COLUMN IF NOT EXISTS silent_alarm_at timestamptz;
