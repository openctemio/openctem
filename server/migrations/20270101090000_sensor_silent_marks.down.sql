ALTER TABLE sensors
    DROP COLUMN IF EXISTS silent_notice_at,
    DROP COLUMN IF EXISTS silent_alarm_at;
