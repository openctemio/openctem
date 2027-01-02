SET LOCAL lock_timeout = '5s';

ALTER TABLE sensors
    DROP COLUMN IF EXISTS revoked_by,
    DROP COLUMN IF EXISTS revoked_at;
