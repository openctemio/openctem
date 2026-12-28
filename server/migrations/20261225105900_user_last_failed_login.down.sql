ALTER TABLE users
    DROP COLUMN IF EXISTS last_failed_login_reason,
    DROP COLUMN IF EXISTS last_failed_login_at;
