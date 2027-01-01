DROP INDEX IF EXISTS idx_users_mail_reset_token;

ALTER TABLE users
    DROP COLUMN IF EXISTS mail_reset_token,
    DROP COLUMN IF EXISTS mail_reset_expires_at,
    DROP COLUMN IF EXISTS mail_reset_sent_at;
