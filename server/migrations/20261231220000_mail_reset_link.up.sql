-- The password reset link sent by e-mail is kept apart from the link an
-- administrator hands over and the set-password link of an invitation
-- (password_reset_token), so asking for one by e-mail replaces neither.
ALTER TABLE users
    ADD COLUMN mail_reset_token text,
    ADD COLUMN mail_reset_expires_at timestamptz,
    ADD COLUMN mail_reset_sent_at timestamptz;

-- lock-ok(index): users holds one row per person and no row has the new column yet
CREATE INDEX idx_users_mail_reset_token ON users (mail_reset_token) WHERE mail_reset_token IS NOT NULL;
