-- When and why the last counted failed sign-in of an account happened. The
-- failures age by this time, and the platform console shows both. NULL means
-- that it is not known: accounts are not backfilled.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS last_failed_login_at     timestamptz NULL,
    ADD COLUMN IF NOT EXISTS last_failed_login_reason text NULL;
COMMENT ON COLUMN users.last_failed_login_at IS 'Last counted failed sign-in, step-up or second factor; a try during a lock is not counted.';
COMMENT ON COLUMN users.last_failed_login_reason IS 'wrong_password or wrong_code; NULL = not known.';
