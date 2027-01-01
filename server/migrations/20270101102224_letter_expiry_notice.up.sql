-- The last "ends soon" notice sent for an authorization letter, in days before
-- its end (30 or 7), so each is sent once. One nullable column (no rewrite).

ALTER TABLE authorization_letters ADD COLUMN IF NOT EXISTS expiry_notice_days smallint;

COMMENT ON COLUMN authorization_letters.expiry_notice_days IS 'Last expiry notice sent, in days before valid_until (30 or 7); NULL when none';
