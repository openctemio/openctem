-- Back to the cascading key. Sign-offs of erased accounts have no person to
-- point at, so they are removed here (the cascade would have removed them).
DELETE FROM approval_signoffs WHERE user_id IS NULL;
ALTER TABLE approval_signoffs DROP CONSTRAINT IF EXISTS approval_signoffs_user_id_fkey;
ALTER TABLE approval_signoffs
    ADD CONSTRAINT approval_signoffs_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;
ALTER TABLE approval_signoffs VALIDATE CONSTRAINT approval_signoffs_user_id_fkey;
ALTER TABLE approval_signoffs ALTER COLUMN user_id SET NOT NULL;
COMMENT ON COLUMN approval_signoffs.user_id IS NULL;
