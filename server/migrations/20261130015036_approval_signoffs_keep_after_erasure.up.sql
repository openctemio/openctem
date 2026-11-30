-- A sign-off is evidence that a second person approved a request. When an
-- account is erased the sign-off stays and shows as a former member: the
-- user reference becomes SET NULL instead of CASCADE.
--
-- No row is rewritten. The key is dropped and re-added NOT VALID (a brief
-- lock, no table scan), then validated (a scan that blocks no writes).
ALTER TABLE approval_signoffs ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE approval_signoffs DROP CONSTRAINT IF EXISTS approval_signoffs_user_id_fkey;
ALTER TABLE approval_signoffs
    ADD CONSTRAINT approval_signoffs_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID;
ALTER TABLE approval_signoffs VALIDATE CONSTRAINT approval_signoffs_user_id_fkey;

COMMENT ON COLUMN approval_signoffs.user_id IS
    'The person who signed; NULL once that account was erased (a former member). The sign-off itself is kept.';
