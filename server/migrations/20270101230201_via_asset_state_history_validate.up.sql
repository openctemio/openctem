-- Validates the foreign key the migration before it added NOT VALID. Every
-- via_id is null or was checked when written, so this only reads; it blocks
-- neither reads nor writes of the table (SHARE UPDATE EXCLUSIVE).
ALTER TABLE asset_state_history VALIDATE CONSTRAINT fk_asset_state_history_via;
