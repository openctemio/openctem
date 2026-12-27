-- Every row passes: the new list only adds values. VALIDATE takes no write lock.
ALTER TABLE dash_asset_state VALIDATE CONSTRAINT chk_dash_asset_state_lens;
