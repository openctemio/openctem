-- The columns are new, so every row passes; VALIDATE takes no write lock.
ALTER TABLE assets VALIDATE CONSTRAINT chk_assets_out_of_scope;
