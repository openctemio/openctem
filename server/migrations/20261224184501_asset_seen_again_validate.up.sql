-- Every stored reason is one the old constraint allowed; VALIDATE takes no
-- write lock.
ALTER TABLE assets VALIDATE CONSTRAINT chk_assets_out_of_scope;
