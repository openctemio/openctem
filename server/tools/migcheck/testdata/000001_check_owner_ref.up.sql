ALTER TABLE assets ADD CONSTRAINT chk_assets_owner_ref_nn CHECK (owner_ref IS NOT NULL) NOT VALID;
