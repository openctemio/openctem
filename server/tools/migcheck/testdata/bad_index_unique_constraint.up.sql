ALTER TABLE assets ADD CONSTRAINT uq_assets_name UNIQUE (tenant_id, name);
