ALTER TABLE findings
    ADD CONSTRAINT fk_findings_owner FOREIGN KEY (tenant_id, owner_id) REFERENCES users_x (tenant_id, id) NOT VALID;
ALTER TABLE assets ADD CONSTRAINT chk_assets_kind CHECK (kind IN ('host', 'web')) NOT VALID;
