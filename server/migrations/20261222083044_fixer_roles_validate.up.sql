-- Validates the role CHECKs fixer_roles widened. Every existing row passed the
-- narrower check, so this only reads (share-update-exclusive lock).
ALTER TABLE tenant_members VALIDATE CONSTRAINT chk_tenant_members_role;
ALTER TABLE tenant_invitations VALIDATE CONSTRAINT chk_tenant_invitations_role;
ALTER TABLE saml_providers VALIDATE CONSTRAINT chk_saml_default_role;
ALTER TABLE scim_group_role_mappings VALIDATE CONSTRAINT chk_scim_mapping_role;
ALTER TABLE verified_domains VALIDATE CONSTRAINT chk_verified_domains_jit_role;
ALTER TABLE verified_domains VALIDATE CONSTRAINT chk_verified_domains_join_role;
