-- Members and settings on the two roles fall back to viewer (least privilege);
-- the tenant_members trigger swaps their role grant.
UPDATE tenant_members SET role = 'viewer' WHERE role IN ('fixer', 'fix_lead');
UPDATE tenant_invitations SET role = 'viewer' WHERE role IN ('fixer', 'fix_lead');
UPDATE saml_providers SET default_role = 'viewer' WHERE default_role = 'fixer';
UPDATE tenant_identity_providers SET default_role = 'viewer' WHERE default_role = 'fixer';
UPDATE scim_group_role_mappings SET role = 'viewer' WHERE role IN ('fixer', 'fix_lead');
UPDATE verified_domains SET jit_role = 'viewer' WHERE jit_role = 'fixer';
UPDATE verified_domains SET join_role = 'viewer' WHERE join_role = 'fixer';

CREATE OR REPLACE VIEW v_user_effective_role AS
SELECT m.user_id,
       m.tenant_id,
       COALESCE(sr.slug, CASE WHEN m.role IN ('member', 'viewer') THEN m.role ELSE 'viewer' END)::character varying(50) AS role,
       sr.name AS role_name,
       sr.hierarchy_level,
       COALESCE(sr.has_full_data_access, false) AS has_full_data_access
FROM tenant_members m
LEFT JOIN LATERAL (
    SELECT t.slug::character varying(50) AS slug, r.name, r.hierarchy_level, r.has_full_data_access
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    JOIN (VALUES
        ('00000000-0000-0000-0000-000000000001'::uuid, 'owner', 4),
        ('00000000-0000-0000-0000-000000000002'::uuid, 'admin', 3),
        ('00000000-0000-0000-0000-000000000003'::uuid, 'member', 2),
        ('00000000-0000-0000-0000-000000000004'::uuid, 'viewer', 1)) AS t(id, slug, rank) ON t.id = ur.role_id
    WHERE ur.user_id = m.user_id AND ur.tenant_id = m.tenant_id
    ORDER BY t.rank DESC
    LIMIT 1) sr ON true;

ALTER TABLE tenant_members DROP CONSTRAINT IF EXISTS chk_tenant_members_role,
    ADD CONSTRAINT chk_tenant_members_role CHECK (role IN ('owner', 'admin', 'member', 'viewer')) NOT VALID;
ALTER TABLE tenant_invitations DROP CONSTRAINT IF EXISTS chk_tenant_invitations_role,
    ADD CONSTRAINT chk_tenant_invitations_role CHECK (role IN ('admin', 'member', 'viewer')) NOT VALID;
ALTER TABLE saml_providers DROP CONSTRAINT IF EXISTS chk_saml_default_role,
    ADD CONSTRAINT chk_saml_default_role CHECK (default_role IN ('admin', 'member', 'viewer')) NOT VALID;
ALTER TABLE scim_group_role_mappings DROP CONSTRAINT IF EXISTS chk_scim_mapping_role,
    ADD CONSTRAINT chk_scim_mapping_role CHECK (role IN ('admin', 'member', 'viewer')) NOT VALID;
ALTER TABLE verified_domains DROP CONSTRAINT IF EXISTS chk_verified_domains_jit_role,
    DROP CONSTRAINT IF EXISTS chk_verified_domains_join_role,
    ADD CONSTRAINT chk_verified_domains_jit_role CHECK (jit_role IS NULL OR jit_role IN ('viewer', 'member')) NOT VALID,
    ADD CONSTRAINT chk_verified_domains_join_role CHECK (join_role IN ('viewer', 'member')) NOT VALID;

DELETE FROM role_permissions WHERE permission_id = 'findings:request'
    OR role_id IN ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000012');
DELETE FROM user_roles WHERE role_id IN ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000012');
DELETE FROM roles WHERE id IN ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000012');
DELETE FROM permissions WHERE id = 'findings:request';
