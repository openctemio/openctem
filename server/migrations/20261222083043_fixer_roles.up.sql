-- Built-in team roles "fixer" and "fix_lead" (permission.SystemRoles) and the
-- narrow permission findings:request (ask for a decision on a finding).
-- Additive: no member, invitation or default role changes. The view and the
-- CHECKs are widened to accept the two roles; the CHECKs are validated by the
-- next migration, without blocking writes.
INSERT INTO permissions (id, module_id, name, description, is_active, created_at)
VALUES
    ('findings:request', 'findings', 'Request Finding Decisions',
     'Ask security to decide on a finding (false positive, risk acceptance) without the right to edit it', true, now())
ON CONFLICT (id) DO NOTHING;

INSERT INTO roles (id, tenant_id, slug, name, description, is_system, hierarchy_level, has_full_data_access, created_at, updated_at)
VALUES
    ('00000000-0000-0000-0000-000000000011', NULL, 'fixer', 'Fixer',
     'Fixes the findings of their team and those assigned to them; never closes, verifies or re-scores', true, 30, false, now(), now()),
    ('00000000-0000-0000-0000-000000000012', NULL, 'fix_lead', 'Fix lead',
     'A fixer who also assigns findings and plans remediation tasks', true, 40, false, now(), now())
ON CONFLICT (id) DO NOTHING;

INSERT INTO role_permissions (id, role_id, permission_id, created_at)
SELECT uuid_generate_v7(), g.role_id, g.permission_id, now()
FROM (
    SELECT r.id AS role_id, p.id AS permission_id
    FROM (VALUES ('00000000-0000-0000-0000-000000000011'::uuid), ('00000000-0000-0000-0000-000000000012'::uuid)) AS r(id)
    CROSS JOIN unnest(ARRAY[
        'assets:read', 'assets:components:read',
        'findings:read', 'findings:vulnerabilities:read', 'findings:remediation:read', 'settings:sla:read',
        'findings:comment', 'findings:fix_apply', 'findings:request']) AS p(id)
    UNION ALL
    SELECT '00000000-0000-0000-0000-000000000012'::uuid, x.id
    FROM (VALUES ('findings:assign'), ('findings:remediation:write')) AS x(id)
    UNION ALL
    -- Owner, administrator and member already make these requests with
    -- findings:write; they carry the narrow permission so they may grant it.
    SELECT o.id, 'findings:request'
    FROM (VALUES ('00000000-0000-0000-0000-000000000001'::uuid), ('00000000-0000-0000-0000-000000000002'::uuid),
                 ('00000000-0000-0000-0000-000000000003'::uuid)) AS o(id)
) g
WHERE NOT EXISTS (
    SELECT 1 FROM role_permissions rp WHERE rp.role_id = g.role_id AND rp.permission_id = g.permission_id);

ALTER TABLE tenant_members DROP CONSTRAINT IF EXISTS chk_tenant_members_role,
    ADD CONSTRAINT chk_tenant_members_role
        CHECK (role IN ('owner', 'admin', 'member', 'viewer', 'fixer', 'fix_lead')) NOT VALID;
ALTER TABLE tenant_invitations DROP CONSTRAINT IF EXISTS chk_tenant_invitations_role,
    ADD CONSTRAINT chk_tenant_invitations_role
        CHECK (role IN ('admin', 'member', 'viewer', 'fixer', 'fix_lead')) NOT VALID;
ALTER TABLE saml_providers DROP CONSTRAINT IF EXISTS chk_saml_default_role,
    ADD CONSTRAINT chk_saml_default_role
        CHECK (default_role IN ('admin', 'member', 'viewer', 'fixer')) NOT VALID;
ALTER TABLE scim_group_role_mappings DROP CONSTRAINT IF EXISTS chk_scim_mapping_role,
    ADD CONSTRAINT chk_scim_mapping_role
        CHECK (role IN ('admin', 'member', 'viewer', 'fixer', 'fix_lead')) NOT VALID;
ALTER TABLE verified_domains DROP CONSTRAINT IF EXISTS chk_verified_domains_jit_role,
    DROP CONSTRAINT IF EXISTS chk_verified_domains_join_role,
    ADD CONSTRAINT chk_verified_domains_jit_role
        CHECK (jit_role IS NULL OR jit_role IN ('viewer', 'fixer', 'member')) NOT VALID,
    ADD CONSTRAINT chk_verified_domains_join_role
        CHECK (join_role IN ('viewer', 'fixer', 'member')) NOT VALID;

CREATE OR REPLACE VIEW v_user_effective_role AS
SELECT m.user_id,
       m.tenant_id,
       COALESCE(sr.slug, CASE WHEN m.role IN ('member', 'fix_lead', 'fixer', 'viewer') THEN m.role ELSE 'viewer' END)::character varying(50) AS role,
       sr.name AS role_name,
       sr.hierarchy_level,
       COALESCE(sr.has_full_data_access, false) AS has_full_data_access
FROM tenant_members m
LEFT JOIN LATERAL (
    SELECT t.slug::character varying(50) AS slug, r.name, r.hierarchy_level, r.has_full_data_access
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    JOIN (VALUES
        ('00000000-0000-0000-0000-000000000001'::uuid, 'owner', 6),
        ('00000000-0000-0000-0000-000000000002'::uuid, 'admin', 5),
        ('00000000-0000-0000-0000-000000000003'::uuid, 'member', 4),
        ('00000000-0000-0000-0000-000000000012'::uuid, 'fix_lead', 3),
        ('00000000-0000-0000-0000-000000000011'::uuid, 'fixer', 2),
        ('00000000-0000-0000-0000-000000000004'::uuid, 'viewer', 1)) AS t(id, slug, rank) ON t.id = ur.role_id
    WHERE ur.user_id = m.user_id AND ur.tenant_id = m.tenant_id
    ORDER BY t.rank DESC
    LIMIT 1) sr ON true;

COMMENT ON VIEW v_user_effective_role IS
    'Team role per membership: the highest SYSTEM role held (by role id), else the membership label capped at member. Custom roles never count.';
