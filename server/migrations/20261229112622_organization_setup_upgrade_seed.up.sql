-- Who sets up an organization's sign-in (docs/specs/organization-sign-in-setup.md):
-- an installation that already has an organization keeps it with the platform
-- administrator until somebody answers the console's question. A new one has
-- only the system organization here, gets no row, and falls to the code default
-- (owners may). At most one row; no table changes.
INSERT INTO platform_settings (key, value, version, source, updated_at)
SELECT 'auth.organization_setup', '{"owners": false, "asked": false}'::jsonb, 1, 'migration', now()
WHERE EXISTS (SELECT 1 FROM tenants WHERE id <> '00000000-0000-0000-0000-000000000000')
ON CONFLICT (key) DO NOTHING;
