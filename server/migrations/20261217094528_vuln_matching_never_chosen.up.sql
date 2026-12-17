-- vuln_matching_never_chosen (up)
--
-- Vulnerability matching is on by default for every organization (owner
-- decision 2026-12-17, research note 549 F23, RFC-066 §9). Organizations
-- created before the feature shipped read it off: either the section is
-- absent (the code now reads the default, on) or a full settings write
-- stored enabled=false without anyone choosing it. Such an organization
-- that never saved its vulnerability matching settings gets enabled=true;
-- every other key of the section stays as stored.
--
-- A deliberate choice always leaves an audit row
-- tenant.vuln_matching_updated for the organization; any such row keeps the
-- section exactly as stored.
--
-- Data change, no schema change. Idempotent: a changed row is no longer
-- false. Writes no audit row (the audit log is a hash chain). The audit rows
-- are read once, through idx_audit_logs_action_logged_at (action first).
DO $$
DECLARE
    n integer;
BEGIN
    CREATE TEMP TABLE vuln_matching_chosen ON COMMIT DROP AS
        SELECT DISTINCT a.tenant_id AS tenant_id
          FROM audit_logs a
         WHERE a.action = 'tenant.vuln_matching_updated'
           AND a.tenant_id IS NOT NULL
        UNION
        SELECT DISTINCT a.resource_id::uuid
          FROM audit_logs a
         WHERE a.action = 'tenant.vuln_matching_updated'
           AND a.resource_type = 'tenant'
           AND a.resource_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    -- Batches of 500 organizations, each row locked only for its batch.
    LOOP
        UPDATE tenants t
           SET settings = jsonb_set(t.settings, '{vuln_matching,enabled}', 'true'::jsonb)
         WHERE t.id IN (
                SELECT c.id
                  FROM tenants c
                 WHERE jsonb_typeof(c.settings->'vuln_matching') = 'object'
                   AND COALESCE(c.settings->'vuln_matching'->'enabled', 'false'::jsonb) = 'false'::jsonb
                   AND NOT EXISTS (SELECT 1 FROM vuln_matching_chosen s WHERE s.tenant_id = c.id)
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE);
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END
$$;
