-- retest_auto_resolve_never_chosen (up)
--
-- A confirmed retest follows the closing mode by default (owner decision
-- 2026-12-17, research note 549 F21, docs/architecture/finding-retest-checks.md).
-- settings.retest.auto_resolve used to be stored as false in every
-- organization created since the retest settings existed (the creation
-- default was written in full), without anyone choosing it. An organization
-- that never saved its retest settings gets the key removed, so it reads the
-- new default (on; the closing mode still decides: auto closes, review
-- proposes, off keeps the finding open).
--
-- A deliberate choice always leaves an audit row tenant.retest_updated for
-- the organization; any such row, or a stored true, keeps the value exactly
-- as stored. Only the auto_resolve key changes.
--
-- Data change, no schema change. Idempotent: a changed row no longer has the
-- key. Writes no audit row (the audit log is a hash chain). The audit rows
-- are read once, through idx_audit_logs_action_logged_at (action first).
DO $$
DECLARE
    n integer;
BEGIN
    CREATE TEMP TABLE retest_chosen ON COMMIT DROP AS
        SELECT DISTINCT a.tenant_id AS tenant_id
          FROM audit_logs a
         WHERE a.action = 'tenant.retest_updated'
           AND a.tenant_id IS NOT NULL
        UNION
        SELECT DISTINCT a.resource_id::uuid
          FROM audit_logs a
         WHERE a.action = 'tenant.retest_updated'
           AND a.resource_type = 'tenant'
           AND a.resource_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    -- Batches of 500 organizations, each row locked only for its batch.
    LOOP
        UPDATE tenants t
           SET settings = jsonb_set(t.settings, '{retest}', (t.settings->'retest') - 'auto_resolve')
         WHERE t.id IN (
                SELECT c.id
                  FROM tenants c
                 WHERE jsonb_typeof(c.settings->'retest') = 'object'
                   AND c.settings->'retest'->'auto_resolve' = 'false'::jsonb
                   AND NOT EXISTS (SELECT 1 FROM retest_chosen s WHERE s.tenant_id = c.id)
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE);
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END
$$;
