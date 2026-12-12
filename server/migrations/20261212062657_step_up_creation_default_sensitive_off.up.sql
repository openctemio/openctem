-- step_up_creation_default_sensitive_off (up)
--
-- Re-verification: the sensitive tier is off by default (owner decision
-- 2026-12-12, docs/architecture/step-up-reauth.md). Organizations created
-- after the policy shipped were given the then-default at creation
-- (critical once per 10 minutes, sensitive once per hour, routine off)
-- without anyone choosing it. Such an organization that never changed its
-- policy gets the sensitive tier off, like one that never stored a policy.
--
-- A deliberate choice always leaves an audit row
-- tenant.step_up_policy_changed for the organization; any such row, or any
-- other stored value, keeps the policy exactly as stored. Only the sensitive
-- rule changes; critical and routine stay as stored.
--
-- Data change, no schema change. Idempotent: a changed row no longer equals
-- the old default. Writes no audit row (the audit log is a hash chain).
-- The audit rows are read once, through idx_audit_logs_action_logged_at
-- (action first): only the rows of this one action are visited.
DO $$
DECLARE
    old_default CONSTANT jsonb := '{"critical":{"mode":"once_per_window","window":"10m"},"sensitive":{"mode":"once_per_window","window":"1h"},"routine":{"mode":"off"}}';
    n integer;
BEGIN
    CREATE TEMP TABLE step_up_chosen ON COMMIT DROP AS
        SELECT DISTINCT a.tenant_id AS tenant_id
          FROM audit_logs a
         WHERE a.action = 'tenant.step_up_policy_changed'
           AND a.tenant_id IS NOT NULL
        UNION
        SELECT DISTINCT a.resource_id::uuid
          FROM audit_logs a
         WHERE a.action = 'tenant.step_up_policy_changed'
           AND a.resource_type = 'tenant'
           AND a.resource_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    -- Batches of 500 organizations, each row locked only for its batch.
    LOOP
        UPDATE tenants t
           SET settings = jsonb_set(t.settings, '{security,step_up,sensitive}', '{"mode":"off"}'::jsonb)
         WHERE t.id IN (
                SELECT c.id
                  FROM tenants c
                 WHERE c.settings->'security'->'step_up' = old_default
                   AND NOT EXISTS (SELECT 1 FROM step_up_chosen s WHERE s.tenant_id = c.id)
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE);
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END
$$;
