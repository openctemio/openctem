-- custom_templates_never_chosen (up)
--
-- Custom templates in sensor jobs are on by default (owner decision
-- 2026-12-17, research note 549 OD-9: the organization's own content, still
-- signed and bound by the tier ceiling). The switch
-- settings.security.allow_sensor_custom_templates is stored with omitempty,
-- so "never chosen" and "turned off" both read as absent or false. Turning
-- it off always leaves an audit row sensor.opt_in_changed with
-- metadata.setting = allow_sensor_custom_templates and metadata.to = false:
-- such an organization keeps it off. Every other organization that has it
-- off gets it on. An organization with empty settings already reads the
-- code default (on) and is left as it is.
--
-- Data change, no schema change. Idempotent: a changed row reads true.
-- Writes no audit row (the audit log is a hash chain). The audit rows are
-- read once, through idx_audit_logs_action_logged_at (action first).
DO $$
DECLARE
    n integer;
BEGIN
    CREATE TEMP TABLE custom_templates_turned_off ON COMMIT DROP AS
        SELECT DISTINCT a.tenant_id AS tenant_id
          FROM audit_logs a
         WHERE a.action = 'sensor.opt_in_changed'
           AND a.tenant_id IS NOT NULL
           AND a.metadata->>'setting' = 'allow_sensor_custom_templates'
           AND a.metadata->>'to' = 'false'
        UNION
        SELECT DISTINCT a.resource_id::uuid
          FROM audit_logs a
         WHERE a.action = 'sensor.opt_in_changed'
           AND a.resource_type = 'tenant'
           AND a.resource_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
           AND a.metadata->>'setting' = 'allow_sensor_custom_templates'
           AND a.metadata->>'to' = 'false';

    -- Batches of 500 organizations, each row locked only for its batch.
    LOOP
        UPDATE tenants t
           SET settings = jsonb_set(t.settings, '{security}',
                   CASE WHEN jsonb_typeof(t.settings->'security') = 'object' THEN t.settings->'security' ELSE '{}'::jsonb END
                   || '{"allow_sensor_custom_templates": true}'::jsonb)
         WHERE t.id IN (
                SELECT c.id
                  FROM tenants c
                 WHERE c.settings IS NOT NULL
                   AND jsonb_typeof(c.settings) = 'object'
                   AND c.settings <> '{}'::jsonb
                   AND COALESCE(c.settings->'security'->'allow_sensor_custom_templates', 'false'::jsonb) <> 'true'::jsonb
                   AND NOT EXISTS (SELECT 1 FROM custom_templates_turned_off o WHERE o.tenant_id = c.id)
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE);
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END
$$;
