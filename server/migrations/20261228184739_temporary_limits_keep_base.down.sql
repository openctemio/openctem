-- The earlier version ignores a limit whose end date has passed: write the one
-- that applies by now first. A temporary limit still running loses what it
-- replaced, as before. Runs again without an error.
DROP TRIGGER IF EXISTS trigger_keep_previous_tenant_limit ON tenant_limits;
DROP FUNCTION IF EXISTS keep_previous_tenant_limit();
ALTER TABLE tenant_limits DROP CONSTRAINT IF EXISTS chk_tenant_limits_previous;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'tenant_limits' AND column_name = 'previous_state') THEN
        UPDATE tenant_limits
           SET value = previous_value, reason = previous_reason, set_by = previous_set_by, set_at = previous_set_at, expires_at = NULL
         WHERE previous_state = 'set' AND expires_at <= now();
    END IF;
END;
$$;
ALTER TABLE tenant_limits
    DROP COLUMN IF EXISTS previous_state,
    DROP COLUMN IF EXISTS previous_value,
    DROP COLUMN IF EXISTS previous_reason,
    DROP COLUMN IF EXISTS previous_set_by,
    DROP COLUMN IF EXISTS previous_set_at;
