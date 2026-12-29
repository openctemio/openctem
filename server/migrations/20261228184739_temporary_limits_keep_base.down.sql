-- The earlier version ignores a limit whose end date has passed: write the one
-- that applies by now first. A temporary limit still running loses what it
-- replaced, as before.
DROP TRIGGER trigger_keep_previous_tenant_limit ON tenant_limits;
DROP FUNCTION keep_previous_tenant_limit();
ALTER TABLE tenant_limits DROP CONSTRAINT chk_tenant_limits_previous;
UPDATE tenant_limits
   SET value = previous_value, reason = previous_reason, set_by = previous_set_by, set_at = previous_set_at, expires_at = NULL
 WHERE previous_state = 'set' AND expires_at <= now();
ALTER TABLE tenant_limits
    DROP COLUMN previous_state,
    DROP COLUMN previous_value,
    DROP COLUMN previous_reason,
    DROP COLUMN previous_set_by,
    DROP COLUMN previous_set_at;
