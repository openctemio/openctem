-- A temporary limit keeps the limit it replaced (docs/specs/temporary-limits.md).
--
-- The trigger keeps it, not the server, so a server of the earlier version that
-- still runs during the update does not lose it either. previous_state of a limit
-- with an end date: 'set' (previous_value applies afterwards), 'none' (nothing was
-- set), NULL (stored before this file, and what it replaced is lost). Those are
-- listed for the administrators, no value is guessed.
--
-- Live impact: empty columns and a trigger, no row changes. The locks are short
-- and the limit keeps a wait for them short.
-- lock-ok(constraint): at most 19 rows for each organization, and every row passes because the columns are new
SET LOCAL lock_timeout = '2s';

ALTER TABLE tenant_limits
    ADD COLUMN previous_state  text,
    ADD COLUMN previous_value  integer,
    ADD COLUMN previous_reason text,
    ADD COLUMN previous_set_by uuid,
    ADD COLUMN previous_set_at timestamptz;
ALTER TABLE tenant_limits ADD CONSTRAINT chk_tenant_limits_previous CHECK (
    CASE previous_state
        WHEN 'set' THEN expires_at IS NOT NULL AND previous_value >= -1 AND previous_value IS NOT NULL
                        AND btrim(previous_reason) <> '' AND previous_reason IS NOT NULL AND previous_set_at IS NOT NULL
        WHEN 'none' THEN expires_at IS NOT NULL AND previous_value IS NULL AND previous_reason IS NULL
                         AND previous_set_by IS NULL AND previous_set_at IS NULL
        ELSE previous_state IS NULL AND previous_value IS NULL AND previous_reason IS NULL
             AND previous_set_by IS NULL AND previous_set_at IS NULL
    END);
COMMENT ON COLUMN tenant_limits.previous_state IS
    'Of a limit with an end date: set (previous_* apply from expires_at), none (nothing was set before), NULL (not known: stored before it was kept).';

CREATE FUNCTION keep_previous_tenant_limit() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.expires_at IS NULL THEN
        NEW.previous_state := NULL;
        NEW.previous_value := NULL;
        NEW.previous_reason := NULL;
        NEW.previous_set_by := NULL;
        NEW.previous_set_at := NULL;
    ELSIF TG_OP = 'INSERT' THEN
        NEW.previous_state := COALESCE(NEW.previous_state, 'none');
    ELSIF OLD.expires_at IS NULL AND NEW.previous_state IS NULL THEN
        NEW.previous_state := 'set';
        NEW.previous_value := OLD.value;
        NEW.previous_reason := OLD.reason;
        NEW.previous_set_by := OLD.set_by;
        NEW.previous_set_at := OLD.set_at;
    END IF;
    RETURN NEW;
END;
$$;
COMMENT ON FUNCTION keep_previous_tenant_limit() IS
    'Keeps the limit a temporary one replaces in the same row, and forgets it when a limit without an end date is set.';

CREATE TRIGGER trigger_keep_previous_tenant_limit
    BEFORE INSERT OR UPDATE ON tenant_limits
    FOR EACH ROW EXECUTE FUNCTION keep_previous_tenant_limit();
