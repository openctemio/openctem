-- Restores the two SQL sweeps as they were before
-- 20261221084056_drop_stuck_command_recovery_functions. The lease given to
-- held commands without one stays (it is a valid state).

CREATE OR REPLACE FUNCTION recover_stuck_platform_jobs(p_stuck_threshold_minutes integer, p_max_retries integer) RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    recovered_count INTEGER;
BEGIN
    WITH stuck_jobs AS (
        UPDATE commands
        SET sensor_id = NULL,
            status = 'pending',
            acknowledged_at = NULL,
            lease_expires_at = NULL,
            dispatch_attempts = dispatch_attempts + 1
        WHERE is_platform_job = TRUE
        AND status = 'acknowledged'
        AND sensor_id IS NOT NULL
        AND acknowledged_at < NOW() - (p_stuck_threshold_minutes || ' minutes')::INTERVAL
        AND dispatch_attempts < p_max_retries
        RETURNING id
    )
    SELECT COUNT(*) INTO recovered_count FROM stuck_jobs;

    RETURN recovered_count;
END;
$$;

CREATE OR REPLACE FUNCTION recover_stuck_platform_jobs(p_stuck_threshold_minutes integer) RETURNS integer
    LANGUAGE sql
    AS $$
    SELECT recover_stuck_platform_jobs(p_stuck_threshold_minutes, 3);
$$;

CREATE OR REPLACE FUNCTION recover_stuck_tenant_commands(p_stuck_threshold_minutes integer, p_max_retries integer) RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    recovered_count INTEGER;
BEGIN
    WITH stuck_commands AS (
        UPDATE commands
        SET sensor_id = NULL,
            status = 'pending',
            dispatch_attempts = dispatch_attempts + 1
        WHERE is_platform_job = FALSE
        AND status = 'acknowledged'
        AND sensor_id IS NOT NULL
        AND acknowledged_at < NOW() - (p_stuck_threshold_minutes || ' minutes')::INTERVAL
        AND dispatch_attempts < p_max_retries
        AND lease_expires_at IS NULL
        RETURNING id
    )
    SELECT COUNT(*) INTO recovered_count FROM stuck_commands;

    RETURN recovered_count;
END;
$$;
