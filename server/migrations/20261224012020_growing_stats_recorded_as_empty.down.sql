-- The function as migration refresh_growing_table_stats created it.
CREATE OR REPLACE FUNCTION refresh_growing_table_stats()
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET lock_timeout = '200ms'
AS $$
DECLARE
    -- 45 pages are about 500 findings; 32 MB about 60,000.
    c_min   CONSTANT bigint := 32;
    c_max   CONSTANT bigint := 32 * 1024 * 1024 / current_setting('block_size')::bigint;
    v_done  text := 'not_needed';
    v_right boolean;
    r       record;
BEGIN
    FOR r IN
        SELECT c.oid, c.relowner, format('%I.%I', n.nspname, c.relname) AS name
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.oid IN ('public.findings'::regclass)
          AND pg_relation_size(c.oid) / current_setting('block_size')::bigint BETWEEN c_min AND c_max
          AND pg_relation_size(c.oid) / current_setting('block_size')::bigint >= 4 * c.relpages
    LOOP
        v_right := pg_has_role(current_user, r.relowner, 'USAGE');
        IF NOT v_right AND current_setting('server_version_num')::int >= 170000 THEN
            v_right := has_table_privilege(current_user, r.oid, 'MAINTAIN');
        END IF;
        IF NOT v_right THEN
            RETURN 'no_right';
        END IF;
        IF NOT pg_try_advisory_xact_lock(hashtextextended('refresh_growing_table_stats', 0)) THEN
            RETURN 'busy';
        END IF;
        EXECUTE 'ANALYZE ' || r.name;
        v_done := 'refreshed';
    END LOOP;
    RETURN v_done;
EXCEPTION WHEN lock_not_available THEN
    RETURN 'busy';
END;
$$;

COMMENT ON FUNCTION refresh_growing_table_stats() IS
    'Analyzes the import tables that have grown fourfold since their last statistics while still small. Called by the import after a stored batch; owner rights, no input.';
