-- An import after most findings were deleted is slow for the reason a first
-- import was (migration refresh_growing_table_stats): the table is recorded
-- with 0 rows, its file keeps its size, so it never grows fourfold, and the
-- foreign key check of each stored finding reads every finding of the
-- organization. The dashboard's queue dash_dirty_assets is emptied all the
-- time and has the same problem.
-- Spec: docs/specs/import-statistics-empty-table.md.
--
-- Function only: no table is changed or locked by this migration. Owner and
-- EXECUTE rights stay as they are.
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
    c_large CONSTANT bigint := 32 * 1024 * 1024 / current_setting('block_size')::bigint;
    v_usual CONSTANT text := current_setting('default_statistics_target');
    v_done  boolean := false;
    v_busy  boolean := false;
    v_right boolean;
    r       record;
BEGIN
    -- ANALYZE keeps its lock to the end of the transaction: never over a batch.
    IF pg_current_xact_id_if_assigned() IS NOT NULL THEN
        RETURN 'in_transaction';
    END IF;
    FOR r IN
        SELECT t.oid, t.relowner, t.name, t.pages > c_large AS large
        FROM (SELECT c.oid, c.relowner, c.relpages, c.reltuples, format('%I.%I', n.nspname, c.relname) AS name,
                     pg_relation_size(c.oid) / current_setting('block_size')::bigint AS pages
              FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE c.oid IN (to_regclass('public.findings'), to_regclass('public.dash_dirty_assets'))) t
        WHERE t.pages >= c_min
          AND ((t.pages <= c_large AND t.pages >= 4 * t.relpages)
            -- Recorded with 0 rows: once a minute, or as soon as 5,000 rows
            -- were written since. Only an ANALYZE by command counts, not
            -- autovacuum's: an import that starts right after it does not wait.
            OR (t.reltuples = 0
                AND (COALESCE(pg_stat_get_last_analyze_time(t.oid) < clock_timestamp() - interval '1 minute', true)
                  OR pg_stat_get_mod_since_analyze(t.oid) >= 5000)))
        ORDER BY t.name DESC -- findings first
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
        BEGIN
            -- A large table: a small sample first, 3,000 pages. The usual one
            -- takes seconds on a full table; on a nearly empty one it is quick,
            -- and finds the few rows a small sample misses.
            IF r.large THEN
                PERFORM set_config('default_statistics_target', '10', true);
                EXECUTE 'ANALYZE ' || r.name;
                PERFORM set_config('default_statistics_target', v_usual, true);
            END IF;
            IF NOT r.large OR (SELECT c.reltuples = 0 FROM pg_class c WHERE c.oid = r.oid) THEN
                EXECUTE 'ANALYZE ' || r.name;
            END IF;
            v_done := true;
        EXCEPTION WHEN lock_not_available THEN
            v_busy := true; -- the other table still gets its turn
        END;
    END LOOP;
    RETURN CASE WHEN v_done THEN 'refreshed' WHEN v_busy THEN 'busy' ELSE 'not_needed' END;
END;
$$;

COMMENT ON FUNCTION refresh_growing_table_stats() IS
    'Analyzes findings and dash_dirty_assets when they have grown fourfold since their last statistics while still small, or are recorded with 0 rows. Called by the import after a stored batch; owner rights, no input.';
