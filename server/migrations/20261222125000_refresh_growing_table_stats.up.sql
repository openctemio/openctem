-- The first large import of findings on a new installation gets slower with
-- every batch. While findings is small, the foreign key check of each stored
-- row ("is there a finding with this id and tenant") may take an index that
-- starts with tenant_id and read every finding of the organization, and each
-- connection keeps that plan while the table grows. New statistics make every
-- connection plan again, but autovacuum looks only once a minute.
--
-- refresh_growing_table_stats() runs ANALYZE when a table has grown fourfold
-- since its last statistics and is still small. The import calls it after a
-- stored batch (docs/architecture/database-notes.md, "Statistics during an
-- import"). It answers what it did:
--   refreshed   at least one table was analyzed
--   not_needed  nothing has grown enough, or the tables are past the size
--               where autovacuum is enough
--   busy        another import is at it, or the table is locked
--   no_right    the function's owner may not analyze the table
--
-- Owner rights: the API's role does not own the tables, and ANALYZE without
-- the right only warns and does nothing. The function takes no input; the
-- tables are a fixed list of the ones measured to have the problem. Function
-- only: no table is changed or locked by this migration.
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

REVOKE EXECUTE ON FUNCTION refresh_growing_table_stats() FROM PUBLIC;

-- The roles that store findings (the API's role) call it.
DO $$
DECLARE
    g record;
BEGIN
    FOR g IN SELECT DISTINCT grantee
               FROM information_schema.role_table_grants
              WHERE table_schema = 'public' AND table_name = 'findings'
                AND privilege_type = 'INSERT'
                AND grantee NOT IN (current_user, 'PUBLIC') LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION refresh_growing_table_stats() TO %I', g.grantee);
    END LOOP;
END
$$;
