-- Report the organizations whose list of what AI applications may do names
-- "make changes you may make yourself" (mcp:write) without "comment, report
-- fixes, send requests" (mcp:work): from this release on the first contains the
-- second. An organization that took the second one off its list to stop it has
-- to take off both. The list cannot say whether it was taken off or was never on
-- it, so every such organization is named by its id. Read-only: it changes no row.
DO $$
DECLARE
    r record;
    n integer := 0;
BEGIN
    -- A row security policy that would hide rows makes this fail, so the count
    -- is never too low.
    PERFORM set_config('row_security', 'off', true);
    FOR r IN
        SELECT id FROM tenants
        WHERE settings #> '{mcp,scopes}' ? 'mcp:write'
          AND NOT settings #> '{mcp,scopes}' ? 'mcp:work'
        ORDER BY created_at, id
    LOOP
        n := n + 1;
        RAISE NOTICE 'AI applications: the list of organization % names mcp:write and not mcp:work; it now allows mcp:work too', r.id;
    END LOOP;
    RAISE NOTICE 'AI applications: % organization(s) allow mcp:work because their list names mcp:write; to stop it, take both off the list', n;
END $$;
