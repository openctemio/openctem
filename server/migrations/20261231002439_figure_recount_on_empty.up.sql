-- A full recount of the prepared figures can be asked for
-- (docs/specs/prepared-cve-figures.md, "What marks an asset").
--
-- The figures follow marks set by row and statement triggers. Two writes set
-- none: emptying a table (TRUNCATE), and a statement run with triggers
-- switched off. The first asks for a recount by itself. The second has to
-- call dash_request_full_recount() in the same file; the migration check
-- refuses a migration that does not.
--
-- Live impact: no data changed. CREATE TRIGGER takes a short SHARE ROW
-- EXCLUSIVE lock on findings, finding_issue_links, finding_remediation_keys
-- and remediation_task_members.
--
-- expand-contract-ok: nothing is emptied; "truncate" is the event the new triggers answer

-- Every organization gets a requested run, which the maintainer takes like the
-- "Rebuild dashboard data" action of one organization. clock_timestamp(), not
-- now(): a run that started during this transaction did not see its writes and
-- must be followed by another.
CREATE OR REPLACE FUNCTION dash_request_full_recount()
RETURNS void
LANGUAGE sql
AS $$
    INSERT INTO dash_fact_status (tenant_id, rebuild_requested_at)
    SELECT id, clock_timestamp() FROM tenants
    WHERE id <> '00000000-0000-0000-0000-000000000000'
    ORDER BY id
    ON CONFLICT (tenant_id) DO UPDATE SET rebuild_requested_at = EXCLUDED.rebuild_requested_at;
$$;
COMMENT ON FUNCTION dash_request_full_recount() IS
    'Asks for a full recount of the prepared figures of every organization. Call it in any script that switches triggers off.';

CREATE OR REPLACE FUNCTION figures_recount_on_truncate()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM dash_request_full_recount();
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION figures_recount_on_truncate() IS
    'Trigger: a table the figures count was emptied, which marks no asset.';

DROP TRIGGER IF EXISTS trg_findings_recount_on_truncate ON findings;
CREATE TRIGGER trg_findings_recount_on_truncate
    AFTER TRUNCATE ON findings
    FOR EACH STATEMENT EXECUTE FUNCTION figures_recount_on_truncate();
DROP TRIGGER IF EXISTS trg_finding_issue_links_recount_on_truncate ON finding_issue_links;
CREATE TRIGGER trg_finding_issue_links_recount_on_truncate
    AFTER TRUNCATE ON finding_issue_links
    FOR EACH STATEMENT EXECUTE FUNCTION figures_recount_on_truncate();
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_recount_on_truncate ON finding_remediation_keys;
CREATE TRIGGER trg_finding_remediation_keys_recount_on_truncate
    AFTER TRUNCATE ON finding_remediation_keys
    FOR EACH STATEMENT EXECUTE FUNCTION figures_recount_on_truncate();
DROP TRIGGER IF EXISTS trg_remediation_task_members_recount_on_truncate ON remediation_task_members;
CREATE TRIGGER trg_remediation_task_members_recount_on_truncate
    AFTER TRUNCATE ON remediation_task_members
    FOR EACH STATEMENT EXECUTE FUNCTION figures_recount_on_truncate();
