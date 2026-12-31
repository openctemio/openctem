-- Marks for the prepared CVE figures (docs/specs/prepared-cve-figures.md).
--
-- A mark now says which inputs changed: 64 = a finding's CVE inputs that the
-- dashboard does not read (CVE, CVSS score, exploit, known fix, remediation
-- task), 128 = the last-seen date of a finding with a CVE moved. The
-- dashboard refresh ignores both bits. Also marks closure_reason and
-- created_at changes, which the dashboard facts read and nothing marked.
--
-- Nothing reads bits 64 and 128 yet: the refresh deletes such marks without
-- using them. That loses nothing only because the upgrade that adds the
-- figure tables fills them by a full recount of every asset, which counts
-- whatever changed between the two upgrades. That upgrade has to do so.
--
-- findings.fix_known stores the finding row's own "a fix is known", so that the
-- marking below compares two booleans instead of reading two documents. NULL
-- means "not computed yet": no backfill, readers fall back to the documents.
--
-- Live impact: no data changed. ADD COLUMN (nullable, no default) is a catalog
-- change under a short ACCESS EXCLUSIVE lock on findings. CREATE TRIGGER takes
-- a short SHARE ROW EXCLUSIVE lock on findings, finding_remediation_keys and
-- remediation_task_members.

ALTER TABLE findings ADD COLUMN IF NOT EXISTS fix_known boolean;
COMMENT ON COLUMN findings.fix_known IS
    'The row''s own "a fix is known" (finding_row_fix_known), set by trg_findings_zz_fix_known. NULL = not computed yet: read it through finding_row_fix_known.';

-- The part of "a fix is known" that the finding row itself holds; the other
-- part is a row in finding_remediation_keys (vulnerability.FindingFixKnownSQL).
-- The stored value when there is one, else the documents. CASE, not AND: the
-- order in which AND is evaluated is not promised, and jsonb_array_length of
-- anything but an array fails the statement.
CREATE OR REPLACE FUNCTION finding_row_fix_known(p_fix_known boolean, p_remediation jsonb, p_metadata jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT COALESCE(p_fix_known,
        p_remediation->>'fix_available' = 'true'
        OR CASE WHEN jsonb_typeof(p_metadata->'fixed_versions') = 'array'
                THEN jsonb_array_length(p_metadata->'fixed_versions') > 0
                ELSE FALSE END,
        FALSE)
$$;
COMMENT ON FUNCTION finding_row_fix_known(boolean, jsonb, jsonb) IS
    'Whether the finding row itself says a fix is known (scanner remediation or fixed versions); the stored findings.fix_known wins.';

-- Runs only for a write that names one of the two documents. "zz": after the
-- other BEFORE triggers, so that it reads the row as it will be stored.
CREATE OR REPLACE FUNCTION findings_set_fix_known()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.fix_known := finding_row_fix_known(NULL::boolean, NEW.remediation, NEW.metadata);
    RETURN NEW;
END;
$$;
COMMENT ON FUNCTION findings_set_fix_known() IS
    'Row trigger: computes findings.fix_known from the remediation and metadata being written.';
DROP TRIGGER IF EXISTS trg_findings_zz_fix_known ON findings;
CREATE TRIGGER trg_findings_zz_fix_known
    BEFORE INSERT OR UPDATE OF remediation, metadata ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_set_fix_known();

-- The columns each set of figures is computed from. A test writes every one
-- of them alone and expects a mark: a new input must be added here and to the
-- trigger that marks it.
CREATE OR REPLACE VIEW dash_figure_inputs WITH (security_invoker = true) AS
SELECT f.id, f.tenant_id, f.asset_id, f.status, f.severity, f.priority_class, f.sla_status,
       f.sla_deadline, f.source, f.is_in_kev, f.is_reachable, f.first_detected_at, f.created_at,
       f.resolved_at, f.last_reopened_at, f.closure_reason, f.pentest_campaign_id, f.branch_only,
       f.epss_score, f.practice, f.asset_out_of_scope, f.verification_state
FROM findings f;
COMMENT ON VIEW dash_figure_inputs IS
    'Inputs of the dashboard facts: the findings columns dash_recompute_asset may read.';

CREATE OR REPLACE VIEW cve_figure_inputs WITH (security_invoker = true) AS
SELECT f.id, f.tenant_id, f.asset_id, f.cve_id, f.status, f.severity, f.priority_class,
       f.sla_status, f.sla_deadline, f.source, f.pentest_campaign_id, f.is_in_kev,
       f.exploit_available, f.cvss_score, f.epss_score, f.first_detected_at, f.last_seen_at,
       f.branch_only, f.asset_out_of_scope, f.verification_state,
       (finding_row_fix_known(f.fix_known, f.remediation, f.metadata)
        OR EXISTS (SELECT 1 FROM finding_remediation_keys k
                   WHERE k.finding_id = f.id AND k.tenant_id = f.tenant_id)) AS fix_known,
       EXISTS (SELECT 1 FROM remediation_task_members m
               WHERE m.tenant_id = f.tenant_id AND m.finding_id = f.id
                 AND m.left_at IS NULL AND m.role = 'primary') AS in_task,
       a.is_internet_accessible, a.exposure, a.is_crown_jewel, a.program_only
FROM findings f
LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
WHERE f.cve_id IS NOT NULL;
COMMENT ON VIEW cve_figure_inputs IS
    'Inputs of the prepared CVE figures, one row per finding with a CVE.';

CREATE OR REPLACE FUNCTION public.dash_mark_from_finding_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- A changed finding is on one side and not on the other: both its old and
    -- its new asset are marked. Each of the three comparisons has its own
    -- columns, so the mark says what changed. A transition table holds whole
    -- rows and spills to disk: each is read once into a narrow copy, and the
    -- comparisons read the copies.
    INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
    WITH o AS MATERIALIZED (
        SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source, is_in_kev,
               is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score, resolved_at,
               last_reopened_at, practice, asset_out_of_scope, verification_state, closure_reason, created_at, cve_id,
               cvss_score, exploit_available, last_seen_at,
               fix_known
        FROM old_rows),
    n AS MATERIALIZED (
        SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source, is_in_kev,
               is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score, resolved_at,
               last_reopened_at, practice, asset_out_of_scope, verification_state, closure_reason, created_at, cve_id,
               cvss_score, exploit_available, last_seen_at,
               fix_known
        FROM new_rows)
    SELECT c.tenant_id, c.asset_id, c.reasons
    FROM (
        SELECT x.tenant_id, COALESCE(x.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) AS asset_id,
               bit_or(x.reason)::smallint AS reasons
        FROM (
            SELECT tenant_id, asset_id, 1 AS reason FROM (
                (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline,
                        source, is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only,
                        epss_score, resolved_at, last_reopened_at, practice, asset_out_of_scope,
                        verification_state, closure_reason, created_at FROM n
                 EXCEPT
                 SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline,
                        source, is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only,
                        epss_score, resolved_at, last_reopened_at, practice, asset_out_of_scope,
                        verification_state, closure_reason, created_at FROM o)
                UNION ALL
                (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline,
                        source, is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only,
                        epss_score, resolved_at, last_reopened_at, practice, asset_out_of_scope,
                        verification_state, closure_reason, created_at FROM o
                 EXCEPT
                 SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline,
                        source, is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only,
                        epss_score, resolved_at, last_reopened_at, practice, asset_out_of_scope,
                        verification_state, closure_reason, created_at FROM n)
            ) d
            UNION ALL
            SELECT tenant_id, asset_id, 64 AS reason FROM (
                (SELECT id, tenant_id, asset_id, cve_id, cvss_score, exploit_available, fix_known FROM n WHERE cve_id IS NOT NULL
                 EXCEPT
                 SELECT id, tenant_id, asset_id, cve_id, cvss_score, exploit_available, fix_known FROM o WHERE cve_id IS NOT NULL)
                UNION ALL
                (SELECT id, tenant_id, asset_id, cve_id, cvss_score, exploit_available, fix_known FROM o WHERE cve_id IS NOT NULL
                 EXCEPT
                 SELECT id, tenant_id, asset_id, cve_id, cvss_score, exploit_available, fix_known FROM n WHERE cve_id IS NOT NULL)
            ) v
            UNION ALL
            SELECT tenant_id, asset_id, 128 AS reason FROM (
                (SELECT id, tenant_id, asset_id, last_seen_at FROM n WHERE cve_id IS NOT NULL
                 EXCEPT
                 SELECT id, tenant_id, asset_id, last_seen_at FROM o WHERE cve_id IS NOT NULL)
                UNION ALL
                (SELECT id, tenant_id, asset_id, last_seen_at FROM o WHERE cve_id IS NOT NULL
                 EXCEPT
                 SELECT id, tenant_id, asset_id, last_seen_at FROM n WHERE cve_id IS NOT NULL)
            ) s
        ) x
        GROUP BY 1, 2
    ) c
    WHERE EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id)
      AND NOT EXISTS (
        SELECT 1 FROM dash_dirty_assets d
        WHERE d.tenant_id = c.tenant_id AND d.asset_id = c.asset_id AND d.reasons & c.reasons = c.reasons
        LIMIT 1
        FOR KEY SHARE SKIP LOCKED)
    ORDER BY c.tenant_id, c.asset_id;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION dash_mark_from_finding_update() IS
    'Statement trigger: marks the (tenant, asset), and the previous asset of a moved finding, of findings whose figure inputs changed; the reasons say which.';

-- Remediation keys and task members say whether a finding has a known fix or
-- is in a task. They name the finding; its asset is read by primary key (an
-- array condition keeps that an index read whatever plan is kept). A finding
-- that is already gone was marked by its own delete.
CREATE OR REPLACE FUNCTION cve_mark_findings(p_ids uuid[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
    SELECT c.tenant_id, c.asset_id, 64
    FROM (SELECT DISTINCT f.tenant_id,
                 COALESCE(f.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) AS asset_id
          FROM findings f
          WHERE f.id = ANY(p_ids) AND f.cve_id IS NOT NULL) c
    WHERE EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id)
      AND NOT EXISTS (
        SELECT 1 FROM dash_dirty_assets d
        WHERE d.tenant_id = c.tenant_id AND d.asset_id = c.asset_id AND d.reasons & 64 = 64
        LIMIT 1
        FOR KEY SHARE SKIP LOCKED)
    ORDER BY c.tenant_id, c.asset_id;
END;
$$;
COMMENT ON FUNCTION cve_mark_findings(uuid[]) IS
    'Marks the assets of these findings for the CVE figures (reason 64).';

CREATE OR REPLACE FUNCTION cve_mark_from_link_rows() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM cve_mark_findings(ARRAY(SELECT r.finding_id FROM changed_rows r));
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION cve_mark_from_link_rows() IS
    'Statement trigger: inserted or deleted rows that name a finding mark its asset.';

-- A key rewritten by an import changes nothing that is counted: only the
-- finding it belongs to matters.
CREATE OR REPLACE FUNCTION cve_mark_from_key_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM cve_mark_findings(ARRAY(
        SELECT x.finding_id FROM (
            (SELECT finding_id, tenant_id FROM new_rows EXCEPT SELECT finding_id, tenant_id FROM old_rows)
            UNION ALL
            (SELECT finding_id, tenant_id FROM old_rows EXCEPT SELECT finding_id, tenant_id FROM new_rows)
        ) x));
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION cve_mark_from_key_update() IS
    'Statement trigger: remediation keys moved to another finding mark both.';

CREATE OR REPLACE FUNCTION cve_mark_from_member_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM cve_mark_findings(ARRAY(
        SELECT x.finding_id FROM (
            (SELECT finding_id, tenant_id, role, left_at FROM new_rows
             EXCEPT SELECT finding_id, tenant_id, role, left_at FROM old_rows)
            UNION ALL
            (SELECT finding_id, tenant_id, role, left_at FROM old_rows
             EXCEPT SELECT finding_id, tenant_id, role, left_at FROM new_rows)
        ) x));
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION cve_mark_from_member_update() IS
    'Statement trigger: a finding that joins or leaves a remediation task marks its asset.';

DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_insert ON finding_remediation_keys;
CREATE TRIGGER trg_finding_remediation_keys_cve_insert
    AFTER INSERT ON finding_remediation_keys REFERENCING NEW TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_link_rows();
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_delete ON finding_remediation_keys;
CREATE TRIGGER trg_finding_remediation_keys_cve_delete
    AFTER DELETE ON finding_remediation_keys REFERENCING OLD TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_link_rows();
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_update ON finding_remediation_keys;
CREATE TRIGGER trg_finding_remediation_keys_cve_update
    AFTER UPDATE ON finding_remediation_keys REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_key_update();

DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_insert ON remediation_task_members;
CREATE TRIGGER trg_remediation_task_members_cve_insert
    AFTER INSERT ON remediation_task_members REFERENCING NEW TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_link_rows();
DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_delete ON remediation_task_members;
CREATE TRIGGER trg_remediation_task_members_cve_delete
    AFTER DELETE ON remediation_task_members REFERENCING OLD TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_link_rows();
DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_update ON remediation_task_members;
CREATE TRIGGER trg_remediation_task_members_cve_update
    AFTER UPDATE ON remediation_task_members REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION cve_mark_from_member_update();

COMMENT ON TABLE dash_dirty_assets IS
    'Assets to recompute. reasons bits: 1 findings changed, 2 asset row changed (insert, delete, watched attribute), 4 asset group membership, 8 asset ownership, 16 an open finding crossed an age band, 32 compliance check states changed, 64 CVE inputs of findings, 128 last seen of findings with a CVE. asset_id all-zero = findings without an asset. Several rows per asset may exist; the maintainer ORs them.';
