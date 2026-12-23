-- Triggers on updates of many rows no longer match old rows to new ones with a
-- join (docs/development/migrations.md, "Statement triggers").
--
-- The database keeps the plan of a trigger's query per connection, made for
-- the first statement that connection ran. After an update of one row that
-- plan compares every old row with every new row: an update of 5,000 findings
-- took 26 s instead of 2.4 s on a connection that had updated one before.
-- Reading both sides once, with EXCEPT or a window over the id, costs the same
-- whatever the plan was made for.
--
-- What each trigger records does not change
-- (TestBatchTriggersRecordTheSame_DB).
--
-- Live impact: replaces five functions (catalog change only); no data changed.

CREATE OR REPLACE FUNCTION public.dash_mark_from_finding_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- A changed finding is on one side and not on the other: both its old and
    -- its new asset are marked.
    INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
    SELECT c.tenant_id, c.asset_id, 1
    FROM (
        SELECT DISTINCT x.tenant_id, COALESCE(x.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) AS asset_id
        FROM (
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM new_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM old_rows)
            UNION ALL
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM old_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM new_rows)
        ) x
    ) c
    WHERE EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id)
      AND NOT EXISTS (
        SELECT 1 FROM dash_dirty_assets d
        WHERE d.tenant_id = c.tenant_id AND d.asset_id = c.asset_id AND d.reasons & 1 = 1
        LIMIT 1
        FOR KEY SHARE SKIP LOCKED)
    ORDER BY c.tenant_id, c.asset_id;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.threat_alert_queue_from_finding_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    WITH c AS MATERIALIZED (
        SELECT u.tenant_id, u.id, u.asset_id, u.cve_id,
               (u.old_branch_only AND NOT u.branch_only) AS promoted
          FROM (SELECT r.*, lag(r.id) OVER w AS old_id, lag(r.status) OVER w AS old_status,
                       lag(r.branch_only) OVER w AS old_branch_only
                  FROM (SELECT false AS is_new, tenant_id, id, asset_id, cve_id, status, branch_only FROM old_rows
                        UNION ALL
                        SELECT true, tenant_id, id, asset_id, cve_id, status, branch_only FROM new_rows) r
                WINDOW w AS (PARTITION BY r.id ORDER BY r.is_new)) u
         WHERE u.is_new AND u.old_id IS NOT NULL
           AND (u.status IS DISTINCT FROM u.old_status OR (u.old_branch_only AND NOT u.branch_only)))
    SELECT k.tenant_id, k.vuln_id FROM (
        SELECT ta.tenant_id, ta.vuln_id
          FROM c JOIN threat_alerts ta ON ta.tenant_id = c.tenant_id AND ta.vuln_id = c.cve_id
        UNION
        SELECT ta.tenant_id, ta.vuln_id
          FROM c
          JOIN threat_alert_assets taa ON taa.tenant_id = c.tenant_id AND taa.asset_id = c.asset_id AND taa.finding_id = c.id
          JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
        UNION
        SELECT c.tenant_id, c.cve_id FROM c WHERE c.promoted AND c.cve_id IS NOT NULL
    ) k
     ORDER BY k.tenant_id, k.vuln_id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.branch_finding_counts_from_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM refresh_branch_finding_counts(ARRAY(
        WITH moved AS (
            (SELECT id, tenant_id, branch_id, status::text, severity::text FROM new_rows
             EXCEPT
             SELECT id, tenant_id, branch_id, status::text, severity::text FROM old_rows)
            UNION ALL
            (SELECT id, tenant_id, branch_id, status::text, severity::text FROM old_rows
             EXCEPT
             SELECT id, tenant_id, branch_id, status::text, severity::text FROM new_rows)
        )
        SELECT m.branch_id FROM moved m WHERE m.branch_id IS NOT NULL
        UNION
        SELECT occ.branch_id FROM (SELECT DISTINCT id, tenant_id FROM moved) m
        JOIN finding_branch_occurrences occ ON occ.finding_id = m.id AND occ.tenant_id = m.tenant_id));
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.branch_finding_counts_from_occurrence_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM refresh_branch_finding_counts(ARRAY(
        SELECT DISTINCT x.branch_id
        FROM (
            (SELECT id, status, branch_id FROM new_rows EXCEPT SELECT id, status, branch_id FROM old_rows)
            UNION ALL
            (SELECT id, status, branch_id FROM old_rows EXCEPT SELECT id, status, branch_id FROM new_rows)
        ) x
        WHERE x.branch_id IS NOT NULL));
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.trg_finding_evidence_bump_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_findings uuid[];
    v_tenants uuid[];
BEGIN
    SELECT coalesce(array_agg(u.finding_id), '{}'), coalesce(array_agg(u.tenant_id), '{}')
      INTO v_findings, v_tenants
      FROM (SELECT r.*, lag(r.id) OVER w AS old_id, lag(r.role) OVER w AS old_role,
                   lag(r."position") OVER w AS old_position, lag(r.content_sha256) OVER w AS old_sha256
              FROM (SELECT false AS is_new, id, finding_id, tenant_id, role, "position", content_sha256 FROM old_rows
                    UNION ALL
                    SELECT true, id, finding_id, tenant_id, role, "position", content_sha256 FROM new_rows) r
            WINDOW w AS (PARTITION BY r.id ORDER BY r.is_new)) u
     WHERE u.is_new AND u.old_id IS NOT NULL
       AND (u.role IS DISTINCT FROM u.old_role OR u."position" IS DISTINCT FROM u.old_position
            OR u.content_sha256 IS DISTINCT FROM u.old_sha256);
    PERFORM finding_evidence_bump_version(v_findings, v_tenants);
    RETURN NULL;
END;
$$;
