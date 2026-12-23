-- The five functions as they were before.

CREATE OR REPLACE FUNCTION public.dash_mark_from_finding_update()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
    SELECT c.tenant_id, c.asset_id, 1
    FROM (
        SELECT DISTINCT x.tenant_id, COALESCE(x.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) AS asset_id
        FROM new_rows n
        JOIN old_rows o ON o.id = n.id
        CROSS JOIN LATERAL (VALUES (n.tenant_id, n.asset_id), (o.tenant_id, o.asset_id)) x(tenant_id, asset_id)
        WHERE (o.status, o.severity, o.priority_class, o.sla_status, o.sla_deadline, o.source, o.is_in_kev,
               o.is_reachable, o.first_detected_at, o.pentest_campaign_id, o.asset_id, o.branch_only,
               o.epss_score, o.resolved_at, o.last_reopened_at, o.tenant_id, o.practice)
              IS DISTINCT FROM
              (n.status, n.severity, n.priority_class, n.sla_status, n.sla_deadline, n.source, n.is_in_kev,
               n.is_reachable, n.first_detected_at, n.pentest_campaign_id, n.asset_id, n.branch_only,
               n.epss_score, n.resolved_at, n.last_reopened_at, n.tenant_id, n.practice)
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
$function$;

CREATE OR REPLACE FUNCTION threat_alert_queue_from_finding_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    WITH c AS MATERIALIZED (
        SELECT n.tenant_id, n.id, n.asset_id, n.cve_id,
               (o.branch_only AND NOT n.branch_only) AS promoted
          FROM new_rows n JOIN old_rows o ON o.id = n.id
         WHERE n.status IS DISTINCT FROM o.status
            OR (o.branch_only AND NOT n.branch_only))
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

CREATE OR REPLACE FUNCTION branch_finding_counts_from_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM refresh_branch_finding_counts(ARRAY(
        WITH moved AS (
            SELECT n.id, n.tenant_id, n.branch_id AS new_branch, o.branch_id AS old_branch
            FROM new_rows n
            JOIN old_rows o ON o.id = n.id
            WHERE (o.status::text, o.severity::text, o.branch_id)
                  IS DISTINCT FROM (n.status::text, n.severity::text, n.branch_id)
        )
        SELECT m.new_branch FROM moved m WHERE m.new_branch IS NOT NULL
        UNION
        SELECT m.old_branch FROM moved m WHERE m.old_branch IS NOT NULL
        UNION
        SELECT occ.branch_id FROM moved m
        JOIN finding_branch_occurrences occ ON occ.finding_id = m.id AND occ.tenant_id = m.tenant_id));
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION branch_finding_counts_from_occurrence_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM refresh_branch_finding_counts(ARRAY(
        SELECT DISTINCT x.branch_id
        FROM new_rows n
        JOIN old_rows o ON o.id = n.id
        CROSS JOIN LATERAL (VALUES (n.branch_id), (o.branch_id)) x(branch_id)
        WHERE x.branch_id IS NOT NULL
          AND (o.status, o.branch_id) IS DISTINCT FROM (n.status, n.branch_id)));
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION trg_finding_evidence_bump_update() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_findings uuid[];
    v_tenants uuid[];
BEGIN
    SELECT coalesce(array_agg(n.finding_id), '{}'), coalesce(array_agg(n.tenant_id), '{}')
      INTO v_findings, v_tenants
      FROM new_rows n JOIN old_rows o ON o.id = n.id
     WHERE n.role IS DISTINCT FROM o.role OR n."position" IS DISTINCT FROM o."position"
        OR n.content_sha256 IS DISTINCT FROM o.content_sha256;
    PERFORM finding_evidence_bump_version(v_findings, v_tenants);
    RETURN NULL;
END $$;
