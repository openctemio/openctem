-- Dashboard facts: the change queue can no longer stick on one batch
-- (docs/architecture/dashboards.md, "Facts maintainer", "A stuck queue").
--
-- 1. dash_recompute_asset read the same-issue links with a join on
--    "g.id = l.primary_id OR g.id IN (members of the group)". The OR kept the
--    planner from using the findings primary key, so every linked finding of
--    the asset scanned all the tenant's findings: about 0.15 s per linked
--    finding at 450k findings, minutes for an asset with thousands of linked
--    findings (a claim of 115 such assets at 13.5k findings: 281 s). Only the
--    asset's own links are read now, then the findings of their groups (the
--    primary and its active members) by id: 0.44 s for the same claim, and
--    1.2 s for one asset with 100k findings and 27k links. Same result.
-- 2. dash_recompute_asset and dash_reconcile_asset selected the asset's
--    findings with "(p_asset = none AND asset_id IS NULL) OR asset_id =
--    p_asset". In the cached generic plan of a PL/pgSQL function that reads
--    every finding without an asset of the tenant for each asset. Each case
--    is now its own index condition.
-- 3. An asset the queue cannot finish within the controller's bound is parked
--    in dash_dirty_parked (attempts, reason, retry time) instead of being
--    claimed again forever; the reconcile controller retries a parked asset
--    on its own, with a longer bound and a growing delay. dash_process_dirty
--    skips parked assets so the rest of the queue drains.
--
-- Live impact: one new empty table, function replacements. No data is
-- changed or backfilled; the next tick drains the queue that was stuck.

CREATE TABLE IF NOT EXISTS dash_dirty_parked (
    tenant_id       uuid        NOT NULL,
    asset_id        uuid        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 1,
    reason          varchar(32) NOT NULL,
    parked_at       timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz NOT NULL DEFAULT now(),
    retry_after     timestamptz NOT NULL,
    CONSTRAINT pk_dash_dirty_parked PRIMARY KEY (tenant_id, asset_id),
    CONSTRAINT fk_dash_dirty_parked_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT chk_dash_dirty_parked_attempts CHECK (attempts >= 1),
    CONSTRAINT chk_dash_dirty_parked_reason CHECK (reason IN ('statement_timeout', 'lock_timeout'))
);
COMMENT ON TABLE dash_dirty_parked IS
    'Dashboard facts: assets whose change marks could not be processed within the queue bound. The queue skips them; the reconcile controller retries each one alone after retry_after (growing delay). The row goes when the asset is processed.';
CREATE INDEX IF NOT EXISTS idx_dash_dirty_parked_due ON dash_dirty_parked (retry_after);

DROP POLICY IF EXISTS dash_dirty_parked_tenant_isolation ON dash_dirty_parked;
CREATE POLICY dash_dirty_parked_tenant_isolation ON dash_dirty_parked
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));

-- Restated whole from dashboard_facts_without_compliance; only the reading of
-- the asset's findings (base, src) changed.
CREATE OR REPLACE FUNCTION public.dash_recompute_asset(p_tenant uuid, p_asset uuid)
 RETURNS integer
 LANGUAGE plpgsql
AS $function$
DECLARE
    v_none  constant uuid := '00000000-0000-0000-0000-000000000000';
    -- A pentest finding without a campaign: matches no campaign membership.
    v_nocamp constant uuid := 'ffffffff-ffff-ffff-ffff-ffffffffffff';
    v_since date := dash_history_start();
    v_total integer;
BEGIN
    IF p_tenant IS NULL OR p_asset IS NULL THEN
        RAISE EXCEPTION 'dash_recompute_asset: tenant and asset are required';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('dash_facts:' || p_tenant::text || ':' || p_asset::text, 0));

    -- One statement: the asset's published findings (no draft/in_review, no
    -- branch-only) are read once and every fact table is diffed against them.
    -- The two branches of base are separate index conditions (an OR of them
    -- read every finding without an asset for each asset in a generic plan);
    -- the second is cut off by its one-time filter unless p_asset is none.
    WITH base AS MATERIALIZED (
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.sla_status, f.source,
               f.is_in_kev, f.is_reachable, f.pentest_campaign_id, f.epss_score, f.first_detected_at,
               f.created_at, f.resolved_at, f.last_reopened_at, f.sla_deadline
        FROM findings f
        WHERE f.tenant_id = p_tenant AND f.asset_id = p_asset
          AND NOT f.branch_only
          -- Compliance findings (benchmark check results) are not
          -- vulnerabilities: their posture is its own figure.
          AND f.practice <> 'compliance'
          AND dash_finding_lens(f.status) IS NOT NULL
        UNION ALL
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.sla_status, f.source,
               f.is_in_kev, f.is_reachable, f.pentest_campaign_id, f.epss_score, f.first_detected_at,
               f.created_at, f.resolved_at, f.last_reopened_at, f.sla_deadline
        FROM findings f
        WHERE p_asset = v_none AND f.tenant_id = p_tenant AND f.asset_id IS NULL
          AND NOT f.branch_only
          AND f.practice <> 'compliance'
          AND dash_finding_lens(f.status) IS NOT NULL
    ),
    -- A finding linked as the same issue as another finding of this asset
    -- in the same state is counted once: a member is left out when another
    -- finding of its group there is at least as severe and at least as
    -- urgent (the primary first, then the earliest), so counting once never
    -- hides a higher severity or priority. Only the asset's own links are
    -- read (linked), and each finding of a group by its id (hidden), so the
    -- cost follows the asset's linked findings, never the tenant's.
    linked AS MATERIALIZED (
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.created_at, l.primary_id
        FROM base f
        JOIN finding_issue_links l ON l.tenant_id = p_tenant AND l.member_id = f.id AND l.state = 'active'
    ), hidden AS MATERIALIZED (
        SELECT DISTINCT f.id
        FROM linked f
        JOIN (
            -- each group of the asset: its primary, then its active members
            SELECT p.primary_id, p.primary_id AS id
            FROM (SELECT DISTINCT primary_id FROM linked) p
            UNION ALL
            SELECT l2.primary_id, l2.member_id
            FROM finding_issue_links l2
            WHERE l2.tenant_id = p_tenant AND l2.state = 'active'
              AND l2.primary_id IN (SELECT primary_id FROM linked)
        ) grp ON grp.primary_id = f.primary_id
        JOIN findings g ON g.id = grp.id AND g.tenant_id = p_tenant
        WHERE g.id <> f.id
          AND g.asset_id IS NOT DISTINCT FROM f.asset_id
          AND NOT g.branch_only
          AND dash_finding_lens(g.status) = dash_finding_lens(f.status)
          AND dash_severity_rank(g.severity) <= dash_severity_rank(f.severity)
          AND COALESCE(g.priority_class, 'none') <= COALESCE(f.priority_class, 'none')
          AND (g.id = f.primary_id
               OR (dash_severity_rank(g.severity), COALESCE(g.priority_class, 'none'), g.created_at, g.id)
                < (dash_severity_rank(f.severity), COALESCE(f.priority_class, 'none'), f.created_at, f.id))
    ), src AS MATERIALIZED (
        SELECT f.id, dash_finding_lens(f.status) AS lens, f.severity,
               COALESCE(f.priority_class, 'none') AS priority_class,
               dash_sla_state(f.sla_status) AS sla_state, f.sla_status, f.source,
               COALESCE(f.is_in_kev, false) AS kev, COALESCE(f.is_reachable, false) AS reachable,
               CASE WHEN f.source = 'pentest' THEN COALESCE(f.pentest_campaign_id, v_nocamp) ELSE v_none END AS campaign,
               f.epss_score AS epss, COALESCE(f.first_detected_at, f.created_at) AS first_detected,
               f.created_at, f.resolved_at, f.last_reopened_at, f.sla_deadline
        FROM base f
        WHERE NOT EXISTS (SELECT 1 FROM hidden h WHERE h.id = f.id)
    ),
    -- F1
    s_new AS (
        SELECT lens, severity, priority_class, sla_state, source, kev, reachable,
               dash_age_band(lens, first_detected) AS age_band, campaign,
               count(*)::integer AS finding_count, COALESCE(sum(epss), 0) AS epss_sum
        FROM src
        GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9
    ), s_del AS (
        DELETE FROM dash_asset_state s
        WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset
          AND NOT EXISTS (SELECT 1 FROM s_new n
                          WHERE n.lens = s.lens AND n.severity = s.severity
                            AND n.priority_class = s.priority_class AND n.sla_state = s.sla_state
                            AND n.source = s.source AND n.kev = s.kev AND n.reachable = s.reachable
                            AND n.age_band = s.age_band AND n.campaign = s.pentest_campaign_id)
        RETURNING 1
    ), s_ups AS (
        INSERT INTO dash_asset_state AS s (tenant_id, asset_id, lens, severity, priority_class, sla_state,
            source, kev, reachable, age_band, pentest_campaign_id, finding_count, epss_sum)
        SELECT p_tenant, p_asset, lens, severity, priority_class, sla_state, source, kev, reachable,
               age_band, campaign, finding_count, epss_sum
        FROM s_new
        ON CONFLICT ON CONSTRAINT pk_dash_asset_state DO UPDATE
            SET finding_count = EXCLUDED.finding_count, epss_sum = EXCLUDED.epss_sum
            WHERE (s.finding_count, s.epss_sum) IS DISTINCT FROM (EXCLUDED.finding_count, EXCLUDED.epss_sum)
        RETURNING 1
    ),
    -- F2: events per finding and UTC day, inside the history window.
    ev AS (
        SELECT (first_detected AT TIME ZONE 'UTC')::date AS day, severity, priority_class, campaign,
               1 AS opened, 0 AS fixed, 0 AS disp, 0 AS reopened, 1 AS net, 0 AS in_sla, NULL::integer AS bucket
        FROM src
        UNION ALL
        -- Leaving the open count: on the close date or, with no close date,
        -- on the day it was opened (so it never counts as open).
        SELECT (COALESCE(resolved_at, first_detected) AT TIME ZONE 'UTC')::date, severity, priority_class, campaign,
               0,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL THEN 1 ELSE 0 END,
               CASE WHEN lens = 'dispositioned' AND resolved_at IS NOT NULL THEN 1 ELSE 0 END,
               0, -1,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL AND sla_deadline IS NOT NULL
                         AND sla_status = 'on_track' THEN 1 ELSE 0 END,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL
                    THEN dash_fix_hours_bucket(GREATEST(EXTRACT(EPOCH FROM (resolved_at - first_detected)) / 3600.0, 0)) END
        FROM src
        WHERE lens <> 'open'
        UNION ALL
        SELECT (last_reopened_at AT TIME ZONE 'UTC')::date, severity, priority_class, campaign, 0, 0, 0, 1, 0, 0, NULL
        FROM src
        WHERE last_reopened_at IS NOT NULL
    ), d_new AS (
        SELECT day, severity, priority_class, campaign,
               sum(opened)::integer AS opened, sum(fixed)::integer AS fixed, sum(disp)::integer AS disp,
               sum(reopened)::integer AS reopened, sum(net)::integer AS net, sum(in_sla)::integer AS in_sla,
               ARRAY[count(*) FILTER (WHERE bucket = 0), count(*) FILTER (WHERE bucket = 1),
                     count(*) FILTER (WHERE bucket = 2), count(*) FILTER (WHERE bucket = 3),
                     count(*) FILTER (WHERE bucket = 4), count(*) FILTER (WHERE bucket = 5),
                     count(*) FILTER (WHERE bucket = 6), count(*) FILTER (WHERE bucket = 7),
                     count(*) FILTER (WHERE bucket = 8), count(*) FILTER (WHERE bucket = 9),
                     count(*) FILTER (WHERE bucket = 10), count(*) FILTER (WHERE bucket = 11)]::integer[] AS hist
        FROM ev
        WHERE day >= v_since
        GROUP BY day, severity, priority_class, campaign
        HAVING sum(opened) <> 0 OR sum(fixed) <> 0 OR sum(disp) <> 0 OR sum(reopened) <> 0 OR sum(net) <> 0
    ), d_del AS (
        DELETE FROM dash_asset_day s
        WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset AND s.day >= v_since
          AND NOT EXISTS (SELECT 1 FROM d_new n
                          WHERE n.day = s.day AND n.severity = s.severity AND n.priority_class = s.priority_class
                            AND n.campaign = s.pentest_campaign_id)
        RETURNING 1
    ), d_ups AS (
        INSERT INTO dash_asset_day AS s (tenant_id, day, asset_id, severity, priority_class, pentest_campaign_id,
            opened, fixed, dispositioned, reopened, net_open_delta, fixed_within_sla, fix_hours_hist)
        SELECT p_tenant, day, p_asset, severity, priority_class, campaign, opened, fixed, disp, reopened, net, in_sla, hist
        FROM d_new
        ON CONFLICT ON CONSTRAINT pk_dash_asset_day DO UPDATE
            SET opened = EXCLUDED.opened, fixed = EXCLUDED.fixed, dispositioned = EXCLUDED.dispositioned,
                reopened = EXCLUDED.reopened, net_open_delta = EXCLUDED.net_open_delta,
                fixed_within_sla = EXCLUDED.fixed_within_sla, fix_hours_hist = EXCLUDED.fix_hours_hist
            WHERE (s.opened, s.fixed, s.dispositioned, s.reopened, s.net_open_delta, s.fixed_within_sla, s.fix_hours_hist)
                IS DISTINCT FROM (EXCLUDED.opened, EXCLUDED.fixed, EXCLUDED.dispositioned, EXCLUDED.reopened,
                                  EXCLUDED.net_open_delta, EXCLUDED.fixed_within_sla, EXCLUDED.fix_hours_hist)
        RETURNING 1
    ),
    -- F3: open P0-P2, top 10 per kind, ranked per partition (non-pentest, or
    -- one pentest campaign).
    r_base AS (
        SELECT * FROM src WHERE lens = 'open' AND priority_class IN ('P0', 'P1', 'P2')
    ), r_all AS (
        SELECT 'fix_next'::text AS kind, source = 'pentest' AS is_pentest, campaign, id, priority_class, severity,
               created_at AS sort_at,
               row_number() OVER (PARTITION BY source = 'pentest', campaign
                                  ORDER BY priority_class,
                                           CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
                                                         WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END,
                                           created_at DESC, id) AS rn
        FROM r_base
        UNION ALL
        SELECT 'sla_due', source = 'pentest', campaign, id, priority_class, severity, sla_deadline,
               row_number() OVER (PARTITION BY source = 'pentest', campaign ORDER BY sla_deadline, id)
        FROM r_base WHERE sla_deadline IS NOT NULL
        UNION ALL
        SELECT 'oldest', source = 'pentest', campaign, id, priority_class, severity, first_detected,
               row_number() OVER (PARTITION BY source = 'pentest', campaign ORDER BY first_detected, id)
        FROM r_base
    ), r_new AS (
        SELECT kind, is_pentest, campaign, rn::smallint AS rank, id, priority_class, severity, sort_at
        FROM r_all WHERE rn <= 10
    ), r_del AS (
        DELETE FROM dash_asset_rank s
        WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset
          AND NOT EXISTS (SELECT 1 FROM r_new n
                          WHERE n.kind = s.kind AND n.is_pentest = s.is_pentest
                            AND n.campaign = s.pentest_campaign_id AND n.rank = s.rank)
        RETURNING 1
    ), r_ups AS (
        INSERT INTO dash_asset_rank AS s (tenant_id, asset_id, kind, is_pentest, pentest_campaign_id, rank,
            finding_id, priority_class, severity, sort_at)
        SELECT p_tenant, p_asset, kind, is_pentest, campaign, rank, id, priority_class, severity, sort_at
        FROM r_new
        ON CONFLICT ON CONSTRAINT pk_dash_asset_rank DO UPDATE
            SET finding_id = EXCLUDED.finding_id, priority_class = EXCLUDED.priority_class,
                severity = EXCLUDED.severity, sort_at = EXCLUDED.sort_at
            WHERE (s.finding_id, s.priority_class, s.severity, s.sort_at)
                IS DISTINCT FROM (EXCLUDED.finding_id, EXCLUDED.priority_class, EXCLUDED.severity, EXCLUDED.sort_at)
        RETURNING 1
    )
    SELECT (SELECT count(*) FROM s_del) + (SELECT count(*) FROM s_ups)
         + (SELECT count(*) FROM d_del) + (SELECT count(*) FROM d_ups)
         + (SELECT count(*) FROM r_del) + (SELECT count(*) FROM r_ups)
    INTO v_total;
    RETURN v_total;
END;
$function$;

-- Restated from dashboard_facts_maintainer; only the age-band check reads
-- the asset's findings with its own index condition per case.
CREATE OR REPLACE FUNCTION dash_reconcile_asset(p_tenant uuid, p_asset uuid) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    v_none   constant uuid := '00000000-0000-0000-0000-000000000000';
    v_before boolean;
    v_n      integer;
    v_aged   timestamptz;
BEGIN
    v_before := EXISTS (SELECT 1 FROM dash_dirty_assets d
                        WHERE d.tenant_id = p_tenant AND d.asset_id = p_asset AND d.reasons & 17 <> 0);
    v_n := dash_recompute_asset(p_tenant, p_asset);
    IF v_n = 0 OR v_before THEN
        RETURN 0;
    END IF;
    IF EXISTS (SELECT 1 FROM dash_dirty_assets d
               WHERE d.tenant_id = p_tenant AND d.asset_id = p_asset AND d.reasons & 17 <> 0) THEN
        RETURN 0;
    END IF;
    -- Facts were right after the last full run and the last marking; only a
    -- crossing after the later of the two is explained by time alone.
    SELECT GREATEST(s.aged_marked_at, s.rebuilt_at) INTO v_aged FROM dash_fact_status s WHERE s.tenant_id = p_tenant;
    IF EXISTS (
        SELECT 1 FROM (
            SELECT f.status, f.branch_only, f.first_detected_at, f.created_at FROM findings f
            WHERE f.tenant_id = p_tenant AND f.asset_id = p_asset
            UNION ALL
            SELECT f.status, f.branch_only, f.first_detected_at, f.created_at FROM findings f
            WHERE p_asset = v_none AND f.tenant_id = p_tenant AND f.asset_id IS NULL
        ) f
        CROSS JOIN (VALUES (interval '31 days'), (interval '61 days'), (interval '91 days')) b(age)
        WHERE is_open_finding_status(f.status) AND NOT f.branch_only
          AND COALESCE(f.first_detected_at, f.created_at) + b.age > COALESCE(v_aged, '-infinity'::timestamptz)
          AND COALESCE(f.first_detected_at, f.created_at) + b.age <= now()) THEN
        RETURN 0;
    END IF;
    RETURN v_n;
END;
$$;
COMMENT ON FUNCTION dash_reconcile_asset(uuid, uuid) IS
    'Dashboard facts: recomputes one asset and returns the fact rows corrected without a pending change mark or an unmarked age-band crossing (drift).';

-- Restated from compliance_check_state; the claim now skips parked assets
-- (their marks wait for dash_process_parked).
CREATE OR REPLACE FUNCTION dash_process_dirty(p_tenant uuid, p_limit integer)
RETURNS TABLE (claimed integer, assets integer, recomputed integer, changed integer, oldest_marked_at timestamptz)
LANGUAGE plpgsql AS $$
DECLARE
    v_ids     bigint[];
    v_asset   uuid;
    v_reasons integer;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'dash_process_dirty: tenant is required';
    END IF;
    claimed := 0; assets := 0; recomputed := 0; changed := 0;

    SELECT array_agg(c.id), min(c.marked_at) INTO v_ids, oldest_marked_at
    FROM (SELECT d.id, d.marked_at FROM dash_dirty_assets d
          WHERE d.tenant_id = p_tenant
            AND NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
                            WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)
          ORDER BY d.id
          LIMIT GREATEST(COALESCE(p_limit, 500), 1)
          FOR UPDATE OF d SKIP LOCKED) c;
    claimed := COALESCE(cardinality(v_ids), 0);
    IF claimed = 0 THEN
        RETURN NEXT;
        RETURN;
    END IF;

    FOR v_asset, v_reasons IN
        SELECT d.asset_id, bit_or(d.reasons)::integer
        FROM dash_dirty_assets d
        WHERE d.tenant_id = p_tenant AND d.id = ANY (v_ids)
        GROUP BY d.asset_id
        ORDER BY d.asset_id
    LOOP
        assets := assets + 1;
        IF v_reasons & 17 <> 0 THEN
            changed := changed + dash_recompute_asset(p_tenant, v_asset);
            recomputed := recomputed + 1;
        END IF;
        IF v_reasons & 33 <> 0 AND v_asset <> '00000000-0000-0000-0000-000000000000'::uuid THEN
            changed := changed + compliance_posture_recompute(p_tenant, v_asset);
        END IF;
    END LOOP;

    DELETE FROM dash_dirty_assets d WHERE d.tenant_id = p_tenant AND d.id = ANY (v_ids);
    RETURN NEXT;
END;
$$;
COMMENT ON FUNCTION dash_process_dirty(uuid, integer) IS
    'Dashboard facts: claims up to p_limit dirty rows of the tenant (FOR UPDATE SKIP LOCKED) whose asset is not parked, recomputes assets whose ORed reasons include 1 or 16, refreshes the compliance posture for 1 or 32, deletes exactly the claimed rows; one transaction.';

-- Parks one asset of the tenant's queue: p_asset, or with NULL the asset of
-- the oldest unparked mark (the one a claim of one row takes). A parked
-- asset is parked again with one more attempt and a doubled delay (1 minute,
-- at most 6 hours). Returns the asset, its attempts and its retry time; no
-- row when the queue has nothing to park.
CREATE OR REPLACE FUNCTION dash_park_dirty(p_tenant uuid, p_asset uuid, p_reason text)
RETURNS TABLE (asset_id uuid, attempts integer, retry_after timestamptz)
LANGUAGE plpgsql AS $$
DECLARE
    v_asset uuid := p_asset;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'dash_park_dirty: tenant is required';
    END IF;
    IF v_asset IS NULL THEN
        SELECT d.asset_id INTO v_asset FROM dash_dirty_assets d
        WHERE d.tenant_id = p_tenant
          AND NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
                          WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)
        ORDER BY d.id
        LIMIT 1;
        IF v_asset IS NULL THEN
            RETURN;
        END IF;
    END IF;
    RETURN QUERY
    INSERT INTO dash_dirty_parked AS p (tenant_id, asset_id, attempts, reason, parked_at, last_attempt_at, retry_after)
    VALUES (p_tenant, v_asset, 1, p_reason, now(), now(), now() + interval '1 minute')
    ON CONFLICT ON CONSTRAINT pk_dash_dirty_parked DO UPDATE
        SET attempts = p.attempts + 1, reason = EXCLUDED.reason, last_attempt_at = now(),
            retry_after = now() + LEAST(interval '1 minute' * power(2, LEAST(p.attempts, 20)), interval '6 hours')
    RETURNING p.asset_id, p.attempts, p.retry_after;
END;
$$;
COMMENT ON FUNCTION dash_park_dirty(uuid, uuid, text) IS
    'Dashboard facts: parks an asset whose change marks could not be processed within the queue bound (NULL asset = the oldest unparked mark); a repeat park adds an attempt and doubles the delay up to 6 hours.';

-- Processes every mark of one parked asset and unparks it, in one
-- transaction. Returns the marks processed (0 when the asset was not parked).
CREATE OR REPLACE FUNCTION dash_process_parked(p_tenant uuid, p_asset uuid)
RETURNS TABLE (claimed integer, changed integer)
LANGUAGE plpgsql AS $$
DECLARE
    v_ids     bigint[];
    v_reasons integer;
BEGIN
    IF p_tenant IS NULL OR p_asset IS NULL THEN
        RAISE EXCEPTION 'dash_process_parked: tenant and asset are required';
    END IF;
    claimed := 0; changed := 0;
    PERFORM 1 FROM dash_dirty_parked p WHERE p.tenant_id = p_tenant AND p.asset_id = p_asset FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT array_agg(c.id), bit_or(c.reasons)::integer INTO v_ids, v_reasons
    FROM (SELECT d.id, d.reasons FROM dash_dirty_assets d
          WHERE d.tenant_id = p_tenant AND d.asset_id = p_asset
          FOR UPDATE SKIP LOCKED) c;
    claimed := COALESCE(cardinality(v_ids), 0);
    IF claimed > 0 THEN
        IF v_reasons & 17 <> 0 THEN
            changed := changed + dash_recompute_asset(p_tenant, p_asset);
        END IF;
        IF v_reasons & 33 <> 0 AND p_asset <> '00000000-0000-0000-0000-000000000000'::uuid THEN
            changed := changed + compliance_posture_recompute(p_tenant, p_asset);
        END IF;
        DELETE FROM dash_dirty_assets d WHERE d.tenant_id = p_tenant AND d.id = ANY (v_ids);
    END IF;
    DELETE FROM dash_dirty_parked p WHERE p.tenant_id = p_tenant AND p.asset_id = p_asset;
    RETURN NEXT;
END;
$$;
COMMENT ON FUNCTION dash_process_parked(uuid, uuid) IS
    'Dashboard facts: processes every change mark of one parked asset and unparks it; one transaction.';
