-- The refresh of the dashboard facts gets faster (docs/specs/prepared-cve-figures.md,
-- "One refresh for all prepared figures"): an asset whose facts did not change
-- writes nothing, and several assets are recomputed at once, each lane its own.
--
-- Live impact: two functions replaced and one added (catalog change only). No
-- row changes, no recompute is queued: the figures are the same.

CREATE OR REPLACE FUNCTION dash_recompute_asset(p_tenant uuid, p_asset uuid)
RETURNS INTEGER
LANGUAGE plpgsql
SET plan_cache_mode = force_generic_plan
AS $$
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
    -- One recount of an asset at a time. The statement below must take its
    -- snapshot after the lock is granted, which holds under READ COMMITTED: a
    -- REPEATABLE READ transaction could keep an older one and skip a row that
    -- another recount has just changed.
    PERFORM pg_advisory_xact_lock(hashtextextended('dash_facts:' || p_tenant::text || ':' || p_asset::text, 0));

    -- One statement: the asset's published findings (no draft/in_review, no
    -- branch-only) are read once and every fact table is diffed against them.
    -- The two branches of base are separate index conditions (an OR of them
    -- read every finding without an asset for each asset in a generic plan);
    -- the second is cut off by its one-time filter unless p_asset is none.
    WITH base AS MATERIALIZED (
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.sla_status, f.source,
               f.is_in_kev, f.is_reachable, f.pentest_campaign_id, f.epss_score, f.first_detected_at,
               f.created_at, f.resolved_at, f.sla_deadline, f.closure_reason, f.asset_out_of_scope,
               (f.verification_state = 'held' AND is_open_finding_status(f.status)) AS held
        FROM findings f
        WHERE f.tenant_id = p_tenant AND f.asset_id = p_asset
          AND NOT f.branch_only
          -- Compliance findings (benchmark check results) are not
          -- vulnerabilities: their posture is its own figure.
          AND f.practice <> 'compliance'
          AND dash_finding_lens(f.status) IS NOT NULL
          -- Of a hidden finding only the open count is kept, apart.
          AND (NOT f.asset_out_of_scope OR is_open_finding_status(f.status))
          -- A held finding (seen while the target blocked or throttled the
          -- scan) is not counted as open until it is checked. One that counted
          -- before it was held is read for the days it did.
          AND (f.verification_state <> 'held' OR NOT is_open_finding_status(f.status)
               OR (NOT f.asset_out_of_scope
                   AND EXISTS (SELECT 1 FROM finding_open_gaps g WHERE g.finding_id = f.id AND g.tenant_id = p_tenant AND g.gap_until IS NULL)))
        UNION ALL
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.sla_status, f.source,
               f.is_in_kev, f.is_reachable, f.pentest_campaign_id, f.epss_score, f.first_detected_at,
               f.created_at, f.resolved_at, f.sla_deadline, f.closure_reason, f.asset_out_of_scope,
               (f.verification_state = 'held' AND is_open_finding_status(f.status)) AS held
        FROM findings f
        WHERE p_asset = v_none AND f.tenant_id = p_tenant AND f.asset_id IS NULL
          AND NOT f.branch_only
          AND f.practice <> 'compliance'
          AND dash_finding_lens(f.status) IS NOT NULL
          -- Of a hidden finding only the open count is kept, apart.
          AND (NOT f.asset_out_of_scope OR is_open_finding_status(f.status))
          -- A held finding (seen while the target blocked or throttled the
          -- scan) is not counted as open until it is checked. One that counted
          -- before it was held is read for the days it did.
          AND (f.verification_state <> 'held' OR NOT is_open_finding_status(f.status)
               OR (NOT f.asset_out_of_scope
                   AND EXISTS (SELECT 1 FROM finding_open_gaps g WHERE g.finding_id = f.id AND g.tenant_id = p_tenant AND g.gap_until IS NULL)))
    ),
    -- A finding linked as the same issue as another finding of this asset
    -- in the same state is counted once: a member is left out when another
    -- finding of its group there is at least as severe and at least as
    -- urgent (the primary first, then the earliest), so counting once never
    -- hides a higher severity or priority. Only the asset's own links are
    -- read (linked), and each finding of a group by its id (hidden), so the
    -- cost follows the asset's linked findings, never the tenant's.
    linked AS MATERIALIZED (
        SELECT f.id, f.asset_id, f.status, f.severity, f.priority_class, f.created_at, f.closure_reason, l.primary_id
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
          AND NOT (g.verification_state = 'held' AND is_open_finding_status(g.status))
          AND dash_finding_lens(g.status, g.closure_reason) = dash_finding_lens(f.status, f.closure_reason)
          AND dash_severity_rank(g.severity) <= dash_severity_rank(f.severity)
          AND COALESCE(g.priority_class, 'none') <= COALESCE(f.priority_class, 'none')
          AND (g.id = f.primary_id
               OR (dash_severity_rank(g.severity), COALESCE(g.priority_class, 'none'), g.created_at, g.id)
                < (dash_severity_rank(f.severity), COALESCE(f.priority_class, 'none'), f.created_at, f.id))
    ), src AS MATERIALIZED (
        SELECT f.id, CASE WHEN f.asset_out_of_scope THEN 'out_of_scope'
                          WHEN f.held THEN 'held'
                          ELSE dash_finding_lens(f.status, f.closure_reason) END AS lens, f.severity,
               COALESCE(f.priority_class, 'none') AS priority_class,
               dash_sla_state(f.sla_status) AS sla_state, f.sla_status, f.source,
               COALESCE(f.is_in_kev, false) AS kev, COALESCE(f.is_reachable, false) AS reachable,
               CASE WHEN f.source = 'pentest' THEN COALESCE(f.pentest_campaign_id, v_nocamp) ELSE v_none END AS campaign,
               f.epss_score AS epss, COALESCE(f.first_detected_at, f.created_at) AS first_detected,
               f.created_at, f.resolved_at, f.sla_deadline
        FROM base f
        WHERE NOT EXISTS (SELECT 1 FROM hidden h WHERE h.id = f.id)
    ),
    -- F1. Only rows that differ from the stored ones are written: an upsert
    -- that changes nothing still reads, locks and logs its row, and most rows
    -- of an asset stay the same.
    s_new AS (
        SELECT lens, severity, priority_class, sla_state, source, kev, reachable,
               dash_age_band(lens, first_detected) AS age_band, campaign,
               count(*)::integer AS finding_count, COALESCE(sum(epss), 0) AS epss_sum
        FROM src
        WHERE lens <> 'held'
        GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9
    ), s_old AS MATERIALIZED (
        SELECT * FROM dash_asset_state s WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset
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
        FROM s_new n
        WHERE NOT EXISTS (SELECT 1 FROM s_old o
                          WHERE o.lens = n.lens AND o.severity = n.severity AND o.priority_class = n.priority_class
                            AND o.sla_state = n.sla_state AND o.source = n.source AND o.kev = n.kev
                            AND o.reachable = n.reachable AND o.age_band = n.age_band
                            AND o.pentest_campaign_id = n.campaign
                            AND o.finding_count = n.finding_count AND o.epss_sum = n.epss_sum)
        ON CONFLICT ON CONSTRAINT pk_dash_asset_state DO UPDATE
            SET finding_count = EXCLUDED.finding_count, epss_sum = EXCLUDED.epss_sum
            WHERE (s.finding_count, s.epss_sum) IS DISTINCT FROM (EXCLUDED.finding_count, EXCLUDED.epss_sum)
        RETURNING 1
    ),
    -- The periods in which a finding was closed or held and came back, or is
    -- held now. A closed finding without a close date never counts, so it
    -- has none.
    gaps AS MATERIALIZED (
        SELECT s.id, g.kind,
               ((CASE WHEN g.kind = 'merged' THEN s.first_detected
                      ELSE GREATEST(g.gap_from, s.first_detected) END) AT TIME ZONE 'UTC')::date AS from_day,
               CASE WHEN g.gap_until IS NOT NULL
                    THEN (GREATEST(g.gap_until, s.first_detected) AT TIME ZONE 'UTC')::date END AS until_day
        FROM src s
        JOIN finding_open_gaps g ON g.finding_id = s.id AND g.tenant_id = p_tenant
        WHERE s.lens <> 'out_of_scope' AND (s.lens IN ('open', 'held') OR s.resolved_at IS NOT NULL)
    ),
    -- F2: events per finding and UTC day, inside the history window.
    ev AS (
        SELECT (first_detected AT TIME ZONE 'UTC')::date AS day, severity, priority_class, campaign,
               1 AS opened, 0 AS fixed, 0 AS disp, 0 AS reopened, 0 AS held, 0 AS released, 1 AS net, 0 AS in_sla, NULL::integer AS bucket
        FROM src
        WHERE lens <> 'out_of_scope'
        UNION ALL
        -- Leaving the open count: on the close date or, with no close date,
        -- on the day it was opened (so it never counts as open).
        SELECT (COALESCE(resolved_at, first_detected) AT TIME ZONE 'UTC')::date, severity, priority_class, campaign,
               0,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL THEN 1 ELSE 0 END,
               CASE WHEN lens = 'dispositioned' AND resolved_at IS NOT NULL THEN 1 ELSE 0 END,
               0, 0, 0, -1,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL AND sla_deadline IS NOT NULL
                         AND sla_status = 'on_track' THEN 1 ELSE 0 END,
               CASE WHEN lens = 'fixed' AND resolved_at IS NOT NULL
                    THEN dash_fix_hours_bucket(GREATEST(EXTRACT(EPOCH FROM (resolved_at - first_detected)) / 3600.0, 0)) END
        FROM src
        WHERE lens NOT IN ('open', 'out_of_scope', 'held')
        UNION ALL
        -- A period out of the open count: out on the day it began and, unless
        -- it lasts, back on the day it ended. Within one day there is none.
        SELECT g.from_day, severity, priority_class, campaign, 0, 0, 0, 0, CASE WHEN g.kind = 'held' THEN 1 ELSE 0 END, 0, -1, 0, NULL
        FROM gaps g JOIN src USING (id)
        WHERE g.kind <> 'merged' AND (g.until_day IS NULL OR g.until_day > g.from_day)
        UNION ALL
        SELECT g.until_day, severity, priority_class, campaign, 0, 0, 0,
               CASE WHEN g.kind = 'closed' THEN 1 ELSE 0 END, 0, CASE WHEN g.kind = 'held' THEN 1 ELSE 0 END, 1, 0, NULL
        FROM gaps g JOIN src USING (id)
        WHERE g.kind <> 'merged' AND g.until_day > g.from_day
        UNION ALL
        -- A finding that took over the first-seen date of one merged into it
        -- was found on its own day: the retired row counts for the days before.
        SELECT CASE WHEN side = -1 THEN g.from_day ELSE g.until_day END, severity, priority_class, campaign,
               side, 0, 0, 0, 0, 0, side, 0, NULL
        FROM gaps g JOIN src USING (id) CROSS JOIN (VALUES (-1), (1)) AS v (side)
        WHERE g.kind = 'merged' AND g.until_day > g.from_day
    ), d_new AS (
        SELECT day, severity, priority_class, campaign,
               sum(opened)::integer AS opened, sum(fixed)::integer AS fixed, sum(disp)::integer AS disp,
               sum(reopened)::integer AS reopened, sum(held)::integer AS held,
               sum(released)::integer AS released, sum(net)::integer AS net, sum(in_sla)::integer AS in_sla,
               ARRAY[count(*) FILTER (WHERE bucket = 0), count(*) FILTER (WHERE bucket = 1),
                     count(*) FILTER (WHERE bucket = 2), count(*) FILTER (WHERE bucket = 3),
                     count(*) FILTER (WHERE bucket = 4), count(*) FILTER (WHERE bucket = 5),
                     count(*) FILTER (WHERE bucket = 6), count(*) FILTER (WHERE bucket = 7),
                     count(*) FILTER (WHERE bucket = 8), count(*) FILTER (WHERE bucket = 9),
                     count(*) FILTER (WHERE bucket = 10), count(*) FILTER (WHERE bucket = 11)]::integer[] AS hist
        FROM ev
        WHERE day >= v_since
        GROUP BY day, severity, priority_class, campaign
        HAVING sum(opened) <> 0 OR sum(fixed) <> 0 OR sum(disp) <> 0 OR sum(reopened) <> 0
            OR sum(held) <> 0 OR sum(released) <> 0 OR sum(net) <> 0
    ), d_old AS MATERIALIZED (
        SELECT * FROM dash_asset_day s WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset AND s.day >= v_since
    ), d_del AS (
        DELETE FROM dash_asset_day s
        WHERE s.tenant_id = p_tenant AND s.asset_id = p_asset AND s.day >= v_since
          AND NOT EXISTS (SELECT 1 FROM d_new n
                          WHERE n.day = s.day AND n.severity = s.severity AND n.priority_class = s.priority_class
                            AND n.campaign = s.pentest_campaign_id)
        RETURNING 1
    ), d_ups AS (
        INSERT INTO dash_asset_day AS s (tenant_id, day, asset_id, severity, priority_class, pentest_campaign_id,
            opened, fixed, dispositioned, reopened, held, released, net_open_delta, fixed_within_sla, fix_hours_hist)
        SELECT p_tenant, day, p_asset, severity, priority_class, campaign, opened, fixed, disp, reopened, held, released, net, in_sla, hist
        FROM d_new n
        WHERE NOT EXISTS (SELECT 1 FROM d_old o
                          WHERE o.day = n.day AND o.severity = n.severity AND o.priority_class = n.priority_class
                            AND o.pentest_campaign_id = n.campaign AND o.opened = n.opened AND o.fixed = n.fixed
                            AND o.dispositioned = n.disp AND o.reopened = n.reopened
                            AND o.held = n.held AND o.released = n.released AND o.net_open_delta = n.net
                            AND o.fixed_within_sla = n.in_sla AND o.fix_hours_hist = n.hist)
        ON CONFLICT ON CONSTRAINT pk_dash_asset_day DO UPDATE
            SET opened = EXCLUDED.opened, fixed = EXCLUDED.fixed, dispositioned = EXCLUDED.dispositioned,
                reopened = EXCLUDED.reopened, held = EXCLUDED.held, released = EXCLUDED.released, net_open_delta = EXCLUDED.net_open_delta,
                fixed_within_sla = EXCLUDED.fixed_within_sla, fix_hours_hist = EXCLUDED.fix_hours_hist
            WHERE (s.opened, s.fixed, s.dispositioned, s.reopened, s.held, s.released, s.net_open_delta, s.fixed_within_sla, s.fix_hours_hist)
                IS DISTINCT FROM (EXCLUDED.opened, EXCLUDED.fixed, EXCLUDED.dispositioned, EXCLUDED.reopened, EXCLUDED.held, EXCLUDED.released,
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
        FROM r_new n
        WHERE NOT EXISTS (SELECT 1 FROM dash_asset_rank o
                          WHERE o.tenant_id = p_tenant AND o.asset_id = p_asset AND o.kind = n.kind
                            AND o.is_pentest = n.is_pentest AND o.pentest_campaign_id = n.campaign AND o.rank = n.rank
                            AND o.finding_id = n.id AND o.priority_class = n.priority_class
                            AND o.severity = n.severity AND o.sort_at = n.sort_at)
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
$$;

-- A claim of one lane: assets are divided over p_lanes lanes by their id, so
-- claims of different lanes never recompute the same asset. After p_soft no
-- further asset is started: what is done is kept, and the marks of the rest
-- stay (more = true). Marks are locked before the assets are read and exactly
-- those are deleted, so a change made meanwhile leaves its own mark.
CREATE FUNCTION dash_process_dirty(p_tenant uuid, p_limit integer, p_lane integer, p_lanes integer, p_soft interval)
RETURNS TABLE (claimed integer, assets integer, recomputed integer, changed integer, oldest_marked_at timestamptz, more boolean)
LANGUAGE plpgsql AS $$
DECLARE
    v_stop    timestamptz := clock_timestamp() + p_soft;
    v_ids     bigint[];
    v_done    uuid[] := '{}';
    v_asset   uuid;
    v_reasons integer;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'dash_process_dirty: tenant is required';
    END IF;
    IF p_lanes IS NULL OR p_lane IS NULL OR p_lanes < 1 OR p_lane < 0 OR p_lane >= p_lanes THEN
        RAISE EXCEPTION 'dash_process_dirty: lane % of % does not exist', p_lane, p_lanes;
    END IF;
    claimed := 0; assets := 0; recomputed := 0; changed := 0; more := false;

    SELECT array_agg(c.id) INTO v_ids
    FROM (SELECT d.id FROM dash_dirty_assets d
          WHERE d.tenant_id = p_tenant
            AND (hashtextextended(d.asset_id::text, 0) & 1073741823) % p_lanes = p_lane
            AND NOT EXISTS (SELECT 1 FROM dash_dirty_parked p
                            WHERE p.tenant_id = d.tenant_id AND p.asset_id = d.asset_id)
          ORDER BY d.id
          LIMIT GREATEST(COALESCE(p_limit, 500), 1)
          FOR UPDATE OF d SKIP LOCKED) c;
    IF v_ids IS NULL THEN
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
        -- The first asset is always done, so every claim makes progress.
        IF assets > 0 AND clock_timestamp() >= v_stop THEN
            more := true;
            EXIT;
        END IF;
        assets := assets + 1;
        v_done := v_done || v_asset;
        IF v_reasons & 17 <> 0 THEN
            changed := changed + dash_recompute_asset(p_tenant, v_asset);
            recomputed := recomputed + 1;
        END IF;
        IF v_reasons & 33 <> 0 AND v_asset <> '00000000-0000-0000-0000-000000000000'::uuid THEN
            changed := changed + compliance_posture_recompute(p_tenant, v_asset);
        END IF;
    END LOOP;

    WITH gone AS (
        DELETE FROM dash_dirty_assets d
        WHERE d.tenant_id = p_tenant AND d.id = ANY (v_ids) AND d.asset_id = ANY (v_done)
        RETURNING d.marked_at
    )
    SELECT count(*), min(g.marked_at) INTO claimed, oldest_marked_at FROM gone g;
    RETURN NEXT;
END;
$$;
COMMENT ON FUNCTION dash_process_dirty(uuid, integer, integer, integer, interval) IS
    'Dashboard facts: claims up to p_limit dirty rows of one lane of the tenant (FOR UPDATE SKIP LOCKED) whose asset is not parked, recomputes assets whose ORed reasons include 1 or 16, refreshes the compliance posture for 1 or 32, starts no asset after p_soft, deletes exactly the claimed rows of the assets done; one transaction.';

-- The claim of the server before this version: the only lane, without a stop.
CREATE OR REPLACE FUNCTION dash_process_dirty(p_tenant uuid, p_limit integer)
RETURNS TABLE (claimed integer, assets integer, recomputed integer, changed integer, oldest_marked_at timestamptz)
LANGUAGE sql AS $$
    SELECT c.claimed, c.assets, c.recomputed, c.changed, c.oldest_marked_at
    FROM dash_process_dirty(p_tenant, p_limit, 0, 1, NULL::interval) c;
$$;
