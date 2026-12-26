-- How many open findings the priority model 3 moves to another class: an asset that was reached from the
-- internet counts as reachable. Counts only. Reads the schema of the release before, so it never names a
-- newer column. Compared with the classifier when model 3 was made; it goes away with the next model.
WITH RECURSIVE
threat AS MATERIALIZED (
  SELECT DISTINCT t.tenant_id, x.asset_id
  FROM threat_model_threats t
  CROSS JOIN LATERAL (VALUES (t.entry_point_asset_id), (t.target_asset_id), (t.hop_asset_id)) x(asset_id)
  WHERE t.status = 'open' AND t.score >= 1.0 AND x.asset_id IS NOT NULL
),
-- The open findings of assets that were reached from the internet and are not public (a public asset is
-- reachable under both rules): not set by hand, no benchmark check.
f AS MATERIALIZED (
  SELECT f.tenant_id, f.asset_id, f.severity, COALESCE(f.priority_class_reason, '') LIKE 'Rule: %' AS by_rule,
         COALESCE(f.is_in_kev, false) AS kev, COALESCE(f.epss_score, 0) AS epss,
         COALESCE(f.exploit_feed, '') AS feed, COALESCE(f.validation_outcome, '') = 'reproducible' AS proven,
         COALESCE(f.is_reachable, false) AS stored_reach, COALESCE(f.is_internet_accessible, false) AS scanner_reach,
         COALESCE(f.is_network_accessible, false) AS scanner_net,
         COALESCE(f.data_exposure_risk, '') IN ('high', 'critical') OR COALESCE(cardinality(f.compliance_impact), 0) > 0
           OR 'high' IN (COALESCE(a.impact_confidentiality, ''), COALESCE(a.impact_integrity, ''), COALESCE(a.impact_availability, '')) AS impact,
         f.tool_name = 'version-match' AS vm, f.confidence,
         COALESCE(f.metadata->'version_match', '{}'::jsonb) ? 'confirmed_by' AS vm_confirmed,
         COALESCE(f.metadata->'version_match'->>'hosted_by', '') <> '' AS vm_hosted,
         f.sla_deadline, a.criticality, a.is_crown_jewel, a.exposure,
         EXISTS (SELECT 1 FROM threat t WHERE t.tenant_id = f.tenant_id AND t.asset_id = f.asset_id) AS threat
  FROM assets a
  JOIN findings f ON f.tenant_id = a.tenant_id AND f.asset_id = a.id
  WHERE a.deleted_at IS NULL AND a.exposure <> 'public'
    AND f.status IN ('new', 'confirmed', 'in_progress', 'fix_applied')
    AND NOT COALESCE(f.priority_class_override, false)
    AND COALESCE(f.finding_type, '') <> 'compliance'
    AND a.is_internet_accessible
),
fa AS MATERIALIZED (SELECT DISTINCT tenant_id, asset_id FROM f),
-- Effective criticality: own, business unit (with parents), business service, control plane (3 hops).
bu AS (
  SELECT m.tenant_id, m.asset_id, b.parent_id, b.criticality, 1 AS hop
  FROM fa JOIN business_unit_members m ON m.tenant_id = fa.tenant_id AND m.asset_id = fa.asset_id
  JOIN business_units b ON b.id = m.business_unit_id AND b.tenant_id = m.tenant_id
  UNION
  SELECT bu.tenant_id, bu.asset_id, b.parent_id, b.criticality, bu.hop + 1
  FROM bu JOIN business_units b ON b.id = bu.parent_id AND b.tenant_id = bu.tenant_id WHERE bu.hop < 16
),
cp AS (
  SELECT r.tenant_id, r.target_asset_id AS asset_id, r.source_asset_id AS served, 1 AS hop
  FROM fa JOIN asset_relationships r ON r.tenant_id = fa.tenant_id AND r.target_asset_id = fa.asset_id AND r.is_control_plane
  UNION
  SELECT cp.tenant_id, cp.asset_id, r.source_asset_id, cp.hop + 1
  FROM cp JOIN asset_relationships r ON r.tenant_id = cp.tenant_id AND r.target_asset_id = cp.served AND r.is_control_plane WHERE cp.hop < 3
),
business AS MATERIALIZED (
  SELECT tenant_id, asset_id, max(CASE criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS crit
  FROM (SELECT tenant_id, asset_id, criticality FROM bu
        UNION ALL
        SELECT sa.tenant_id, sa.asset_id, s.criticality FROM fa JOIN business_service_assets sa ON sa.tenant_id = fa.tenant_id AND sa.asset_id = fa.asset_id
          JOIN business_services s ON s.id = sa.service_id AND s.tenant_id = sa.tenant_id
        UNION ALL
        SELECT cp.tenant_id, cp.asset_id, s.criticality FROM cp JOIN assets s ON s.id = cp.served AND s.tenant_id = cp.tenant_id) x
  GROUP BY 1, 2
),
control AS MATERIALIZED (
  SELECT cc.tenant_id, ca.asset_id
  FROM compensating_controls cc JOIN compensating_control_assets ca ON ca.control_id = cc.id
  WHERE cc.status = 'active' AND cc.test_result = 'pass' AND cc.last_tested_at IS NOT NULL AND cc.expires_at > now()
  GROUP BY 1, 2 HAVING max(cc.reduction_factor) >= 0.25
),
g AS MATERIALIZED (
  SELECT f.*, b.crit >= 3 AS crit_high, f.is_crown_jewel OR b.crit = 4 AS crown,
         EXISTS (SELECT 1 FROM control c WHERE c.tenant_id = f.tenant_id AND c.asset_id = f.asset_id) AS controlled,
         EXISTS (SELECT 1 FROM asset_attributions t WHERE t.tenant_id = f.tenant_id AND t.asset_id = f.asset_id
                 AND t.state IN ('discovered', 'needs_review', 'candidate', 'rejected')) AS unconfirmed,
         COALESCE(te.settings->'risk_scoring'->>'floor_unowned_at_p2', '') = 'true'
           AND NOT EXISTS (SELECT 1 FROM asset_owners o WHERE o.asset_id = f.asset_id
             AND (o.group_id IS NULL OR EXISTS (SELECT 1 FROM groups gr WHERE gr.id = o.group_id AND gr.tenant_id = f.tenant_id))
             AND (o.user_id IS NULL OR EXISTS (SELECT 1 FROM tenant_members tm WHERE tm.user_id = o.user_id AND tm.tenant_id = f.tenant_id))) AS unowned
  FROM f JOIN tenants te ON te.id = f.tenant_id
  LEFT JOIN business bz ON bz.tenant_id = f.tenant_id AND bz.asset_id = f.asset_id
  CROSS JOIN LATERAL (SELECT GREATEST(COALESCE(bz.crit, 0), CASE f.criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) AS crit OFFSET 0) b
),
-- The class twice, step by step as the classifier: now, and when reached from the internet counts.
r AS MATERIALIZED (
  SELECT g.*, m.now_class, m.after_class
  FROM g
  -- OFFSET 0 keeps the steps apart: folded into each other they grow with every step.
  CROSS JOIN LATERAL (
  SELECT 'P' || max(c6.c) FILTER (WHERE r.rule = 'now') AS now_class, 'P' || max(c6.c) FILTER (WHERE r.rule = 'after') AS after_class
  FROM (VALUES
    ('now', stored_reach OR scanner_reach OR threat),
    ('after', true)) r(rule, reach)
  CROSS JOIN LATERAL (SELECT NOT r.reach AND g.exposure = 'unknown' AND NOT g.scanner_net AS unknown, g.kev OR g.feed = 'active' AS exploited OFFSET 0) u
  CROSS JOIN LATERAL (SELECT CASE
    WHEN u.exploited AND (r.reach OR g.crown) THEN 0
    WHEN r.reach AND (g.epss >= 0.5 OR (g.epss >= 0.1 AND g.crit_high) OR g.severity IN ('critical', 'high')) THEN 1
    WHEN u.unknown AND (u.exploited OR g.epss >= 0.5 OR (g.epss >= 0.1 AND g.crit_high)) THEN 1
    WHEN g.severity IN ('critical', 'high') THEN 2
    WHEN r.reach AND (g.epss >= 0.1 OR g.severity = 'medium') THEN 2
    ELSE 3 END AS c OFFSET 0) c0
  CROSS JOIN LATERAL (SELECT CASE WHEN g.controlled AND c0.c < 3 AND NOT (u.exploited AND c0.c > 0) THEN c0.c + 1 ELSE c0.c END AS c OFFSET 0) c1
  CROSS JOIN LATERAL (SELECT CASE WHEN g.impact AND c1.c >= 2 THEN c1.c - 1 ELSE c1.c END AS c OFFSET 0) c2
  CROSS JOIN LATERAL (SELECT CASE WHEN g.feed = 'poc' AND NOT u.exploited AND c2.c >= 2 THEN c2.c - 1 ELSE c2.c END AS c OFFSET 0) c3
  CROSS JOIN LATERAL (SELECT CASE WHEN (u.exploited OR g.proven) AND c3.c > 1 THEN 1 WHEN g.unowned AND c3.c = 3 THEN 2 ELSE c3.c END AS c OFFSET 0) c4
  CROSS JOIN LATERAL (SELECT CASE WHEN g.severity IN ('info', 'none') AND NOT (u.exploited OR g.proven) THEN 3
    WHEN g.unconfirmed AND c4.c < 2 THEN 2 ELSE c4.c END AS c OFFSET 0) c5
  CROSS JOIN LATERAL (SELECT CASE WHEN g.vm AND NOT g.vm_confirmed AND g.vm_hosted THEN 3
    WHEN g.vm AND NOT g.vm_confirmed AND NOT g.kev AND g.confidence < 80 AND c5.c < 2 THEN 2 ELSE c5.c END AS c OFFSET 0) c6
  ) m
),
-- What moves, and its due date counted from today.
up AS MATERIALIZED (
  SELECT r.*, d.days, d.kev_days,
         CASE WHEN r.severity IN ('info', 'none') AND d.info_days = 0 THEN NULL
              ELSE now() + make_interval(days => CASE WHEN r.kev AND d.kev_days > 0 THEN LEAST(d.days, d.kev_days) ELSE d.days END) END AS due
  FROM r
  LEFT JOIN LATERAL (
    SELECT p.* FROM sla_policies p
    WHERE p.tenant_id = r.tenant_id AND p.is_active AND p.practice IS NULL AND (p.asset_id = r.asset_id OR (p.asset_id IS NULL AND p.is_default))
    ORDER BY (p.asset_id IS NULL), p.created_at LIMIT 1) p ON true
  CROSS JOIN LATERAL (SELECT CASE r.after_class WHEN 'P0' THEN COALESCE(p.p0_days, 2) WHEN 'P1' THEN COALESCE(p.p1_days, 5)
      WHEN 'P2' THEN COALESCE(p.p2_days, 15) ELSE COALESCE(p.p3_days, 30) END AS days,
      COALESCE(p.kev_cap_days, 14) AS kev_days, COALESCE(p.info_days, 0) AS info_days) d
  WHERE NOT r.by_rule AND r.after_class <> r.now_class
)
SELECT 'move', now_class, after_class, count(*) FROM up GROUP BY 2, 3
UNION ALL SELECT 'organizations', '', '', count(DISTINCT tenant_id) FROM up
UNION ALL SELECT 'earlier', '', '', count(*) FROM up WHERE sla_deadline > now() AND due < sla_deadline
UNION ALL SELECT 'first', '', '', count(*) FROM up WHERE sla_deadline IS NULL AND due IS NOT NULL
UNION ALL SELECT 'rule', '', '', count(*) FROM r WHERE by_rule
ORDER BY 1, 2, 3
