-- Dense rows for the visual baselines (run after seed.sh): most findings of the
-- seeded organization become P0, overdue and known exploited, the rest cover the
-- other chips a row can carry (due soon, on track, in progress, assigned), and
-- the Components list gets a page of vulnerable packages. The worst case is the
-- point: a change of look is judged on a full screen of rows, not on a calm one.
-- psql variable: slug, the organization seed.sh made.

BEGIN;

CREATE TEMP TABLE dense_org ON COMMIT DROP AS
SELECT t.id AS tid, (SELECT m.user_id FROM tenant_members m WHERE m.tenant_id = t.id AND m.role = 'owner' LIMIT 1) AS owner
  FROM tenants t WHERE t.slug = :'slug';

CREATE TEMP TABLE dense_finding ON COMMIT DROP AS
SELECT f.id, (row_number() OVER (ORDER BY f.title, f.fingerprint) - 1)::int AS n
  FROM findings f, dense_org o WHERE f.tenant_id = o.tid;

-- 0-5 and 8: P0, overdue, known exploited. 6: P1, due soon. 7: P2, in
-- progress. 9: P3, on track.
UPDATE findings f
   SET priority_class = CASE d.n % 10 WHEN 6 THEN 'P1' WHEN 7 THEN 'P2' WHEN 9 THEN 'P3' ELSE 'P0' END,
       priority_class_override = true,
       severity = CASE d.n % 10 WHEN 6 THEN 'high' WHEN 7 THEN 'medium' WHEN 9 THEN 'low' ELSE 'critical' END,
       sla_status = CASE d.n % 10 WHEN 6 THEN 'warning' WHEN 7 THEN 'on_track' WHEN 9 THEN 'on_track' ELSE 'overdue' END,
       sla_started_at = now() - interval '40 days',
       sla_deadline = CASE d.n % 10
                        WHEN 6 THEN now() + interval '2 days 12 hours'
                        WHEN 7 THEN now() + interval '45 days 12 hours'
                        WHEN 9 THEN now() + interval '80 days 12 hours'
                        ELSE now() - make_interval(days => 1 + d.n % 30, hours => 12)
                      END,
       is_in_kev = d.n % 10 NOT IN (6, 7, 9),
       kev_due_date = CASE WHEN d.n % 10 NOT IN (6, 7, 9) THEN (now() - interval '3 days')::date END,
       status = CASE WHEN d.n % 10 IN (7, 8) THEN 'in_progress' ELSE f.status END,
       assigned_to = CASE WHEN d.n % 10 IN (7, 8) THEN o.owner ELSE f.assigned_to END
  FROM dense_finding d, dense_org o
 WHERE f.id = d.id AND f.status IN ('new', 'confirmed');

-- The CVEs those findings name read as critical and known exploited too.
UPDATE vulnerabilities v
   SET severity = 'critical', cvss_score = 9.8, epss_score = 0.94, exploit_available = true,
       exploit_maturity = 'weaponized', cisa_kev_date_added = '2099-01-02', cisa_kev_due_date = '2099-01-23'
 WHERE v.cve_id IN (SELECT f.cve_id FROM findings f, dense_org o WHERE f.tenant_id = o.tid);

-- Thirty packages, each on the asset of one finding, which then names it.
CREATE TEMP TABLE dense_package ON COMMIT DROP AS
SELECT d.n, f.asset_id, gen_random_uuid() AS product_id, gen_random_uuid() AS version_id,
       'e2e-package-' || lpad(d.n::text, 2, '0') AS name
  FROM dense_finding d JOIN findings f ON f.id = d.id
 WHERE d.n < 30;

INSERT INTO software_products (id, tenant_id, part, vendor, name, purl_type, purl_namespace, purl_name, source)
SELECT p.product_id, o.tid, 'a', '', p.name, 'npm', '', p.name, 'observed' FROM dense_package p, dense_org o;

INSERT INTO software_versions (id, product_id, tenant_id, raw, scheme, qualifier, edition, purl)
SELECT p.version_id, p.product_id, o.tid, '1.' || p.n || '.0', 'npm', '', '', 'pkg:npm/' || p.name || '@1.' || p.n || '.0'
  FROM dense_package p, dense_org o;

INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id, location, source, relationship, licenses, channel, confidence, evidence_class)
SELECT o.tid, p.asset_id, p.product_id, p.version_id, 'package-lock.json', 'package',
       CASE WHEN p.n % 3 = 0 THEN 'transitive' ELSE 'direct' END, ARRAY['MIT'], 'sbom_upload', 90, 'sbom'
  FROM dense_package p, dense_org o;

UPDATE findings f SET component_id = p.version_id
  FROM dense_package p, dense_finding d
 WHERE d.n = p.n AND f.id = d.id;

COMMIT;
