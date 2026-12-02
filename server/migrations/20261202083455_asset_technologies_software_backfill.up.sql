-- Asset technologies from the software that made findings (docs/architecture/asset-technologies.md,
-- "Software and findings"). DATA CHANGE: before this, a technology left asset_technologies when
-- its probe's reading went stale or a later reading left it out, while the asset_software link the
-- version matcher reads (and its open findings) stayed; a service banner's software never became a
-- technology at all. This links every current, established, non-package software link of an
-- asset to the technology that names it, and adds the ones that are missing:
--
-- 1. An existing row whose name is the link's technology name gets the link's product_id.
-- 2. A link with no such row adds one (in_set = false: no reconciled set shows it), with the
--    link's version, confidence and first and last sighting. Its source is the tool whose set
--    element last named it (an HTTP probe), else "software:<link source>". Category starts as
--    'other'; reads and the next ingest sync classify it (the curated list lives in code).
--
-- The technology name of a link: for a link from a technology, the name the tool gave (the
-- evidence, "Name:version" or "Name version", the link's version dropped); for any other link, the
-- product's name. Names are trimmed, single-spaced, 1-128 bytes, without control characters;
-- a version over 64 bytes or with control characters is left empty. Nothing is invented: every
-- value comes from the stored link. An asset already at 100 technologies gets no new row.
--
-- Reads asset_software / software_products / software_versions / asset_attribute_set_elements and
-- writes only asset_technologies (row locks on the rows it touches).
-- 0. DATA CHANGE: end the software links whose technology its source already removed. A link a
--    technology made (source 'technology') is gone when a set observation removed that technology
--    from the asset (a removed set element of the same name, removed at or after the link's last
--    sighting) and no source still reports it (no live element of that name). The version matcher
--    then creates no finding from it and marks the findings built on it stale (basis gone) on its
--    next pass; the organizations are queued for that pass. The name of a link is read as in step 1.
WITH tech_links AS (
    SELECT s.id, s.tenant_id, s.asset_id, s.last_seen_at,
           lower(regexp_replace(btrim(CASE WHEN btrim(v.raw) <> '' AND right(btrim(s.evidence), length(btrim(v.raw)) + 1)
                                                IN (':' || btrim(v.raw), ' ' || btrim(v.raw))
                                           THEN left(btrim(s.evidence), length(btrim(s.evidence)) - length(btrim(v.raw)) - 1)
                                           ELSE COALESCE(NULLIF(btrim(s.evidence), ''), p.name) END), '\s+', ' ', 'g')) AS name_key
      FROM asset_software s
      JOIN software_products p ON p.id = s.product_id
      JOIN software_versions v ON v.id = s.software_version_id
     WHERE s.source = 'technology' AND s.superseded_at IS NULL AND s.gone_at IS NULL
),
elements AS (
    SELECT e.tenant_id, e.asset_id, e.removed_at,
           lower(regexp_replace(btrim(regexp_replace(e.element, ':\s*[vV]?[0-9][^:]*$', '')), '\s+', ' ', 'g')) AS name_key
      FROM asset_attribute_set_elements e
     WHERE e.attribute = 'technologies'
),
gone AS (
    SELECT l.id, l.tenant_id, max(e.removed_at) AS gone_at
      FROM tech_links l
      JOIN elements e ON e.tenant_id = l.tenant_id AND e.asset_id = l.asset_id AND e.name_key = l.name_key
                     AND e.removed_at IS NOT NULL AND e.removed_at >= l.last_seen_at
     WHERE NOT EXISTS (SELECT 1 FROM elements x
                        WHERE x.tenant_id = l.tenant_id AND x.asset_id = l.asset_id AND x.name_key = l.name_key
                          AND x.removed_at IS NULL)
     GROUP BY l.id, l.tenant_id
),
ended AS (
    UPDATE asset_software s SET gone_at = g.gone_at, updated_at = now()
      FROM gone g
     WHERE s.id = g.id AND s.tenant_id = g.tenant_id
    RETURNING s.tenant_id
)
INSERT INTO vuln_match_queue (tenant_id)
SELECT DISTINCT tenant_id FROM ended
ON CONFLICT (tenant_id) DO NOTHING;

-- A session temp table (dropped at the end), so the statements below see it whether or not the
-- file runs in one transaction.
CREATE TEMP TABLE tmp_tech_links AS
WITH cur AS (
    SELECT DISTINCT ON (s.tenant_id, s.asset_id, s.product_id)
           s.tenant_id, s.asset_id, s.product_id,
           CASE WHEN s.source = 'technology' AND btrim(s.evidence) <> ''
                THEN regexp_replace(btrim(CASE WHEN btrim(v.raw) <> '' AND right(btrim(s.evidence), length(btrim(v.raw)) + 1)
                                                    IN (':' || btrim(v.raw), ' ' || btrim(v.raw))
                                               THEN left(btrim(s.evidence), length(btrim(s.evidence)) - length(btrim(v.raw)) - 1)
                                               ELSE btrim(s.evidence) END), '\s+', ' ', 'g')
                ELSE regexp_replace(btrim(p.name), '\s+', ' ', 'g') END AS name,
           CASE WHEN length(btrim(v.raw)) <= 64 AND btrim(v.raw) !~ '[[:cntrl:]]' THEN btrim(v.raw) ELSE '' END AS version,
           s.source, s.last_seen_at
      FROM asset_software s
      JOIN software_products p ON p.id = s.product_id
      JOIN software_versions v ON v.id = s.software_version_id
     WHERE s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.source <> 'package'
     ORDER BY s.tenant_id, s.asset_id, s.product_id, s.last_seen_at DESC
),
agg AS (
    SELECT s.tenant_id, s.asset_id, s.product_id,
           min(s.first_seen_at) AS first_seen, max(s.last_seen_at) AS last_seen, max(s.confidence) AS confidence
      FROM asset_software s
     WHERE s.superseded_at IS NULL AND s.gone_at IS NULL AND s.version_state = 'established' AND s.source <> 'package'
     GROUP BY 1, 2, 3
)
SELECT c.tenant_id, c.asset_id, c.product_id, c.name, lower(c.name) AS name_key, c.version, c.source,
       a.confidence, a.first_seen, GREATEST(a.first_seen, a.last_seen) AS last_seen
  FROM cur c
  JOIN agg a USING (tenant_id, asset_id, product_id)
 WHERE c.name <> '' AND octet_length(c.name) <= 128 AND c.name !~ '[[:cntrl:]]';

-- 1. Link the rows that already name the software.
UPDATE asset_technologies t
   SET product_id = l.product_id,
       version    = CASE WHEN t.version = '' THEN l.version ELSE t.version END,
       last_seen  = GREATEST(t.last_seen, l.last_seen),
       updated_at = now()
  FROM tmp_tech_links l
 WHERE t.tenant_id = l.tenant_id AND t.asset_id = l.asset_id AND t.name_key = l.name_key
   AND t.product_id IS NULL;

-- 2. Add the software no row names.
INSERT INTO asset_technologies (tenant_id, asset_id, name_key, name, version, category, confidence, source,
                                first_seen, last_seen, product_id, in_set)
SELECT l.tenant_id, l.asset_id, l.name_key, l.name, l.version, 'other', LEAST(GREATEST(l.confidence, 0), 100),
       left(COALESCE((SELECT e.source_name FROM asset_attribute_set_elements e
                       WHERE e.tenant_id = l.tenant_id AND e.asset_id = l.asset_id AND e.attribute = 'technologies'
                         AND e.source_name <> ''
                         AND lower(regexp_replace(btrim(regexp_replace(e.element, ':\s*[vV]?[0-9][^:]*$', '')), '\s+', ' ', 'g')) = l.name_key
                       ORDER BY e.last_seen DESC LIMIT 1),
                     'software:' || l.source), 100),
       l.first_seen, l.last_seen, l.product_id, false
  FROM tmp_tech_links l
  JOIN assets a ON a.tenant_id = l.tenant_id AND a.id = l.asset_id
 WHERE NOT EXISTS (SELECT 1 FROM asset_technologies t
                    WHERE t.tenant_id = l.tenant_id AND t.asset_id = l.asset_id
                      AND (t.name_key = l.name_key OR t.product_id = l.product_id))
   AND (SELECT count(*) FROM asset_technologies t WHERE t.tenant_id = l.tenant_id AND t.asset_id = l.asset_id) < 100
ON CONFLICT ON CONSTRAINT pk_asset_technologies DO NOTHING;

-- expand-contract-ok: drops only the session temp table this migration created above
DROP TABLE tmp_tech_links;
