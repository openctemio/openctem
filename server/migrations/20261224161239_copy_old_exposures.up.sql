-- Copies what is left in the old table exposures into exposure_events, the
-- table the Exposures page reads.
--
-- No released server since v0.9 stores rows in exposures, so it is empty on
-- most installations. From this release on an asset merge no longer moves its
-- rows: they are deleted with the merged asset. The copy keeps them, and people
-- can see them again. The table itself is dropped in a later release, because
-- the previous server still updates it in every asset merge.
--
-- One event per row, with the row's own dates. details.record holds the
-- complete original row with its id, so no column is lost (CVE, CVSS, remediation, due date
-- and metadata have no column of their own). The asset is linked only when it
-- belongs to the same organization. Nothing is announced: alerts go out for
-- events a scan or a person adds, not for rows of a migration. The fingerprint
-- names the row, so running this again adds nothing and two copies are never
-- folded into one.
--
-- Nothing in an old row can make this fail: title (500), source (100) and
-- description have the same type in both tables, severity and status are NOT
-- NULL and limited to values mapped below, and both dates are NOT NULL. The
-- organizations and assets are locked first (organizations before assets, as a
-- delete does), so one that is being deleted meanwhile cannot break a foreign
-- key: its rows are left out, or keep their copy without the asset.
WITH org AS MATERIALIZED (
    SELECT t.id FROM tenants t
    WHERE t.id IN (SELECT tenant_id FROM exposures)
    FOR KEY SHARE
), asset AS MATERIALIZED (
    SELECT a.id, a.tenant_id FROM org
    JOIN assets a ON a.tenant_id = org.id
    WHERE a.id IN (SELECT asset_id FROM exposures)
    FOR KEY SHARE OF a
)
INSERT INTO exposure_events (
    tenant_id, asset_id, event_type, severity, state, title, description, details, fingerprint, source,
    first_seen_at, last_seen_at, resolved_at, resolution_notes, created_at, updated_at)
SELECT x.tenant_id, asset.id, 'custom',
       CASE WHEN x.severity = 'none' THEN 'info' ELSE x.severity END,
       CASE WHEN x.status = 'open' THEN 'active' ELSE x.status END,
       x.title, x.description,
       jsonb_build_object('copied_from', 'exposures', 'record', to_jsonb(x)),
       'exposures:' || x.id,
       COALESCE(NULLIF(x.source, ''), 'exposures'),
       x.created_at, GREATEST(x.created_at, x.updated_at),
       CASE WHEN x.status IN ('resolved', 'accepted', 'false_positive') THEN x.updated_at END,
       CASE WHEN x.status IN ('resolved', 'accepted', 'false_positive')
            THEN 'Copied from an older version; the date is the last change of the original record.' END,
       x.created_at, x.updated_at
FROM exposures x
JOIN org ON org.id = x.tenant_id
LEFT JOIN asset ON asset.id = x.asset_id AND asset.tenant_id = x.tenant_id
ON CONFLICT (tenant_id, fingerprint) DO NOTHING;
