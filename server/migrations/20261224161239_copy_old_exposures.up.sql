-- Copies what is left in the old table exposures into exposure_events, the
-- table the Exposures page reads.
--
-- No released server since v0.9 stores rows in exposures, so it is empty on
-- most installations. From this release on an asset merge no longer moves its
-- rows: they are deleted with the merged asset. The copy keeps them, and people
-- can see them again. The table itself is dropped in a later release, because
-- the previous server still updates it in every asset merge.
--
-- One event per row, with the row's own id and dates. details.record holds the
-- complete original row, so no column is lost (CVE, CVSS, remediation, due date
-- and metadata have no column of their own). The asset is linked only when it
-- belongs to the same organization. Nothing is announced: alerts go out for
-- events a scan or a person adds, not for rows of a migration. The fingerprint
-- names the row, so running this again adds nothing and two copies are never
-- folded into one.
INSERT INTO exposure_events (
    id, tenant_id, asset_id, event_type, severity, state, title, description, details, fingerprint, source,
    first_seen_at, last_seen_at, resolved_at, resolution_notes, created_at, updated_at)
SELECT x.id, x.tenant_id, a.id, 'custom',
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
LEFT JOIN assets a ON a.id = x.asset_id AND a.tenant_id = x.tenant_id
ON CONFLICT DO NOTHING;
