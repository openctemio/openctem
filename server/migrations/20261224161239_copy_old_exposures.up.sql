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
--
-- The migration counts what it did and says so in the upgrade log: old rows
-- found, copied, and left out with the reason. A row is left out when
--   * an earlier run copied it already,
--   * its organization was deleted while the migration waited, or
--   * another exposure event holds its fingerprint; its id is in the log and
--     the row stays in the old table.
-- When a row is neither copied nor explained, the migration fails and nothing
-- of it is kept.
--
-- The same figures can be read at any later time, per organization, without a
-- table of their own:
--   copied:   exposure_events with fingerprint LIKE 'exposures:%' and
--             details->>'copied_from' = 'exposures'
--   left out: rows of exposures without such an event whose
--             details->'record'->>'id' is their id
-- The release that drops the old table must refuse while a row is left out.
DO $$
DECLARE
    n_found bigint; n_copied bigint; n_again bigint; n_gone bigint; n_taken bigint; n_lost bigint;
    n_without bigint; taken_ids text; lost_ids text;
BEGIN
-- A row security policy that would hide rows makes this fail, so the count is
-- never too low.
PERFORM set_config('row_security', 'off', true);

WITH org AS MATERIALIZED (
    SELECT t.id FROM tenants t
    WHERE t.id IN (SELECT tenant_id FROM exposures)
    FOR KEY SHARE
), asset AS MATERIALIZED (
    SELECT a.id, a.tenant_id FROM org
    JOIN assets a ON a.tenant_id = org.id
    WHERE a.id IN (SELECT asset_id FROM exposures)
    FOR KEY SHARE OF a
), copied AS (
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
ON CONFLICT (tenant_id, fingerprint) DO NOTHING
RETURNING tenant_id, fingerprint
), judged AS (
    SELECT x.id,
           CASE WHEN c.fingerprint IS NOT NULL THEN 'copied'
                WHEN org.id IS NULL THEN 'gone'
                WHEN e.details->>'copied_from' = 'exposures' AND e.details->'record'->>'id' = x.id::text THEN 'again'
                WHEN e.id IS NOT NULL THEN 'taken'
                ELSE 'lost' END AS fate
    FROM exposures x
    LEFT JOIN org ON org.id = x.tenant_id
    LEFT JOIN copied c ON c.tenant_id = x.tenant_id AND c.fingerprint = 'exposures:' || x.id
    LEFT JOIN exposure_events e ON e.tenant_id = x.tenant_id AND e.fingerprint = 'exposures:' || x.id
)
SELECT count(*),
       count(*) FILTER (WHERE fate = 'copied'),
       count(*) FILTER (WHERE fate = 'again'),
       count(*) FILTER (WHERE fate = 'gone'),
       count(*) FILTER (WHERE fate = 'taken'),
       count(*) FILTER (WHERE fate = 'lost'),
       array_to_string((array_agg(id ORDER BY id) FILTER (WHERE fate = 'taken'))[1:20], ', '),
       array_to_string((array_agg(id ORDER BY id) FILTER (WHERE fate = 'lost'))[1:20], ', ')
INTO n_found, n_copied, n_again, n_gone, n_taken, n_lost, taken_ids, lost_ids
FROM judged;

-- Read the result back: every old row has its copy, except the ones named.
SELECT count(*) INTO n_without FROM exposures x
WHERE NOT EXISTS (
    SELECT 1 FROM exposure_events e
    WHERE e.tenant_id = x.tenant_id AND e.fingerprint = 'exposures:' || x.id
      AND e.details->'record'->>'id' = x.id::text);

IF n_lost > 0 OR n_without > n_taken OR n_found <> n_copied + n_again + n_gone + n_taken THEN
    RAISE EXCEPTION 'copy_old_exposures: % old exposures found, % copied, % left out for a known reason, % without a copy and without a reason (ids, at most 20: %); nothing was changed',
        n_found, n_copied, n_again + n_gone + n_taken, GREATEST(n_lost, n_without - n_taken), COALESCE(NULLIF(lost_ids, ''), 'not known');
END IF;
RAISE NOTICE 'report: % old exposures found, % copied, % left out (% copied by an earlier run, % of an organization deleted meanwhile, % whose key another exposure holds)',
    n_found, n_copied, n_again + n_gone + n_taken, n_again, n_gone, n_taken;
IF n_taken > 0 THEN
    RAISE NOTICE 'report: left in the table exposures, ids (at most 20): %', taken_ids;
END IF;
END $$;
