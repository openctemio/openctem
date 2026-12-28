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
-- The fingerprint is 'exposures:' and the row's id. When another event holds
-- it already, the copy gets 'exposures:', the id and ':old' instead, and
-- details.original_key says which key it would have had. Both events can be read;
-- a later report under the first key updates the first one.
--
-- The migration counts what it did and says so in the upgrade log: old rows
-- found, copied (and how many under the second key), and left out because an
-- earlier run copied them or their organization was deleted meanwhile. A row
-- that is not copied for any other reason stops it, with the reason and the
-- row's id, and nothing of it is kept.
--
-- The copies can be counted at any later time: details->>'copied_from' =
-- 'exposures', and a fingerprint LIKE 'exposures:%'.
DO $$
DECLARE
    n_found bigint; n_copied bigint; n_second bigint; n_again bigint; n_gone bigint; n_held bigint; n_lost bigint;
    n_without bigint; not_copied text;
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
), old AS MATERIALIZED (
    SELECT x.*, k.first_key, k.second_key,
           EXISTS (SELECT 1 FROM exposure_events e
                   WHERE e.tenant_id = x.tenant_id AND e.fingerprint = k.first_key) AS first_held,
           EXISTS (SELECT 1 FROM exposure_events e
                   WHERE e.tenant_id = x.tenant_id AND e.fingerprint = k.second_key) AS second_held,
           EXISTS (SELECT 1 FROM exposure_events e
                   WHERE e.tenant_id = x.tenant_id AND e.fingerprint IN (k.first_key, k.second_key)
                     AND e.details->>'copied_from' = 'exposures'
                     AND e.details->'record'->>'id' = x.id::text) AS copied_before
    FROM exposures x
    CROSS JOIN LATERAL (SELECT 'exposures:' || x.id AS first_key, 'exposures:' || x.id || ':old' AS second_key) k
), copied AS (
INSERT INTO exposure_events (
    tenant_id, asset_id, event_type, severity, state, title, description, details, fingerprint, source,
    first_seen_at, last_seen_at, resolved_at, resolution_notes, created_at, updated_at)
SELECT x.tenant_id, asset.id, 'custom',
       CASE WHEN x.severity = 'none' THEN 'info' ELSE x.severity END,
       CASE WHEN x.status = 'open' THEN 'active' ELSE x.status END,
       x.title, x.description,
       jsonb_build_object('copied_from', 'exposures', 'record', to_jsonb(r))
           || CASE WHEN x.first_held THEN jsonb_build_object('original_key', x.first_key) ELSE '{}'::jsonb END,
       CASE WHEN x.first_held THEN x.second_key ELSE x.first_key END,
       COALESCE(NULLIF(x.source, ''), 'exposures'),
       x.created_at, GREATEST(x.created_at, x.updated_at),
       CASE WHEN x.status IN ('resolved', 'accepted', 'false_positive') THEN x.updated_at END,
       CASE WHEN x.status IN ('resolved', 'accepted', 'false_positive')
            THEN 'Copied from an older version; the date is the last change of the original record.' END,
       x.created_at, x.updated_at
FROM old x
JOIN exposures r ON r.id = x.id
JOIN org ON org.id = x.tenant_id
LEFT JOIN asset ON asset.id = x.asset_id AND asset.tenant_id = x.tenant_id
WHERE NOT x.copied_before
ON CONFLICT (tenant_id, fingerprint) DO NOTHING
RETURNING tenant_id, fingerprint
), judged AS (
    SELECT x.id, c.fingerprint = x.second_key AS under_second,
           CASE WHEN c.fingerprint IS NOT NULL THEN 'copied'
                WHEN org.id IS NULL THEN 'gone'
                WHEN x.copied_before THEN 'again'
                WHEN x.first_held AND x.second_held THEN 'held'
                ELSE 'lost' END AS fate
    FROM old x
    LEFT JOIN org ON org.id = x.tenant_id
    LEFT JOIN copied c ON c.tenant_id = x.tenant_id AND c.fingerprint IN (x.first_key, x.second_key)
)
SELECT count(*),
       count(*) FILTER (WHERE fate = 'copied'),
       count(*) FILTER (WHERE under_second),
       count(*) FILTER (WHERE fate = 'again'),
       count(*) FILTER (WHERE fate = 'gone'),
       count(*) FILTER (WHERE fate = 'held'),
       count(*) FILTER (WHERE fate = 'lost'),
       array_to_string((array_agg(id ORDER BY id) FILTER (WHERE fate IN ('held', 'lost')))[1:20], ', ')
INTO n_found, n_copied, n_second, n_again, n_gone, n_held, n_lost, not_copied
FROM judged;

-- Read the result back: every old row has its copy.
SELECT count(*) INTO n_without FROM exposures x
WHERE NOT EXISTS (
    SELECT 1 FROM exposure_events e
    WHERE e.tenant_id = x.tenant_id
      AND e.fingerprint IN ('exposures:' || x.id, 'exposures:' || x.id || ':old')
      AND e.details->>'copied_from' = 'exposures'
      AND e.details->'record'->>'id' = x.id::text);

IF n_held + n_lost + n_without > 0 OR n_found <> n_copied + n_again + n_gone THEN
    RAISE EXCEPTION 'copy_old_exposures stopped and changed nothing: % old exposures found, % could be copied, % not copied because other exposures hold both of its keys, % not copied for an unknown reason (ids, at most 20: %)',
        n_found, n_copied, n_held, GREATEST(n_lost, n_without - n_held), COALESCE(NULLIF(not_copied, ''), 'not known');
END IF;
RAISE NOTICE 'report: % old exposures found, % copied (% under a second key), % left out (% copied by an earlier run, % of an organization deleted meanwhile)',
    n_found, n_copied, n_second, n_again + n_gone, n_again, n_gone;
END $$;
