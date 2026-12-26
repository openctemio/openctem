-- Takes back the copies nobody changed and whose original is still there. A copy
-- that was worked on, or whose original went with a merged asset, is the only
-- record left and stays.
DELETE FROM exposure_events e
USING exposures x
WHERE x.tenant_id = e.tenant_id
  AND e.fingerprint IN ('exposures:' || x.id, 'exposures:' || x.id || ':old')
  AND e.details->>'copied_from' = 'exposures'
  AND e.details->'record'->>'id' = x.id::text
  AND e.updated_at = x.updated_at;
