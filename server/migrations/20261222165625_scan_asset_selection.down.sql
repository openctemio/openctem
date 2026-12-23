-- The rule goes away with its column, and an older version cannot read it: it
-- is kept in the scan's description, so whoever finds the scan without its
-- targets sees why and what they were. No scan is deleted.
UPDATE scans
SET description = left(concat_ws(E'\n', NULLIF(description, ''),
        'The targets of this scan were chosen by a rule, which was removed when an older version was installed. Choose its targets again. The rule: '
        || asset_selection::text), 60000)
WHERE asset_selection IS NOT NULL;

ALTER TABLE scans DROP CONSTRAINT IF EXISTS chk_scans_asset_selection;
ALTER TABLE scans DROP COLUMN IF EXISTS asset_selection_empty_since;
ALTER TABLE scans DROP COLUMN IF EXISTS asset_selection;
