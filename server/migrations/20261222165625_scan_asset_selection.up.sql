-- A rule that chooses a scan's targets (docs/specs/scan-asset-selection.md),
-- and since when it has matched nothing. Both are nullable without a default:
-- instant on a populated table, and no stored scan changes. The check is
-- validated by the next migration, which does not block writes.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS asset_selection jsonb;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS asset_selection_empty_since timestamptz;

ALTER TABLE scans ADD CONSTRAINT chk_scans_asset_selection
    CHECK (asset_selection IS NULL
           OR (jsonb_typeof(asset_selection) = 'object' AND octet_length(asset_selection::text) <= 65536)) NOT VALID;
