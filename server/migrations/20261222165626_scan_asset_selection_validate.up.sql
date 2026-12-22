-- Validates the check of scan_asset_selection: reads the table under a lock
-- that does not block writes. The new column is empty, so every row passes.
ALTER TABLE scans VALIDATE CONSTRAINT chk_scans_asset_selection;
