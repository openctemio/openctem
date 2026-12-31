-- Which files of an asset hold a reported secret. Read once per page or list of
-- findings, so it has its own partial index. The path is not in the index: a
-- path can be longer than an index entry may be.
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement. The migration runner
-- drops an index of this name that an interrupted build left unfinished.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_secret_places
    ON findings (tenant_id, asset_id)
    WHERE source = 'secret' OR finding_type = 'secret' OR secret_type <> '';
