-- The failed reports, read every minute for those to run again. Few rows of a
-- large table. CONCURRENTLY keeps the table writable while it builds; it cannot
-- run in a transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingest_reports_failed
    ON ingest_reports (redrive_at) WHERE state = 'failed';
