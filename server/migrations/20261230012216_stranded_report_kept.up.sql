-- When the server noticed that nothing works on a report any more and marked
-- it failed (docs/specs/lost-report-on-its-run.md). failed_at then says when
-- the report last changed, which can be long ago; the report and its data are
-- kept 30 days from this column instead. Null for a report that failed the
-- normal way. Nullable without a default: no table rewrite.
ALTER TABLE ingest_reports
    ADD COLUMN IF NOT EXISTS stranded_at timestamptz;
