-- When a report could not be saved and when the server runs it again by itself
-- (docs/specs/failed-report-runs-again.md): the first failure, the reason as a
-- code, how many planned attempts were made, when the next one is, and the
-- server versions that tried it. Nullable or with a constant default: no table
-- rewrite. A report that failed before has no reason and no plan; it is dated
-- by its last change.
ALTER TABLE ingest_reports
    ADD COLUMN IF NOT EXISTS failed_at timestamptz,
    ADD COLUMN IF NOT EXISTS fail_reason text,
    ADD COLUMN IF NOT EXISTS redrive_count smallint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS redrive_at timestamptz,
    ADD COLUMN IF NOT EXISTS tried_versions text[] NOT NULL DEFAULT '{}';
