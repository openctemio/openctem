ALTER TABLE ingest_reports
    DROP COLUMN IF EXISTS tried_versions,
    DROP COLUMN IF EXISTS redrive_at,
    DROP COLUMN IF EXISTS redrive_count,
    DROP COLUMN IF EXISTS fail_reason,
    DROP COLUMN IF EXISTS failed_at;
