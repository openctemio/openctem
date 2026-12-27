-- The scan scheduler's claim on a due occurrence (docs/architecture/scan-lifecycle.md,
-- "Scheduling an occurrence"). A claim says that one API replica is starting the
-- occurrence schedule_claim_for until schedule_claim_until; next_run_at moves only
-- once the outcome is stored, so a replica that dies loses nothing: the claim runs
-- out and another replica takes the occurrence. A claim whose schedule_claim_for is
-- not the scan's next_run_at belongs to an earlier occurrence and means nothing.
--
-- Live impact: catalog only (nullable columns, and a constant default that rewrites
-- no row), a brief lock. No data changes.
ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS schedule_claim_for timestamptz,
    ADD COLUMN IF NOT EXISTS schedule_claim_until timestamptz,
    ADD COLUMN IF NOT EXISTS schedule_claim_attempts integer NOT NULL DEFAULT 0;

COMMENT ON COLUMN scans.schedule_claim_for IS
    'The occurrence (a next_run_at value) the scheduler claim below is about; NULL = never claimed.';
COMMENT ON COLUMN scans.schedule_claim_until IS
    'Until when a scheduler replica holds that occurrence, or when a failed start is tried again.';
COMMENT ON COLUMN scans.schedule_claim_attempts IS
    'How many times that occurrence was claimed, crashes included.';
