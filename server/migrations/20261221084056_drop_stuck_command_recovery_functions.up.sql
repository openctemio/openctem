-- One recovery mechanism for held commands: the lease. Every claim path sets
-- lease_expires_at and the job-recovery controller re-queues a command whose
-- lease ran out (with a grace after a platform gap). The two older SQL
-- sweeps overlapped it:
--   recover_stuck_platform_jobs took back shared jobs acknowledged for 30
--   minutes without looking at the lease, so it could take a job from a
--   sensor that still held a live lease;
--   recover_stuck_tenant_commands matched only commands without a lease,
--   which no claim path writes any more.
-- The code no longer calls either one.

-- A held command claimed before leases existed has none: give it one that
-- has already run out, so the lease reaper takes it back on its next pass
-- (one dispatch attempt, like any lost lease). Rows like this are expected
-- to be zero; this only keeps them from being stranded.
-- lock-ok(dml): only held commands without a lease, expected to be none; the status filter uses the commands status index
UPDATE commands
SET lease_expires_at = NOW()
WHERE status IN ('acknowledged', 'running')
  AND lease_expires_at IS NULL;

DROP FUNCTION IF EXISTS recover_stuck_platform_jobs(integer);
DROP FUNCTION IF EXISTS recover_stuck_platform_jobs(integer, integer);
DROP FUNCTION IF EXISTS recover_stuck_tenant_commands(integer, integer);
