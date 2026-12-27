-- Bounded claim: count the commands each run of an organization has in flight, and list the hosts
-- its commands in flight hold, without reading waiting and finished ones
-- (docs/architecture/job-dispatch.md, "Fair order"). The existing run index holds every command of
-- the run, so the count grew with the queue.
--
-- Live impact: built CONCURRENTLY (no write lock on commands); the only statement in this file
-- because CONCURRENTLY cannot run inside a transaction. The index holds only commands in flight,
-- so it stays small. No data changes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_commands_inflight_run
    ON commands (tenant_id, (payload->>'scan_run_id'))
    WHERE status IN ('acknowledged', 'running') AND ((payload->>'scan_run_id') IS NOT NULL OR host_keys IS NOT NULL);
