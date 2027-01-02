-- The last reachability check of one finding, read before each re-check of a
-- fix report (cooldown). Without it the read goes through every command of
-- the organization.
--
-- Live impact: built CONCURRENTLY (no write lock on commands); the only
-- statement in this file because CONCURRENTLY cannot run inside a transaction.
-- The index holds only commands of type validate. No data changes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_commands_validate_finding
    ON commands (tenant_id, (payload->>'finding_id'), created_at)
    WHERE type = 'validate';
