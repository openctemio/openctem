-- findings: drop idx_findings_asset_open_cover. idx_findings_asset_open_parts
-- has the same keys and predicate and two more columns, so every reader of the
-- old one is served by it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_asset_open_cover;
