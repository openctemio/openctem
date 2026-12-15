-- findings: drop idx_findings_asset_id_notnull, from the baseline.
-- Same columns as idx_findings_asset_id_status (asset_id, status), which has
-- no predicate and serves every query this one served (asset_id = $1 implies
-- asset_id IS NOT NULL).
-- Every insert, and every non-HOT update, of a row it covers wrote to it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_asset_id_notnull;
