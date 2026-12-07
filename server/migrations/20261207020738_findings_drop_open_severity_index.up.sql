-- findings: drop idx_findings_open_severity, from the baseline.
-- Same columns as idx_findings_tenant_severity (tenant_id, severity), which
-- serves the open-findings counts (they read idx_findings_tenant_rollup_cover).
-- Every insert, and every non-HOT update, of a row it covers wrote to it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_open_severity;
