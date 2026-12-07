-- findings: drop idx_findings_priority_class, from the baseline.
-- Leading columns of idx_findings_tenant_priority_sort (tenant_id,
-- priority_class, severity rank, created_at), which serves every priority_class
-- filter and the default sort.
-- Every insert, and every non-HOT update, of a row it covers wrote to it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_priority_class;
