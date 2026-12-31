-- findings: drop idx_findings_tenant_priority_sort. The list's default order now
-- has the due date in it and reads idx_findings_tenant_priority_due, whose first
-- three columns are the same, so every reader of the old one is served by it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_tenant_priority_sort;
