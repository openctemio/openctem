-- findings: drop idx_findings_dashboard, from the baseline.
-- Same columns as idx_findings_tenant_status (tenant_id, status); its predicate
-- (status not draft or in_review) leaves out only pentest drafts, so the
-- dashboard reads use idx_findings_tenant_status at the same cost.
-- Every insert, and every non-HOT update, of a row it covers wrote to it.
--
-- Live impact: dropped CONCURRENTLY (no lock that blocks reads or writes of
-- findings); the only statement in this file because CONCURRENTLY cannot run
-- inside a transaction. No data changes; the down builds it again.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_dashboard;
