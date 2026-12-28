-- Index for the default order of the findings list (docs/specs/findings-list-clarity.md,
-- R26): priority, severity, the due date of an open finding, newest. It replaces
-- idx_findings_tenant_priority_sort, which the next migration drops.
--
-- The due date expression is vulnerability.OpenDueSQL. The planner uses the index
-- only while the two are the same, so a test compares the statuses here with
-- the open statuses in the code: changing them needs a new index.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_priority_due
    ON findings (
        tenant_id,
        priority_class,
        (CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END),
        (CASE WHEN status IN ('confirmed', 'fix_applied', 'in_progress', 'new') THEN sla_deadline END),
        created_at DESC
    );
