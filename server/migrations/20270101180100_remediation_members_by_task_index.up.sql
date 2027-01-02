-- A task's members are read by task id with the findings a canceled task held,
-- which the partial index over active members cannot serve: every recompute and
-- every list page read the whole table.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_remediation_task_members_by_task
    ON remediation_task_members (tenant_id, task_id);
