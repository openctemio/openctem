-- Built without a write lock on the table (docs/specs/ai-work-queue.md). The only
-- statement of this file: CONCURRENTLY cannot run inside a transaction.
-- A claim goes from one organization of a lane to the next, then to the oldest
-- run of one; the included columns let it do so without the table. "IS TRUE" as
-- in the queries of the server, which then cannot use an index on status.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_triage_queue
    ON ai_triage_results (connection, lane, tenant_id, requested_at, id) INCLUDE (requested_by, due_at)
    WHERE (status = 'pending') IS TRUE AND connection IS NOT NULL;
