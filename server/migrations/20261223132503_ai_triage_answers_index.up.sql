-- Built without a write lock on the table (docs/specs/ai-work-queue.md). The only
-- statement of this file: CONCURRENTLY cannot run inside a transaction.
-- How long answers of a connection take. Only runs of the queue have one.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_triage_answers
    ON ai_triage_results (connection, completed_at DESC)
    WHERE status = 'completed' AND connection IS NOT NULL;
