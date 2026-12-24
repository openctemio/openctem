-- Built without a write lock on the table (docs/specs/ai-work-queue.md). The only
-- statement of this file: CONCURRENTLY cannot run inside a transaction.
-- Runs whose worker died: the claim is over.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_triage_claimed
    ON ai_triage_results (claimed_until)
    WHERE status = 'processing' AND claimed_until IS NOT NULL;
