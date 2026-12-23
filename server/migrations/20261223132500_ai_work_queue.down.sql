-- Rows that wait go on in the version before: it reads the same rows.
DROP TABLE IF EXISTS ai_queue_turns;
DROP TABLE IF EXISTS ai_queue_pauses;
DROP TABLE IF EXISTS ai_queue_connections;
DROP TABLE IF EXISTS ai_triage_marks;
DROP TABLE IF EXISTS ai_triage_waiters;
DROP INDEX IF EXISTS idx_ai_triage_answers;
DROP INDEX IF EXISTS idx_ai_triage_claimed;
DROP INDEX IF EXISTS idx_ai_triage_queue;
ALTER TABLE ai_triage_results
    DROP COLUMN IF EXISTS wait_reason,
    DROP COLUMN IF EXISTS failed_claims,
    DROP COLUMN IF EXISTS claims,
    DROP COLUMN IF EXISTS claimed_until,
    DROP COLUMN IF EXISTS due_at,
    DROP COLUMN IF EXISTS connection,
    DROP COLUMN IF EXISTS lane;
