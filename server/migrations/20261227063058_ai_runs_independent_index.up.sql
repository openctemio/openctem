-- And one independent look beside it.
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_ai_runs_one_independent ON ai_runs (tenant_id, use_case, subject_id)
    WHERE status IN ('queued', 'running', 'waiting_tool', 'waiting_approval') AND NOT shadow AND independent;
