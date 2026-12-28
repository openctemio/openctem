-- Without IF NOT EXISTS: an index a cut-off build left behind must be seen.
CREATE UNIQUE INDEX CONCURRENTLY uq_ai_runs_in_flight ON ai_runs (tenant_id, use_case, subject_id)
    WHERE status IN ('queued', 'running', 'waiting_tool', 'waiting_approval') AND NOT shadow;
