-- One live run for each finding and use case, a look a person asked for beside
-- it aside. The older, stricter index stays until both new ones are there. No
-- IF NOT EXISTS: a build that was cut off leaves an index that refuses nothing,
-- and a second try has to say so instead of passing over it.
CREATE UNIQUE INDEX CONCURRENTLY uq_ai_runs_one_in_flight ON ai_runs (tenant_id, use_case, subject_id)
    WHERE status IN ('queued', 'running', 'waiting_tool', 'waiting_approval') AND NOT shadow AND NOT independent;
