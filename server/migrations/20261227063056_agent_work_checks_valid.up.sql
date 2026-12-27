-- The check of agent_work, over the rows that were there before it. Every one
-- of them passed the stricter check it replaces.
ALTER TABLE ai_runs VALIDATE CONSTRAINT chk_ai_runs_ai_agent;
