-- Work that is still open would be left without anybody who can end it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM ai_run_handoffs WHERE open) THEN
        RAISE EXCEPTION 'work given to connected agents is still open: stop it first';
    END IF;
END;
$$;
DELETE FROM role_permissions WHERE permission_id = 'ai_work:take';
DELETE FROM permissions WHERE id = 'ai_work:take';
DROP TRIGGER IF EXISTS trigger_end_agent_work_of_connection ON mcp_oauth_grants;
DROP FUNCTION IF EXISTS end_agent_work_of_connection();
DELETE FROM ai_runs WHERE executor = 'external';
DROP TABLE IF EXISTS ai_run_handoffs;
DROP TABLE IF EXISTS mcp_connection_work;
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS chk_ai_runs_ai_agent;
ALTER TABLE ai_runs ADD CONSTRAINT chk_ai_runs_ai_agent
    CHECK (ai_agent_id IS NOT NULL OR kind ~ '\.legacy$' OR status IN ('completed', 'failed', 'canceled', 'refused')) NOT VALID;
ALTER TABLE ai_runs VALIDATE CONSTRAINT chk_ai_runs_ai_agent;
ALTER TABLE ai_runs DROP COLUMN IF EXISTS independent;
