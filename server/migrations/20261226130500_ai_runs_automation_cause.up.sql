-- The automation step that asked for an AI run, so that the event of the finished
-- or failed run carries it and an automation cannot start itself. NULL: none did.
SET LOCAL lock_timeout = '5s';
ALTER TABLE ai_triage_results ADD COLUMN IF NOT EXISTS automation_cause jsonb NULL;
ALTER TABLE ai_triage_marks ADD COLUMN IF NOT EXISTS automation_cause jsonb NULL;
COMMENT ON COLUMN ai_triage_results.automation_cause IS
    'The automation step that asked (run, automation, step, depth). NULL: a person or automatic triage did.';
COMMENT ON COLUMN ai_triage_marks.automation_cause IS
    'The automation step that asked, kept until the request is queued. NULL: automatic triage.';
