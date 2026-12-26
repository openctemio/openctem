-- The person an automation's request to the AI counts by
-- (docs/specs/ai-access-list.md): it goes to the model only while they can use AI.
-- NULL: a person asked, or automatic triage did, which counts by whoever turned it
-- on (tenant_ai_settings.policy). No foreign key on purpose: the run of a deleted
-- person must go on naming them and stay held, not become automatic triage's.
SET LOCAL lock_timeout = '5s';
ALTER TABLE ai_triage_results ADD COLUMN IF NOT EXISTS responsible uuid NULL;
ALTER TABLE ai_triage_marks ADD COLUMN IF NOT EXISTS responsible uuid NULL;
COMMENT ON COLUMN ai_triage_results.responsible IS
    'The person an automation''s run counts by. NULL: a person asked, or automatic triage. A deleted person stays named, so there is no foreign key.';
COMMENT ON COLUMN ai_triage_marks.responsible IS
    'The person an automation''s request counts by, kept until it is queued. NULL: automatic triage.';
