-- Who an AI answer was given for (docs/specs/ai-answer-settings.md): the person
-- and their name at that time, so that the name stays when the account goes.
-- Older answers have none and are read as before. The key is validated by a later
-- migration, without blocking writes.
SET LOCAL lock_timeout = '5s';
ALTER TABLE ai_triage_results ADD COLUMN IF NOT EXISTS giver_id uuid NULL;
ALTER TABLE ai_triage_results ADD COLUMN IF NOT EXISTS giver_name text NULL;
ALTER TABLE ai_triage_results DROP CONSTRAINT IF EXISTS fk_ai_triage_results_giver;
ALTER TABLE ai_triage_results ADD CONSTRAINT fk_ai_triage_results_giver
    FOREIGN KEY (giver_id) REFERENCES users (id) ON DELETE SET NULL NOT VALID;
COMMENT ON COLUMN ai_triage_results.giver_id IS 'The person the answer was given for. NULL: nobody asked, or the account is gone (then giver_name stays).';
COMMENT ON COLUMN ai_triage_results.giver_name IS 'Their name when the question was sent. An erased person gets the label of one.';
