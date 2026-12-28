-- Findings that are equal but for the name of their asset share one AI answer
-- (docs/specs/ai-question-results.md). The name it was given about is kept, so
-- that it can be taken out where another finding shows the answer, also after the
-- asset was renamed. Nullable: older answers have none, and the present name is
-- taken out as well.
SET LOCAL lock_timeout = '5s';
ALTER TABLE ai_triage_verdicts ADD COLUMN IF NOT EXISTS asked_as text NULL;
COMMENT ON COLUMN ai_triage_verdicts.asked_as IS 'The name of the asset the question was about, at that time. Never shown.';
