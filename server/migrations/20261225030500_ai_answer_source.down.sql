ALTER TABLE ai_check_judgements DROP COLUMN IF EXISTS blind;
ALTER TABLE ai_triage_verdicts
    DROP COLUMN IF EXISTS second_answered_by,
    DROP COLUMN IF EXISTS answered_by,
    DROP COLUMN IF EXISTS question_version,
    DROP COLUMN IF EXISTS first_verdict;
