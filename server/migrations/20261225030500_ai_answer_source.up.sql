-- Which question an answer of an AI check was given to and which model gave it,
-- and whether a person judged without having seen it
-- (docs/specs/ai-check-findings.md, R56). New columns without a default: no
-- stored row changes, and NULL means that it is not known.
ALTER TABLE ai_triage_verdicts
    ADD COLUMN IF NOT EXISTS first_verdict      text NULL,
    ADD COLUMN IF NOT EXISTS question_version   text NULL,
    ADD COLUMN IF NOT EXISTS answered_by        text NULL,
    ADD COLUMN IF NOT EXISTS second_answered_by text NULL;
COMMENT ON COLUMN ai_triage_verdicts.first_verdict IS 'The first answer by itself, before it was compared with the second one; NULL = no model was asked, or not known.';
COMMENT ON COLUMN ai_triage_verdicts.question_version IS 'Version of the text of the question and of the rules its answer is read by.';
COMMENT ON COLUMN ai_triage_verdicts.answered_by IS 'The model, as the provider named it in its answer.';
COMMENT ON COLUMN ai_triage_verdicts.second_answered_by IS 'The same for the second answer; NULL = no second one, or the same model.';
ALTER TABLE ai_check_judgements ADD COLUMN IF NOT EXISTS blind boolean NULL;
COMMENT ON COLUMN ai_check_judgements.blind IS 'No answer of the AI about this finding could be seen before it was judged; NULL = not known.';
