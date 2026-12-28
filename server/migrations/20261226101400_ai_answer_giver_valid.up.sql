-- Checks the key added two migrations before. Reads and writes go on meanwhile.
ALTER TABLE ai_triage_results VALIDATE CONSTRAINT fk_ai_triage_results_giver;
