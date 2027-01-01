-- Why a judged CI run closed no finding: a fixed code, NULL when the run may
-- close or was judged before the column existed.
ALTER TABLE ci_runs ADD COLUMN close_refusal TEXT;
