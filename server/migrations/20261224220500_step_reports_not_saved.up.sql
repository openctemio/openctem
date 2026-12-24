-- How many reports of a step run the platform accepted and could not save
-- (docs/specs/lost-report-on-its-run.md). Kept on the step: the failed reports
-- themselves are cleaned up after a week. Constant default: no table rewrite.
ALTER TABLE scan_run_steps
    ADD COLUMN IF NOT EXISTS reports_not_saved integer NOT NULL DEFAULT 0;
