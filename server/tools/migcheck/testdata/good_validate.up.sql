-- The constraint was added NOT VALID by an earlier migration.
ALTER TABLE scan_runs VALIDATE CONSTRAINT fk_scan_runs_parent_run;
