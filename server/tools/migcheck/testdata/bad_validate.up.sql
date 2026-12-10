ALTER TABLE scan_runs
    ADD CONSTRAINT fk_scan_runs_parent_run
    FOREIGN KEY (tenant_id, parent_run_id) REFERENCES scan_runs (tenant_id, id) NOT VALID;
ALTER TABLE scan_runs VALIDATE CONSTRAINT fk_scan_runs_parent_run;
