-- Why a run's targets were or were not scanned: one bounded record per run,
-- groups of targets by decision and rule. Removed with the run.
CREATE TABLE IF NOT EXISTS scan_run_scope_decisions (
    tenant_id   uuid        NOT NULL,
    run_id      uuid        NOT NULL,
    body        jsonb       NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id),
    CONSTRAINT fk_scan_run_scope_decisions_run FOREIGN KEY (tenant_id, run_id)
        REFERENCES scan_runs (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scan_run_scope_decisions_tenant ON scan_run_scope_decisions (tenant_id);
