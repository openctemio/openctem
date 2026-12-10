CREATE TABLE IF NOT EXISTS widget_runs (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('queued', 'done'))
);
CREATE INDEX IF NOT EXISTS idx_widget_runs_tenant ON widget_runs (tenant_id);
ALTER TABLE widget_runs ADD CONSTRAINT chk_widget_runs_status CHECK (status <> '');
ALTER TABLE widget_runs ADD CONSTRAINT uq_widget_runs UNIQUE (tenant_id, id);
UPDATE widget_runs SET status = 'queued';
