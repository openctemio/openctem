-- Built without blocking writes; the only statement of the file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_new ON findings (tenant_id, created_at);
