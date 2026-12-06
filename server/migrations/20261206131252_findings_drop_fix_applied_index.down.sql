CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_fix_applied ON findings (tenant_id, updated_at DESC) WHERE status = 'fix_applied';
