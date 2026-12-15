CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_priority_class ON findings USING btree (tenant_id, priority_class) WHERE (priority_class IS NOT NULL);
