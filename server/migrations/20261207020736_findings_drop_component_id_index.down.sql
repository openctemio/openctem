CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_component_id ON findings USING btree (component_id);
