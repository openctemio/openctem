CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_risk ON findings USING btree (impact, likelihood) WHERE (impact IS NOT NULL);
