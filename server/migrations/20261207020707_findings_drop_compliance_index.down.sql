CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_compliance ON findings USING gin (compliance_impact) WHERE ((compliance_impact IS NOT NULL) AND (array_length(compliance_impact, 1) > 0));
