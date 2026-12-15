CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_title ON findings USING gin (to_tsvector('english'::regconfig, (COALESCE(title, ''::character varying))::text));
