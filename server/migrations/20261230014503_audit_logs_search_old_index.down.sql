CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_logs_search_fts ON audit_logs USING gin (
    to_tsvector('english', COALESCE(message, '') || ' ' || COALESCE(resource_name, '') || ' ' || COALESCE(actor_email, ''))
);
