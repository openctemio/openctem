-- The newest ticket the platform created on each connection, for the page that
-- says whether a connection works. Partial on source = 'platform': tickets a
-- person linked are never read. CONCURRENTLY: no write lock on a live table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ticket_links_connection_created
    ON ticket_links (tenant_id, integration_id, created_at DESC) WHERE source = 'platform';
