-- Bundle product keys in byte order (COLLATE "C"), as the collector orders
-- them, so the chunk ledger can read the keys inside a chunk's id range
-- (RFC-143 §14.3). Removed with the legacy catalog tables (RFC-143 PR 6).
--
-- Live impact: built CONCURRENTLY (no write lock); about 135k rows, ~15 MB.
-- The only statement in this file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cve_feed_products_key_c ON cve_feed_products (product_key COLLATE "C");
