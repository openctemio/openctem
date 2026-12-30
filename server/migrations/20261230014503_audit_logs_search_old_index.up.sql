-- Replaced by idx_audit_logs_words. This one holds the addresses of platform
-- administrators. A server of the earlier version that still runs during the
-- update searches without it: slower, with the same result. When this file is cut
-- off, nothing has to be undone: `openctem-migrate force -1`, then up again.
DROP INDEX CONCURRENTLY IF EXISTS idx_audit_logs_search_fts;
