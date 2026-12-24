-- findings.file_path holds a whole address.
--
-- The column was varchar(1000). A web finding with a longer URL failed to
-- store and was lost from its report. The application bounds what it writes
-- (vulnerability.StoredPath).
--
-- Live impact: varchar to text is a catalog change only (no table rewrite, no
-- index rebuild, no row changes); the lock is brief, and the timeout fails the
-- migration instead of queueing writes behind a busy table.

SET LOCAL lock_timeout = '5s';

-- expand-contract-ok: varchar(1000) to text only; old pods read and write the column unchanged, and Postgres changes only the catalog
-- lock-ok(type): varchar(1000) to text is binary-compatible: no table rewrite and no index rebuild, the lock is held for a catalog change only
ALTER TABLE findings ALTER COLUMN file_path TYPE text;
