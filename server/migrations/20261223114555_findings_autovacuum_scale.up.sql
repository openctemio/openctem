-- Autovacuum of findings after 2% of its rows changed (PostgreSQL's defaults:
-- 20% for vacuum and new rows, 10% for statistics). Counts over findings read
-- an index alone only for pages a vacuum has marked; at ten million findings
-- the defaults wait for two million changed rows, and until then the counts
-- read the table.
--
-- Changes the table's options only: no row is read or rewritten, and the lock
-- (SHARE UPDATE EXCLUSIVE) lets reads and writes go on.
ALTER TABLE findings SET (
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_vacuum_insert_scale_factor = 0.02,
    autovacuum_analyze_scale_factor = 0.02
);
