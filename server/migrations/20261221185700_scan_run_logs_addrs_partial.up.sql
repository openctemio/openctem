-- Whether a host of the task lacks its full list of addresses, written with
-- the run log: a lookup by address then never answers "no" from this task.
-- Rows stored before this column count as partial (the safe answer). A
-- constant default: no table rewrite.
ALTER TABLE scan_run_logs ADD COLUMN IF NOT EXISTS addrs_partial boolean NOT NULL DEFAULT true;
