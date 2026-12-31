-- How many checks of a task could not leave its sensor (docs/architecture/scan-run-log.md),
-- as the sensor said it. A column with a constant default: no table rewrite.
SET LOCAL lock_timeout = '2s';

ALTER TABLE scan_run_logs ADD COLUMN checks_not_sent integer NOT NULL DEFAULT 0;

COMMENT ON COLUMN scan_run_logs.checks_not_sent IS
    'Checks the sensor could not send: its tools reach targets only through a web proxy. 0 also when the sensor does not say.';
