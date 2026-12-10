-- The run counters of an automation become bigint, so the check
--   successful_runs + failed_runs <= total_runs
-- (run_rate_checks_not_valid, validated by run_rate_checks_validate) adds
-- them in bigint. With integer columns the sum overflows ("integer out of
-- range") when counters sit near 2147483647: validation then failed the
-- upgrade instead of keeping the check NOT VALID, and a write of such values
-- failed with an overflow error instead of the check violation.
--
-- This version sorts BEFORE run_rate_checks_not_valid on purpose: a database
-- that has not applied that pair yet receives the wider columns first (the
-- runner applies every migration a database has not applied, in version
-- order), and a database that applied it already receives them now. Both end
-- with the same schema. integer to bigint keeps every value, the API reads and
-- writes the counters unchanged, and the table is one row per automation.
-- lock-ok(type): automations holds one row per automation (tens to a few hundred rows), so the rewrite under the lock is instant
-- expand-contract-ok: integer to bigint keeps every value; the running release reads and writes these counters unchanged
ALTER TABLE automations
    ALTER COLUMN total_runs      TYPE bigint,
    ALTER COLUMN successful_runs TYPE bigint,
    ALTER COLUMN failed_runs     TYPE bigint;
