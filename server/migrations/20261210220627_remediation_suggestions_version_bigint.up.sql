-- The optimistic-lock version of a remediation suggestion becomes bigint.
-- Every run, decision and expiry writes version = version + 1; with an
-- integer column one row at 2147483647 makes that write fail with "integer
-- out of range", and the failed write aborts the whole suggestion run of its
-- organization (no suggestion is refreshed, surfaced or expired) on every
-- run, not only the row's own update.
--
-- integer to bigint keeps every value; the API reads and writes the version
-- as a Go int (64-bit) unchanged. The table holds the open and recent
-- suggestions of each organization (a few hundred rows each).
-- lock-ok(type): remediation_suggestions holds a few hundred rows per organization, so the rewrite under the lock is short
-- expand-contract-ok: integer to bigint keeps every value; the running release reads and writes the version unchanged
ALTER TABLE remediation_suggestions
    ALTER COLUMN version TYPE bigint;
