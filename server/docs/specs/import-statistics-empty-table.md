# Imports stay fast after findings were deleted

- Status: Agreed (2026-12-24)
- Design: none. Extends "Statistics during an import" in
  [database-notes.md](../architecture/database-notes.md)

## Problem

An import refreshes the statistics of `findings` when the table has grown fourfold since its last statistics. That
covers a first import. It misses a table that the database last recorded as having 0 rows while the file kept its size,
which is what remains after most findings were deleted. The foreign key check of every stored finding then reads all
findings of the organization, until autovacuum comes.

| 13,000 findings in 26 imports of 500, one connection, no autovacuum, two runs | Today | With R1 (trial) |
|---|---|---|
| Recorded as 0 rows, table kept its size | 23.1 and 32.0 s | 6.9 and 7.8 s |
| Correct statistics | 7.0 and 5.8 s | 6.3 and 6.8 s |

The dashboard's queue `dash_dirty_assets` has the same problem. It is emptied all the time, so a plan made while it was
empty stays with the connection and reads the whole queue for each finding. An import of 500 findings then takes 1.5 s
instead of 0.7 s (median of 18, 9,000 assets in the queue).

## Requirements

- **R1** A table recorded as having 0 rows, whose file is at least 256 KB, gets new statistics at the next look, whatever
  its size. Today's upper limit of 32 MB stays for the fourfold rule only.
- **R2** `dash_dirty_assets` is looked at in the same call and by the same two rules.
- **R3** The rule of R1 runs at most once a minute per table, counted from the last look that saw no rows, or sooner
  when 5,000 rows were written since that look. A look by autovacuum does not count, so an import that starts right
  after it does not wait. A queue that is
  empty again and again, a sample that misses the few rows of a huge table, or one that is stopped by the time limit
  after the small sample, never makes every import pay. PostgreSQL counts written rows late: a connection reports them
  at most once a second. Rows written just before a look can therefore count for the next one, which then comes once too
  early. That costs one more `ANALYZE` for these rows and no more.
- **R4** On a table over 32 MB the first sample is a tenth of the usual one. Only when it sees no row, the usual sample
  follows at once. A full table is then never sampled in full, which can take longer than the 3 s limit, and a few rows
  in a large empty table are still found. Autovacuum replaces the small sample with full statistics later.
- **R5** It never runs inside a transaction that has written something. Called there it does nothing and answers
  `in_transaction`. The import calls it between two batches, in a transaction of its own, as today.
- **R6** It waits at most 200 ms for a table and then skips it. One table that is busy does not keep the other from being
  refreshed.
- **R7** It never fails an import, as today.
- **R8** With correct statistics an import of 500 costs the same as before (within the noise of the measurement).

## Acceptance scenarios

1. **After a delete** (R1)
   - Given 9,000 findings were deleted and the table is recorded as 0 rows at its old size
   - When 12 batches of 500 findings are stored on one connection
   - Then from the third batch on no batch reads more than 10 index entries per finding
2. **Large table** (R1, R4)
   - Given a table over 32 MB recorded as 0 rows
   - When 500 findings are stored
   - Then the next look refreshes it, and the one after does nothing
   - And a single row in such a table is found as well
3. **Really empty** (R3)
   - Given the table holds only deleted rows
   - When two looks follow each other
   - Then only the first one runs `ANALYZE`
   - And once 5,000 rows are written the next one runs it, although the minute is not over
4. **Dashboard queue** (R2)
   - Given the queue was analyzed while empty and holds 9,000 rows now, and `findings` needs nothing
   - When the import looks
   - Then the queue has new statistics
5. **Inside a transaction** (R5)
   - Given a transaction that has stored a finding
   - When it calls the function
   - Then the answer is `in_transaction` and no statistics change
6. **One table is held** (R6)
   - Given someone holds `findings` and the queue needs statistics
   - When the import looks
   - Then the queue is refreshed and the import has not waited longer than the limit
7. **Good statistics** (R8)
   - Given 9,000 findings with correct statistics
   - When the import looks
   - Then nothing runs

## Permissions and isolation

- Who may do it: only the roles that may store findings can execute the function, as today.
- Another organization: statistics cover the whole table; no row or figure of another organization is returned. The
  answer is one fixed word.
- What could be abused: the function runs with its owner's rights. It takes no input, the two tables are fixed in its
  text and its search path is fixed. A caller cannot choose a table, and R3 bounds how often it can make the server work.
- Audit: none, nothing of an organization changes.

## Data

- Migration: replaces one function. No table is changed, rewritten or locked.
- Locks: `ANALYZE` takes `SHARE UPDATE EXCLUSIVE`. Reads, inserts, updates and deletes go on; it waits for, and holds up,
  only `VACUUM`, another `ANALYZE`, an index build and a table change on that table. The lock is kept to the end of the
  small transaction, at most 3 s.
- Existing data: unchanged. The down migration restores the function's present text.
- Size: measured on `findings` with 100,000 pages (781 MB) recorded as 0 rows, on a machine with other work (load 4 to
  8). Median of 9 to 10 rounds, fastest and slowest in brackets; the refresh of the emptied table is split by what the
  tenth saw, 14 and 5 rounds. The usual sample reads 30,000 pages, a tenth 3,000.

| State of the table | Pages | One usual `ANALYZE` | The refresh (R4) |
|---|---|---|---|
| 1,000,000 rows | in memory | 3.0 s (2.9 to 3.1) | 0.22 s (0.21 to 0.24) |
| 1,000,000 rows | on disk | 3.8 s (3.7 to 3.9) | 0.31 s (0.29 to 0.36) |
| Emptied, 500 new rows, the tenth saw some | in memory | 0.13 s (0.12 to 0.15) | 0.07 s (0.06 to 0.10) |
| Emptied, 500 new rows, the tenth saw some | on disk | 0.78 s (0.75 to 0.87) | 0.16 s (0.15 to 0.17) |
| Emptied, 500 new rows, the tenth saw none | in memory | as above | 0.16 s (0.14 to 0.17) |
| Emptied, 500 new rows, the tenth saw none | on disk | as above | 0.88 s (0.87 and 0.88) |

A full table on disk takes longer than the 3 s limit with the usual sample, so without R4 its refresh would be given up.
The refresh is not faster than one usual `ANALYZE` in one case: the table is nearly empty and the tenth sees none of its
rows, here in 5 of 19 rounds. The usual sample then follows, and the first one was for nothing: 0.03 to 0.1 s more. In a
table ten times as large the usual sample would miss 500 new rows about every second time; the next try comes a minute
later, when the import has added more.

## Interface

None. One new answer, `in_transaction`, is logged as an error: only wrong code gets it.

## Out of scope

- One statement that stores thousands of findings. The product stores 100 at a time.
- The same problem while an organization is deleted; see the spec of the organization delete.

## Open questions

| Question | Answer |
|---|---|
| Is once a minute right for R3? | Yes, with the 5,000 rows, so an import does not stay slow for the rest of the minute. |

## Tests

All in `internal/infra/postgres/growing_stats_db_test.go`.

| Requirement | Test |
|---|---|
| R1, R8 | `TestImportAfterADeleteReadsTheSamePerBatch_DB`, `TestGrowingStatsRecordedAsEmpty_DB` |
| R1, R4 | `TestGrowingStatsLargeTableRecordedAsEmpty_DB`, `TestGrowingStatsFindsOneRowInALargeTable_DB` |
| R3 | `TestGrowingStatsRecordedAsEmpty_DB`, `TestGrowingStatsAskAgainAfter5000Rows_DB` |
| R2, R6 | `TestGrowingStatsDashboardQueue_DB`, `TestGrowingStatsDashboardQueueWhileFindingsIsHeld_DB` |
| R5 | `TestGrowingStatsNeverInAWritingTransaction_DB` |
| R7 | `TestGrowingStatsNeverFailTheImport_DB` (exists) |
