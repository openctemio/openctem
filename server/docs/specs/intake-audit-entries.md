# Every report intake has its audit entry

- Status: Shipped
- Design: [Durable jobs](../architecture/durable-jobs.md), [Audit hash chain](../architecture/audit-hash-chain.md)

## Problem

The audit log says which reports came in, which were held for review and what a person decided about them. It is only
evidence when no entry can be missing: once the change is stored, its entry is stored too, or is certain to follow. An
interrupted server, a slow database or a second run of the same report must not change that, and intake must stay as
fast as it is.

## Requirements

- **R1.** A person's decision (a held report accepted or discarded, the policy for reports without a job changed) and
  its audit entry are stored in one transaction: both or neither. When it cannot be stored the answer is an error. For
  an acceptance this is the state of the held item and its entry. Storing the report comes before that and is an intake
  with its own entry (R3), so nothing is stored without a trace.
- **R11.** When the report is stored but the item could not be closed, the item stays held and the person reads "The
  report was stored, but the item could not be closed. Accept it again." Accepting it again stores nothing a second
  time: it closes the item and leaves one entry of the acceptance, with the person whose accept went through. The try
  before it has an entry of its own, a failure, with the person who made it.
- **R12.** When an accept was interrupted, so that nobody knows how much it stored, accepting again stores the report
  again as any repeated report: no second finding, and nothing that was closed since the first accept opens again.
- **R13.** Discarding an item never claims that a report was not used when it was, or may have been. The page says
  before the discard that the report is stored and stays, and that only the held copy is deleted; afterwards the item
  is "Discarded" with "Stored: yes" (or "maybe in part"). The entry says "Held sensor report closed; an earlier accept
  had already stored it" (or that part of it may be stored), and has `applied` with `yes`, `possibly` or `no`.
- **R2.** A report held for review, a late report applied and findings closed from a report store, in the transaction
  of the change, a durable job that writes the entry. A queued report that is dropped has its entry queued first.
- **R3.** An intake that applies a report queues, before it stores anything, an entry for the case that no end is
  recorded. The end of the intake takes it back and queues the real entries, in one transaction. After an hour without
  an end the first one is written: "no end was recorded within an hour of the start; part or all of the report may be
  stored". It stays true when the intake ends later, and the real entry is then written too.
- **R4.** One entry per result: a report that runs again after an interruption and ends the same way leaves one entry,
  that of the first time. A different result (failed, then completed) gets an entry of its own.
- **R5.** An entry belongs to one intake. The server names the intake by its own queue job and the place of the report
  in it, never by anything in the report. A report that is refused keeps its place. The same file sent again later is a
  new intake with its own entry. A report whose stored job is taken up again after a failure is the same intake.
- **R6.** A waiting entry is tried until it is written, at most an hour apart. It is never given up and never holds up
  another one. From the fifth try on (about eight minutes) every failure is logged as an error and counted in a metric.
- **R7.** Every entry ends as an entry. Characters the database cannot store are replaced and values are cut to their
  columns before it is queued. If the database still refuses the content, a short entry with the action, the resource,
  the result and the time is written, marked as shortened. An account that was deleted meanwhile stays named by its
  id and address, as in every older entry. So does a deleted API key, by its id and prefix.
- **R8.** Failing to write or queue an entry never drops a report and never turns a stored report into a refused one.
  When the first entry (R3) cannot be queued for a passing reason, nothing has been stored yet and the report runs
  again, as when its assets cannot be stored.
- **R9.** No report waits for its organization's audit chain, however many arrive at once and whoever holds it. The
  time to take in a report grows by at most two small writes.
- **R10.** An entry keeps what it has today: organization, actor, address, API key, agent label, request and the time
  of the event, not the time it was written.

## Choice

| Way | Kept for |
|---|---|
| In the transaction of the change, as its last statement | R1: rare, a person waits for it, the change is one transaction |
| A durable job in the transaction of the change | R2: sensors send many at once, and the chain lock is per organization |
| A durable job before and after the work | R3: an intake is many transactions, there is none to join |

One small change, measured on a shared test machine against PostgreSQL 17 with the real tables and triggers; median of
three rounds, in milliseconds (half of the changes / 95 % of the changes were faster than this).

| Parallel writers | Change alone | Entry in the same transaction | Durable job in the same transaction |
|---|---|---|---|
| 1 | 1.2 / 2.1 | 3.5 / 4.7 | 2.0 / 2.9 |
| 16, one organization | 2.3 / 5.6 | 38 / 50 | 3.4 / 8.5 |
| 64, one organization | 7.6 / 24 | 165 / 327 | 14 / 42 |
| 64, twenty organizations | 6.9 / 19 | 22 / 75 | 16 / 39 |
| 16, chain held by another task for 5 s: slowest 1 % | | 4,502 | 9 |

Written in the same transaction, one organization gets about 350 to 430 entries a second however many writers it has,
because its chain takes one at a time. A job does not touch the chain. Taken from the queue 50 at a time, about 770
entries a second are written.

An intake (R3) has two entries queued, one before and one after it. Measured with the load test (`TestIngestLoad`), old
and new version at the same time, each on a database of its own, five pairs: 4 ms of database time per upload beside
about 850 ms for storing its assets and findings, two more rows written and deleted again, 3 KB more in the
write-ahead log. With eight uploads at once it is 7 to 9 ms, for one organization as for eight.

## Acceptance scenarios

1. **The server stops after the report is stored** (R2, R3, R4)
   - Given a report whose findings are stored
   - When the server stops before the entry is written, and starts again
   - Then the entry is there once, and running the report again adds none
2. **An intake without an end** (R3)
   - Given a report whose every run is interrupted
   - Then after an hour one entry says that no end was recorded and that part of the report may be stored
3. **An intake that ends after more than an hour** (R3)
   - Given a report that waited for its next try, or ran, for more than an hour, so that the first entry is written
   - When it ends
   - Then the real entry is written beside the first one
4. **First failed, then completed** (R4)
   - Given a report whose first run recorded "failed"
   - When it runs again and succeeds
   - Then the log has both entries, in that order, also when the first was still waiting to be written
5. **The same file twice** (R5)
   - Given a file that was taken in
   - When a person or a later scan sends it again, or a sensor sends another report under the same report id
   - Then each intake has its own entry
6. **A slow database** (R6, R8)
   - Given a database that does not answer the entry's write in time
   - Then the report is stored and answered as usual, and the entry follows when the database answers again
7. **An entry the database refuses** (R6, R7)
   - Given a waiting entry whose content cannot be stored, and one behind it that can
   - Then the second is written as usual and the first ends as a short entry
   - And an entry whose account was deleted meanwhile is written with its id and address
8. **A decision** (R1)
   - Given a held report
   - When a person discards it and the entry cannot be written
   - Then the answer is an error and the report is still held
   - And when it can be written, the report is discarded and the entry names the person
9. **Accepted, but not closed** (R1, R11, R12, R13)
   - Given a held report whose accept stored it while the entry of the acceptance could not be written
   - And a person closed its finding meanwhile
   - When another person accepts it again
   - Then nothing is stored, commented or opened again, and one entry of the acceptance names that person
   - And when that person discards it instead, the page and the entry say that the report is stored
10. **Many reports at once** (R9)
   - Given 64 parallel reports of one organization while its audit chain is held for 5 seconds
   - Then no report waits for the chain

## Permissions and isolation

- Who may do it: unchanged. No page or API shows waiting entries.
- Another organization: a waiting entry carries its organization in the row; it is written for that one only, whatever
  its content says.
- What could be abused, and what stops it: a waiting entry is not chained yet, so a person with write access to the
  database could remove it in the seconds before it is written. It holds what the entry will hold, never the report.
  A sensor cannot choose the identity of an entry, so it cannot make two intakes look like one.
- Audit: the actions stay the same; `ingest.failed` gains the message that no end was recorded.

## Data

- Migration: a new kind of `durable_jobs`. No new table, nothing rewritten.
- A held item keeps in its result when its first accept was started and whether the report is stored. The API gives
  this as `applied`.
- Existing data: unchanged.
- Rollback: a worker claims only the kinds it knows, so the older version neither runs nor buries a waiting entry, and
  the newer one writes it later. The down migration keeps the rows.
- Size: a few short-lived rows per report, written within seconds. The writer goes on until none is due.
- An organization that is deleted takes its waiting entries with it.

## Out of scope

This spec covers report intake.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1 | `TestQuarantineDecision_WithItsAuditEntry_DB`, `TestResultPolicy_WithItsAuditEntry_DB` |
| R1, R11, R12, R13 | `TestQuarantineAccept_AgainIsHarmless_DB`, and the page: `held-results-panel.test.tsx` |
| R2 | `TestHeldReport_EntrySurvivesAStop_DB`, `TestLateReport_EntrySurvivesAStop_DB`, `TestClosedFindings_EntryWithTheChange_DB`, `TestDroppedReport_EntryFirst_DB` |
| R3 | `TestIntakeEntry_StopBetweenWrites_DB`, `TestIntakeEntry_NoEnd_DB`, `TestIntakeEntry_EndsAfterAnHour_DB` |
| R4 | `TestIntakeEntry_RunAgainLeavesOne_DB`, `TestIntakeEntry_FailedThenCompleted_DB` |
| R4, R5 | `TestIntakeEntry_RunAgainWithoutReceiptLeavesOne_DB`, `TestIntakeEntry_KeepsItsPlaceInTheJob_DB` |
| R5 | `TestIntakeEntry_SameFileTwice_DB`, `TestIntakeEntry_SensorCannotMergeTwo_DB` |
| R6, R8 | `TestIntakeEntry_SlowDatabase_DB`, `TestAuditEntryJob_NeverGivenUp`, `TestAuditEntryJob_OlderVersionLeavesIt_DB` |
| R7 | `TestAuditEntry_RefusedContentDoesNotHoldUpOthers_DB`, `TestAuditEntry_DeletedActor_DB` |
| R9 | `TestIntakeEntry_ChainHeld_DB`, and the measurement above |
| R10 | `TestIntakeEntry_KeepsActorAndTime_DB` |
