# Why a scan was allowed

- Status: Building
- Design: none (completes the scope snapshot of RFC-065 §9)

## Problem

After a run, nobody can answer "why was this target scanned, and who allowed
it?". The run keeps the scope entries that covered it, without the target
names, without what was left out, without the authorization letter or the
approver, and a failed write leaves only a warning. The question is solved when
the run page names every target with its decision and the rule behind it, or
says plainly that it cannot.

## Requirements

- **R1.** The record of a run names its targets, each with one decision: in
  scope by an entry, in scope by an authorization letter (letter id and file
  hash), no entry (sent, but no entry covers it), ownership undecided, excluded,
  refused.
- **R2.** A decision names its rule when there is one, and the people who
  approved the rule when it had an approval.
- **R3.** Counts are always the true numbers. The record is bounded: at most
  2000 names, 200 per exception group, 500 groups. A list that was cut says so.
- **R4.** A run whose record should exist and does not reads as "record
  missing".
- **R5.** Runs from before this change stay readable: the old scope snapshot
  alone, or nothing.
- **R6.** A reader with a limited data scope sees the name of a target only when
  it is an asset they may see. Counts stay.

## Acceptance scenarios

1. **Mixed run** (R1, R2)
   - Given an entry approved by a second person, a letter entry, an excluded
     name and a name whose ownership is undecided
   - When a run is created over them
   - Then the record has one group per decision and rule, naming the targets
2. **Large run** (R3)
   - Given 25 000 targets
   - When the record is built
   - Then the counts add up to 25 000, at most 2000 names are stored, and the
     record is marked as cut
3. **Write fails** (R4)
   - Given the store is unavailable
   - When a run is created
   - Then the run still starts and its record reads as missing
4. **Limited scope** (R6)
   - Given a member whose data scope holds one of two scanned assets
   - When they read the record
   - Then only that asset is named and the other is counted as hidden
5. **Another organization**
   - Given a run of organization A
   - When a member of organization B reads its record
   - Then the answer is 404

## Permissions and isolation

- Who may do it: `scans:read` and one of `scope:read` or `programs:read`, as
  the scope snapshot. A run the caller may not see answers 404.
- Data scope: names outside it are not sent; the count of hidden names is. The
  pattern of a rule is withheld when it is the name of an asset the caller may
  not see. Exclusion patterns need `scope:read`.
- Programs: an entry of a private program is read only by its members who
  accepted its terms, as in the scope views; without `scope:read` only the
  entries of the caller's own programs are read. The scope snapshot follows
  the same rule and is answered whole or not at all.
- Approvers are shown by name, never by e-mail address; one without a name is
  counted.
- Another organization: 404.
- What could be abused, and what stops it: reading target names one is not
  scoped to (filtered on the server); a large run exhausting storage (R3); a
  record of another run or organization (composite keys, tenant in every query).
- Audit: none; the record is read-only.

## Data

- Migration: a new table `scan_run_scope_decisions`, one row per run, removed
  with the run. No change to existing tables.
- Existing data: unchanged.
- Size: at most about 250 KB per run.

## Interface

`GET /api/v1/scan-runs/{id}/scope-decisions`. `status` is `recorded`, `missing`,
`partial` (only the older scope snapshot exists) or `none`. The run page shows a
section "Why this was allowed".

The record states what was decided when the run was created. Checks made later,
when each job is sent, and targets a workflow stage discovers during the run are
not listed.

## Out of scope

- Exporting the record.
- Records for runs created before this change.
- A record per job sent (retests, automatic discovery, direct tool runs, CI).
  This record is per run and is read only by run id; a per-job record can be
  added beside it without moving these rows, and would take over from it for
  new runs.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | tests/unit TestRunDecisions |
| R3 | pkg/domain/scope TestRunDecisionsBounds |
| R4 | internal/app/scan TestRecordScopeSnapshot; routes TestRunScopeDecisions_DB |
| R5 | routes TestRunScopeDecisions_DB |
| R6 | routes TestRunScopeDecisions_DB; postgres TestScopeDecisionsNameVisibility |
| Programs | routes TestRunScopePrivateProgram_DB |
