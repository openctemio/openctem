# Closing a finding several tools report

- Status: Building
- Design: [RFC-043](../rfcs/RFC-043-deduplication-and-identity.md) section 8

## Problem

Two tools can report the same problem, and the platform keeps one finding for
it. When one of them stops reporting it, the finding must stay open while the
other still does. Today only the tool that saw the finding last is asked: when
trivy and grype both report it and grype's next full scan does not, the finding
closes although trivy reported it on its last run. It is solved when a finding
closes by absence only after every tool that reported it has stopped.

## Requirements

- **R1.** A run that no longer reports a finding must not close it while
  another tool's record of it is live.
- **R2.** Such a run marks the record of its own tool as not seen. The finding
  keeps its status, and no other tool's record changes.
- **R3.** The finding closes when the last tool with a live record stops
  reporting it, in whichever order the tools stop. A finding that is open
  although no tool's record is live (someone reopened it) closes when the tool
  that saw it last runs clean again.
- **R4.** A new report of a tool makes its record live again.
- **R5.** A run may mark a record only when it could have closed the finding
  if its tool were the only one: a complete run, the same scan profile or
  pipeline and the same rules as that tool's own last report. A run held for
  review and a dry run mark nothing.
- **R6.** When it is not known whether another tool still sees the finding, it
  stays open.
- **R7.** One tool written in two ways ("Semgrep OSS", "semgreposs") is one
  tool. So is a tool the platform replaced under another name (gitleaks, now
  betterleaks), by the table that already maps the names for sensors. Two
  tools with a common origin (semgrep and opengrep) are two tools. One tool on
  two sensors is one tool.
- **R8.** The rule is the same for scans, CI runs, uploads and connector scans.
- **R9.** A retest that confirms the fix speaks for the tool whose check it
  ran. It marks that tool's record, and closes the finding only when no other
  tool's record is live.
- **R10.** Only a run on the default branch marks the record of a repository
  finding. A clean run on another branch marks nothing, and a report from
  another branch keeps the record live: the record does not say on which
  branch it was, and an unknown is never read as fixed (R6). A record belongs
  to one finding, and a finding to one target, so a run elsewhere never counts.
- **R11.** A record made before this rule exists is live until its tool runs
  clean.
- **R12.** When every other tool has stopped, and the tools with a live record
  have had no run on the target for 30 days, the finding is put on Ready to
  close with the reason. It never closes by itself. A new report or a new run
  of the tool withdraws it.
- **R13.** The finding page shows for each tool whether it still sees the
  finding or no longer does, and since when.
- **R14.** A finding can have no record at all (it is older than the records).
  Then the tool that saw it last is the only one that sees it. When another
  tool reports it, that ingest first writes the record of the earlier tool
  from its last sighting, or from the finding itself when no sighting is
  stored, so the earlier tool still counts. A tool that last saw it before it
  was closed as fixed gets no record.
- **R15.** When a run marks its tool on a finding that stays open, the timeline
  says once which tool no longer reports it and which still do.

## Acceptance scenarios

1. **The last tool stops, the first still sees it** (R1, R2)
   - Given trivy, then grype reported the finding
   - When grype's next full scan does not report it
   - Then it stays open, grype's record is not seen and trivy's is live
2. **The first tool stops, the last still sees it** (R1, R2)
   - Given trivy, then grype reported the finding
   - When trivy's next full scan does not report it
   - Then it stays open, trivy's record is not seen and grype's is live
3. **Both stop, in either order** (R3)
   - Given scenario 1 or 2
   - When the other tool's next full scan does not report it either
   - Then it closes as fixed
4. **A tool sees it again** (R4)
   - Given scenario 1
   - When grype reports it again and trivy's next full scan does not
   - Then it stays open
5. **One tool** (R3)
   - Given only trivy reported it
   - When trivy's next full scan does not report it
   - Then it closes as before
6. **Another profile** (R5)
   - Given trivy reported it under one scan profile, and grype reported it too
   - When trivy runs clean under another profile
   - Then trivy's record stays live
7. **Held for review** (R5)
   - Given a run that would close too many findings at once
   - When it is held
   - Then no record changes
8. **Another organization** (R1)
   - Given two organizations with the same problem
   - When a scan of one runs clean
   - Then no record and no finding of the other changes
9. **A renamed tool** (R7)
   - Given gitleaks reported it, and betterleaks reported it later
   - When betterleaks no longer reports it
   - Then no record of gitleaks keeps it open
10. **A retest confirms the fix** (R9)
    - Given nuclei and another scanner reported it
    - When the retest with nuclei's check finds it fixed
    - Then nuclei's record is not seen, and the finding stays open
    - And with no other live record it closes as before
11. **Another branch** (R10)
    - Given trivy and grype reported it on the default branch
    - When trivy runs clean on a feature branch
    - Then trivy's record stays live
12. **A tool that no longer runs** (R12)
    - Given grype no longer sees it, and trivy's last run on the target was
      more than 30 days ago
    - When the check runs
    - Then the finding is on Ready to close with "grype no longer sees it;
      trivy last ran here on <date>", and stays open until a person decides
    - And with a run of trivy 29 days ago it is not on the list
13. **The finding page** (R13)
    - Given scenario 1
    - When a person opens the finding
    - Then trivy is shown as still seeing it and grype as no longer seeing it
14. **A finding older than the records** (R14)
    - Given trivy reported it and no record is stored
    - When grype reports it, and grype's next full scan does not
    - Then it stays open, trivy's record is live and grype's is not seen
    - And it closes when trivy runs clean too
15. **Closed as fixed, then reported by another tool** (R14)
    - Given trivy reported it, trivy's next full scan closed it, and no record
      is stored
    - When grype reports it again, and grype's next full scan does not
    - Then it closes: trivy no longer saw it before grype did

## Permissions and isolation

- Who may do it: no person; it follows from a scan that is already allowed to
  close findings.
- Data scope: unchanged.
- Another organization: every statement is pinned to the organization of the
  run.
- What could be abused, and what stops it: a sensor that reports a finding
  under another tool name keeps it open, which hides nothing. A sensor cannot
  mark another tool's record: the tool must be one it declares, as for closing
  today.
- Audit: the closing entry is unchanged.

## Data

- Migration: none. `finding_source_records.stale_at` and `stale_reason`
  (`not_seen`) exist, and a new report already clears them.
- Existing data: a record written before this change is live until its tool
  runs clean, so some findings close later than today, none earlier. A finding
  without a record needs no backfill (R14).
- Size: at most 64 records for a finding, read by the unique key.

## Interface

- Finding page, "Reported by N sources": "Still seen" or "No longer seen
  since <date>" on each source.
- `GET /api/v1/findings/{id}/source-records`: `not_seen_since` on a record,
  absent while it is live.
- Ready to close: the reason in one sentence.

## Out of scope

- The copies of a finding on other branches, which are marked per branch.
- Closing by itself after a time: a tool that no longer runs proves nothing.
- What a scan must prove before it counts as complete.

## Open questions

| Question | Answer |
|---|---|
| Should a tool that no longer runs stop counting after some days? | No. After 30 days without a run on the target the finding is put on Ready to close, and a person decides (R12). |

## Tests

| Requirement | Test |
|---|---|
| R1 to R5, R10 | `tests/integration` `TestClosingSeveralTools_1` to `_8`, `_11` |
| R11, R14 | `tests/integration` `TestClosingSeveralTools_14`, `_15`; `internal/infra/postgres` `TestSeveralTools_FirstRecordKeepsTheEarlierTool` |
| R6, R7, R8 | `internal/infra/postgres` `TestSeveralTools_*` |
| R9 | `internal/infra/postgres` `TestSeveralTools_Retest`; `web` `retest-activity.test.ts` |
| R12 | `internal/infra/postgres` `TestIdleTools_*`, `TestClosureProposals_DefaultBranch_DB`; `internal/app/closuremode` `TestProposeIdleTools`; `web` `closure-review.test.tsx` |
| R13 | `web` `finding-source-records.test.tsx` |
| R15 | `internal/infra/postgres` `TestSeveralTools_TimelineSaysWhoStopped` |
