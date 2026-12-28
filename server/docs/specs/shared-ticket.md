# A ticket several findings share

- Status: Agreed
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md),
  [GitHub issues](../architecture/github-issue-ticketing.md)

## Problem

Several findings can be on one Jira or GitHub issue: a person links them, or a duplicate hands
its issue to the finding that stays. A verdict on one of them closed the issue for all, so
open work left the board. Solved when an issue closes only after the last finding on it.

## Requirements

- **R1.** A finding that is closed, or claimed fixed, moves its issue only when no other
  finding on the issue still asks for work. Every finding counts: by issue address, by link
  record, and the open members of the task the issue belongs to, whoever acted and whatever
  that person may see.
- **R2.** The issue of a duplicate belongs to the finding that stays: closing the duplicate
  never closes it.
- **R3.** When the last one ends, the issue shows one state: a claimed fix that waits for its
  check, else a fix, else the verdict of the last finding. A finding closed because its asset
  is gone or out of scope is not a fix.
- **R4.** When the others cannot be read, nothing is written and the job tries again. An
  issue with 500 findings or 500 links, or more, is not read to the end and stays. A finding
  that is listed twice counts once.
- **R5.** An issue that stays gets one comment for each change of a finding, under the
  connection's switch for comments. It names the finding that changed and says that other work
  is open. It never names the others or says how many there are.
- **R6.** The organization's own mapping still picks the status. A state it does not map, and
  a mapping on trial (dry run), write nothing.
- **R7.** GitHub: the same rule for closing. The issue is left as it is, without a comment. It
  closes when every finding on it is closed; a claimed fix keeps it open, as before.

## Out of scope

- Findings that a scan, a retest or a rule closes or reopens do not push to the ticket yet. When the
  last finding of a shared issue ends that way, the issue stays open.
- A finding that goes back to work moves the issue as before.
- The mapping's choice for a regression and its states "regressed" and "acceptance expired" are
  stored and not used.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `internal/app/jira` `TestSharedTicket_MovesOnlyWhenNobodyElseNeedsIt`, `TestSharedTicket_LinkRecordsAndTasks` |
| R4 | `internal/app/jira` `TestSharedTicket_ReadFails`, `TestSharedTicket_CountsEachFindingOnce`, `TestSharedTicket_AFullPageOfLinksHolds` |
| R5 | `internal/app/jira` `TestSharedTicket_CommentSaysNothingAboutOthers`, `TestSharedTicket_CommentSwitchOff` |
| R6 | `internal/app/jira` `TestSharedTicket_PublishedMapping` |
| R7 | `internal/app/ticketing` `TestSyncFindingStatus_SharedIssue` |
