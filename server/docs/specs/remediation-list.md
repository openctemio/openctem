# The remediation list

- Status: Building
- Design: [RFC-098](../rfcs/RFC-098-remediation-tasks.md)

Server side of the remediation page: which tasks a tab holds, their order, why one row is above the next, the
filters, the search by place and one change for many tasks. Task rules are in
[remediation tasks](../architecture/remediation-tasks.md).

## Who reads what

Every figure, order key, reason, filter and search result is computed over the findings the reader may see (data
scope and pentest campaign membership). A hidden finding changes nothing the reader is told. A task with none of
their findings is not listed.

Who may not read findings (`findings:read`) still lists tasks, but gets nothing that says what the findings are:

| Asked for | Answer without `findings:read` |
|---|---|
| `source=` | `403` |
| `search=` | matches task and action titles only |
| `sort=urgency` (the default with `view`) | the rows in urgency order, with no `why_urgent` |

## Views

`GET /api/v1/remediation/tasks?view=`

| View | Tasks | Needs |
|---|---|---|
| `decide` | not closed, no person and no team assigned | `findings:remediation:write` (else `403`) |
| `doing` | not closed, assigned | `findings:remediation:read` |
| `done` | closed, canceled or archived | `findings:remediation:read` |

With `view`, the default sort is `urgency`. Without it the default order is unchanged.

## Order (`sort=urgency`)

1. The most urgent priority level among the open findings: P0, P1, unclassified critical or high, P2, P3, other
   unclassified, nothing open.
2. A finding listed as exploited (KEV, or the exploit feed reports active exploitation).
3. Not blocked before blocked.
4. An open secret finding on a public repository.
5. The earlier deadline; a task without one comes last.
6. More open findings.

The recompute stores the first, second and fourth keys on the task (`top_priority`, `exploited`, `public_repo`).
A reader who sees part of the findings gets them computed from those findings at request time. `blocked` has a
column but nothing sets it yet.

## `why_urgent`

With `sort=urgency` and `findings:read`, each row may carry `why_urgent`: the first key on which it stands above the
next row (the last row of a page is compared with the first of the next). Equal rows carry none.

| `code` | Fields | Meaning |
|---|---|---|
| `priority` | `level` (`P0`..`P3`, `unclassified`) | higher priority level |
| `critical_asset` | | higher level, and the finding is on a critical asset |
| `exploited` | | exploited |
| `not_blocked` | | the next one is blocked |
| `public_repository` | | a secret in a public repository |
| `overdue` | `days` | further past its deadline |
| `due_sooner` | `days` | due sooner |
| `closes_more` | `count` | closes more open findings |

## Filters and search

- `unassigned=true`, `overdue=true`, `source=` (comma-separated finding sources, at most 16; needs
  `findings:read`).
- `search=` matches the task and action titles. With `findings:read` it also matches the file path, the CVE id and
  the asset name of a task's open or closed member findings.

## One change for many tasks

`POST /api/v1/remediation/tasks/bulk` (`findings:remediation:write`)

```json
{"tasks": [{"id": "...", "version": 3}], "assignee_user_id": "...", "deadline": "2027-02-01T00:00:00Z"}
```

- 1 to 200 tasks, each once and at the version read. Fields: `assignee_user_id`, `assignee_group_id`, `deadline`,
  `hold`, `note`, `confirm_owner_access`.
- Each task is changed on its own, with the checks and the audit entry of a single change, and has its own result:
  `not_found`, `hidden_findings`, `version_conflict`, `task_closed`, `conflict`, `invalid`, `forbidden`, `failed`.
- A new owner gets one notice for the whole change.
- A new owner who cannot see some of the findings needs `confirm_owner_access` and `findings:assign`. Without both,
  the answer is `422` with `details.tasks` and no task changes.
- The request is not one transaction. If it is cut off (the request timeout, 30 seconds by default, or a closed
  connection), tasks already changed stay changed, each with its audit entry, and their new owner is still told; the
  rest are unchanged. Sending the same request again answers `version_conflict` for the tasks that had changed.

## Limits

The list answers within 300 ms (95th percentile) with 1,000,000 findings and 50,000 tasks, also for a person who
sees 5,000 of them. Measured by `TestRemediationListPerf` (`REMEDIATION_PERF=1`), which also times a bulk owner
change of 200 tasks.

## Requirements and tests

Tests are in `tests/integration`, names start with `TestRemediationList_` or `TestRemediationBulk_`.

| Requirement | Test |
|---|---|
| R1. A tab holds the tasks of its view; `decide` needs the right to assign | `ViewsAndFilters` |
| R2. Rows are in urgency order and say the first key that differs; equal rows say nothing | `OrderAndReason`, `DeadlineSizePublicRepository`, `EqualRowsHaveNoReason`, `UnfilledTasksAreRecomputed` |
| R3. A person with a limited scope gets counts, order, reason and search over what they see | `LimitedPersonSeesOnlyTheirFindings`, `SearchByPlace` |
| R4. Search finds a task by file, CVE id or asset | `SearchByPlace` |
| R5. Another organization's tasks are never read or changed | `OtherTenant`, bulk `LimitedPersonAndOtherTenant` |
| R6. A bulk change gives each task its own result and audit entry, and each new owner one notice | bulk `EachTaskItsOwnResultAndOneNotice`, `Refusals` |
| R7. No owner gets access to findings without consent; then no task changes | bulk `NoAccessWithoutConsentChangesNothing` |
| R8. Without `findings:read` the source filter is refused and no reason is given | `SourceNeedsFindingsRead` |
| R9. A bulk change that is cut off still tells the new owner about what changed | bulk `CutOffStillTellsTheNewOwner` |
| R10. Filling the new columns of closed tasks notifies nobody and changes no state | `BackfillOfClosedTasksIsQuiet` |

## Data

Additive only: `remediation_tasks.top_priority`, `exploited`, `blocked`, `public_repo`, and indexes built
concurrently. Existing rows are not rewritten; the recompute fills them.

## Out of scope

Task suggestions per repository, the pages, handing a task back, hold dates.
