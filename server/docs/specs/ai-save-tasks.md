# An AI application saves remediation tasks

- Status: Building
- Design: [What an AI may do without asking](ai-acts.md)

## Problem

A person who works through an AI application can read fix groups and tasks, but
cannot turn findings into tasks there. Solved when one call makes or changes the
tasks, with the same rights and rules as the console.

## Requirements

- **R1.** `save_tasks` creates or changes up to 20 remediation tasks and takes at most 500 named findings a call, through the task service of the REST routes. It needs `findings:remediation:write` and `findings:read`.
- **R2.** A finding the person cannot see, or of another organization, is answered "not found" when named and is not part of a group's findings.
- **R3.** A finding that is already in a task, has its own issue, is closed or belongs to a pentest campaign is left out and named with the reason, and with the task or the issue key.
- **R4.** `preview` writes nothing and asks nobody. The same `request_id` with the same arguments answers the first result.
- **R5.** A task is not assigned to a person or team that could not open all of its findings. Nobody gains access.
- **R6.** Changes are made at once unless the person or the organization asks. Where asked, one confirmation covers the whole call. Several tasks, a group or several findings are also "many at once".
- **R7.** The history of a task names the person and the application.
- **R8.** `list_remediation_groups` says per group `in_task`, `with_ticket`, `not_confirmed`, up to five owners and a suggested split by owner; `without_task` lists only groups with findings in no task.
- **R9.** A call counts as work on findings ([R12](ai-acts.md)): it counts the findings it names, and a task made from a group counts the findings it takes. A call that does not fit writes nothing. What a person presses is not counted.
- **R10.** A person whose account name is an address is shown by the part before the @. A task made from a group takes the group name as it is shown, so a secret in it is not copied.

## Acceptance scenarios

1. **Tasks from a group** (R1, R3, R7)
   - Given a group with free findings, one in a task and one with an issue
   - When the application saves a task for the group
   - Then the task holds the free findings, the answer names the others, and the history names the person and the application
2. **Out of reach** (R2, R5)
   - Given a finding outside the person's data scope and one of another organization
   - When the application names either
   - Then the answer is "not found" and nothing is written
3. **Preview and repeat** (R4)
   - Given a call with `preview`, then the same call twice with one `request_id`
   - Then the preview writes nothing and the two calls make one task
4. **Asked first** (R6)
   - Given an organization or a person that wants to be asked
   - When the application saves two tasks
   - Then nothing is written before the confirmation, and two confirmations pressed at once put a finding in one task

## Permissions and isolation

- Who may do it: `findings:remediation:write` and `findings:read`, module `remediation`, a connection that may write.
- Data scope: only findings the person sees are counted, named or taken.
- Another organization: not found.
- What could be abused, and what stops it: text in a finding may try to make the application create or reassign tasks; the call cannot exceed the person's rights, send anything out, delete anything or widen anyone's access, and the findings it puts in or takes out count against the limits the organization sets ([R12](ai-acts.md)).
- Audit: the task events of the REST routes, with the application's name.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: at most 500 findings a call; the group figures are read for one page of groups.

## Interface

One tool, not in the tool list: `find_tools` finds it. The confirmation page shows the tasks and what is left out.

## Out of scope

- Sending a task to a tracker.

## Open questions

| Question | Answer |
|---|---|
| Should an assignee who cannot open every finding be refused, or assigned and reported? | Refused: assigning would need the extra confirmation the console asks for. |

## Tests

| Requirement | Test |
|---|---|
| R9 | `TestMCP_SaveTasksCountsWhatItAdds` |
| R10 | `TestMCP_SaveTasksShowsNoAddressAsAName`, `TestMCP_SaveTasksTakesTheShownGroupName` |
| R1, R3, R7 | `TestMCP_SaveTasksFromAGroup`, `TestMCP_SaveTasksChanges`, `TestMCP_SaveTasksStaysInItsLimits` |
| R2 | `TestMCP_SaveTasksStaysInItsLimits` |
| R4 | `TestMCP_SaveTasksFromAGroup`, `TestMCP_SaveTasksRepeatedRequest` |
| R5 | `TestMCP_SaveTasksGivesNobodyMoreReach` |
| R6 | `TestMCP_SaveTasksAskedFirst`, `TestMCP_SaveTasksManyAtOnceCanBeAsked` |
| R8 | `TestMCP_RemediationGroupsSayHowFarTheWorkIs` |
